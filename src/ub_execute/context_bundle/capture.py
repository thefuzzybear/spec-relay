"""Durable checkpointed capture for one logical workspace edit."""

from dataclasses import dataclass
from enum import StrEnum
import base64
import fcntl
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from typing import Any, Callable, Mapping, Protocol
import uuid

from .errors import ConcurrentWriteError, ValidationError
from .identity import (
    MAX_CAPTURE_JSON_BYTES, SERIALIZATION_PROFILE, _canonical_json_with_limit,
    _parse_json_strict_with_limit, canonical_json, freeze_json, json_value, sha256_bytes, sha256_json,
)


class CaptureState(StrEnum):
    BEGUN = "begun"
    CALLBACK_RUNNING = "callback_running"
    OUTCOME_OBSERVED = "outcome_observed"
    COMMITTED = "committed"
    CLEANUP_PENDING = "cleanup_pending"
    INCOMPLETE = "incomplete"
    UNKNOWN_AFTER_RESTART = "unknown_after_restart"
    RECONCILED = "reconciled"


class WorkspaceCaptureAdapter(Protocol):
    """Host-composed capture adapter; actor labels are not identity proof."""

    def snapshot(self) -> bytes: ...
    def admitted_actor(self) -> Mapping[str, Any]: ...
    def acquire_edit_lease(self, operation_id: str) -> str: ...
    def edit_lease_valid(self, lease_id: str) -> bool: ...
    def release_edit_lease(self, lease_id: str) -> None: ...
    def patch_bytes(self, before: bytes, after: bytes) -> bytes | None: ...


class GitWorkingTreeCaptureAdapter:
    """Capture selected regular files in one local Git working tree.

    Snapshots include the exact selected path inventory, regular-file bytes,
    executable bits, and explicit missing-file entries. Symlinks and directories
    are rejected. Edits outside the selected inventory and changes that occur
    and are fully reverted between snapshots are not observable by this adapter.
    The host actor provider and advisory Git-directory lock come from composition.
    """

    SNAPSHOT_VERSION = "git-working-tree-snapshot-v2"
    MAX_SNAPSHOT_BYTES = MAX_CAPTURE_JSON_BYTES
    MAX_FILE_CONTENT_BYTES = 6 * 1024 * 1024

    def __init__(self, repo_root: str | Path, selected_paths, actor_provider: Callable[[], Mapping[str, Any]]):
        self.root = Path(repo_root).resolve(strict=True)
        self.paths = _selected_git_paths(selected_paths)
        if not callable(actor_provider):
            raise ValidationError("Git capture needs a host-composed actor provider.")
        self._actor_provider = actor_provider
        git_dir = _git_path(self.root, "--git-dir")
        self._lock_path = (self.root / git_dir).resolve() if not Path(git_dir).is_absolute() else Path(git_dir).resolve()
        self._lock_path = self._lock_path / "spec-relay-capture.lock"
        self._leases = {}

    def snapshot(self) -> bytes:
        files = []
        total_bytes = 0
        for relative in self.paths:
            remaining = self.MAX_FILE_CONTENT_BYTES - total_bytes
            entry, file_bytes = _snapshot_file(self.root, relative, remaining)
            total_bytes += file_bytes
            files.append(entry)
        manifest = {
            "snapshot_version": self.SNAPSHOT_VERSION,
            "selected_paths": list(self.paths),
            "snapshot_rules": _snapshot_rules(),
            "files": files,
        }
        encoded = _canonical_json_with_limit(manifest, self.MAX_SNAPSHOT_BYTES)
        if len(encoded) > self.MAX_SNAPSHOT_BYTES:
            raise ValidationError("The selected Git snapshot exceeds its byte limit.")
        return encoded

    def admitted_actor(self) -> Mapping[str, Any]:
        return self._actor_provider()

    def acquire_edit_lease(self, operation_id: str) -> str:
        if not isinstance(operation_id, str) or not operation_id.strip():
            raise ConcurrentWriteError("A Git capture lease needs an operation ID.")
        handle = self._lock_path.open("a+b")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise ConcurrentWriteError("Another local capture owns the Git working tree.") from exc
        lease_id = uuid.uuid4().hex
        handle.seek(0)
        handle.truncate()
        handle.write(lease_id.encode("ascii"))
        handle.flush()
        os.fsync(handle.fileno())
        self._leases[lease_id] = handle
        return lease_id

    def edit_lease_valid(self, lease_id: str) -> bool:
        handle = self._leases.get(lease_id)
        return handle is not None and not handle.closed

    def release_edit_lease(self, lease_id: str) -> bool:
        handle = self._leases.pop(lease_id, None)
        if handle is None:
            return False
        handle.seek(0)
        handle.truncate()
        handle.flush()
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()
        return True

    def patch_bytes(self, before: bytes, after: bytes) -> bytes | None:
        before_manifest = _parse_snapshot(before, self.paths)
        after_manifest = _parse_snapshot(after, self.paths)
        with tempfile.TemporaryDirectory(prefix="spec-relay-git-patch-") as directory:
            root = Path(directory)
            _materialize_snapshot(before_manifest, root / "a")
            _materialize_snapshot(after_manifest, root / "b")
            result = subprocess.run(
                ["git", "diff", "--no-index", "--binary", "--no-ext-diff", "--no-textconv", "a", "b"],
                cwd=root, capture_output=True, check=False,
            )
        if result.returncode == 0:
            return None
        if result.returncode != 1:
            raise ValidationError("Git could not produce a patch for the selected snapshots.")
        return _normalize_git_patch_paths(result.stdout)


def _normalize_git_patch_paths(patch):
    normalized = []
    for line in patch.splitlines(keepends=True):
        if line.startswith((b"diff --git ", b"--- ", b"+++ ", b"Binary files ")):
            line = line.replace(b"a/a/", b"a/").replace(b"a/b/", b"a/").replace(b"b/b/", b"b/")
        normalized.append(line)
    return b"".join(normalized)


def _git_path(root, option):
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", option],
            check=True, capture_output=True, text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValidationError("Git capture requires a valid working tree.") from exc
    return result.stdout.strip()


def _selected_git_paths(values):
    if not isinstance(values, (tuple, list)) or not values or len(values) > 512:
        raise ValidationError("Git capture needs a non-empty explicit path inventory.")
    paths = tuple(_selected_git_path(value) for value in values)
    if len(paths) != len(set(paths)):
        raise ValidationError("Git capture path inventory cannot repeat a path.")
    return tuple(sorted(paths, key=lambda value: value.encode("utf-8")))


def _selected_git_path(value):
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("Git capture paths must be non-empty relative file paths.")
    path = Path(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ValidationError("Git capture paths cannot escape the working tree.")
    normalized = path.as_posix()
    if normalized != value or "\\" in value or len(value.encode("utf-8")) > 512:
        raise ValidationError("Git capture paths must use normalized relative separators.")
    return normalized


def _snapshot_file(root, relative, remaining_bytes):
    descriptor = _open_selected_file(root, relative)
    if descriptor is None:
        return _missing_snapshot_entry(relative), 0
    try:
        initial = os.fstat(descriptor)
        if not stat.S_ISREG(initial.st_mode):
            raise ValidationError("Git capture supports regular files only.")
        content = _read_limited(descriptor, remaining_bytes)
        final = os.fstat(descriptor)
        if _file_signature(initial) != _file_signature(final) or len(content) != final.st_size:
            raise ValidationError("A selected file changed while the snapshot was being read.")
    finally:
        os.close(descriptor)
    if _selected_file_signature(root, relative) != _file_signature(final):
        raise ValidationError("A selected file or parent path changed during capture.")
    executable = bool(final.st_mode & 0o111)
    return {
        "path": relative, "exists": True, "executable": executable,
        "content_base64": base64.b64encode(content).decode("ascii"),
    }, len(content)


def _open_selected_file(root, relative):
    directory_flags = os.O_RDONLY | _required_open_flag("O_DIRECTORY") | _required_open_flag("O_NOFOLLOW")
    current = os.open(root, directory_flags)
    parts = Path(relative).parts
    try:
        for part in parts[:-1]:
            child = _open_child_directory(current, part, directory_flags)
            if child is None:
                return None
            os.close(current)
            current = child
        return _open_child_file(current, parts[-1])
    finally:
        os.close(current)


def _open_child_directory(parent, name, flags):
    try:
        return os.open(name, flags, dir_fd=parent)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValidationError("Git capture rejects symlinks and non-directory path components.") from exc


def _open_child_file(parent, name):
    flags = os.O_RDONLY | _required_open_flag("O_NOFOLLOW")
    try:
        return os.open(name, flags, dir_fd=parent)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValidationError("Git capture rejects symlinks and unreadable selected files.") from exc


def _required_open_flag(name):
    value = getattr(os, name, None)
    if not isinstance(value, int) or value <= 0:
        raise ValidationError("Git capture requires no-follow directory and file opens.")
    return value


def _missing_snapshot_entry(relative):
    return {"path": relative, "exists": False, "executable": False, "content_base64": ""}


def _read_limited(descriptor, limit):
    if limit < 0:
        raise ValidationError("The selected Git files exceed the snapshot byte limit.")
    chunks = []
    total = 0
    while True:
        chunk = os.read(descriptor, min(64 * 1024, limit - total + 1))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            raise ValidationError("The selected Git files exceed the snapshot byte limit.")


def _file_signature(metadata):
    return metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_mode & 0o111


def _selected_file_signature(root, relative):
    descriptor = _open_selected_file(root, relative)
    if descriptor is None:
        return None
    try:
        return _file_signature(os.fstat(descriptor))
    finally:
        os.close(descriptor)


def _parse_snapshot(raw, expected_paths):
    value = _parse_json_strict_with_limit(raw, GitWorkingTreeCaptureAdapter.MAX_SNAPSHOT_BYTES)
    if _canonical_json_with_limit(value, GitWorkingTreeCaptureAdapter.MAX_SNAPSHOT_BYTES) != raw:
        raise ValidationError("Git capture snapshot must use canonical JCS bytes.")
    _validate_snapshot_envelope(value)
    _validate_snapshot_inventory(value, expected_paths)
    _validate_snapshot_files(value, expected_paths)
    return value


def _validate_snapshot_envelope(value):
    fields = {"snapshot_version", "selected_paths", "snapshot_rules", "files"}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValidationError("Git capture snapshot envelope has an invalid shape.")
    if value["snapshot_version"] != GitWorkingTreeCaptureAdapter.SNAPSHOT_VERSION:
        raise ValidationError("Git capture snapshot version is unsupported.")
    if value["snapshot_rules"] != _snapshot_rules():
        raise ValidationError("Git capture snapshot rules changed.")


def _validate_snapshot_inventory(value, expected_paths):
    paths = value["selected_paths"]
    if not isinstance(paths, list) or tuple(paths) != tuple(expected_paths):
        raise ValidationError("Git capture snapshot path inventory changed.")


def _validate_snapshot_files(value, expected_paths):
    files = value.get("files")
    if not isinstance(files, list) or len(files) != len(expected_paths) or not all(isinstance(item, dict) for item in files):
        raise ValidationError("Git capture snapshot file entries do not match its inventory.")
    if tuple(item.get("path") for item in files) != tuple(expected_paths):
        raise ValidationError("Git capture snapshot file entries do not match its inventory.")
    total = 0
    for item in files:
        total += _validate_snapshot_entry(item)
        if total > GitWorkingTreeCaptureAdapter.MAX_FILE_CONTENT_BYTES:
            raise ValidationError("Git capture file contents exceed the aggregate byte limit.")


def _validate_snapshot_entry(item):
    if set(item) != {"path", "exists", "executable", "content_base64"}:
        raise ValidationError("Git capture snapshot entry has an invalid shape.")
    if type(item["exists"]) is not bool or type(item["executable"]) is not bool:
        raise ValidationError("Git capture file flags must be booleans.")
    decoded = _decode_snapshot_content(item["content_base64"])
    if not item["exists"] and (item["executable"] or decoded):
        raise ValidationError("Missing Git capture files cannot carry mode or content.")
    return len(decoded)


def _decode_snapshot_content(encoded):
    if not isinstance(encoded, str):
        raise ValidationError("Git capture file contents must be base64 text.")
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValidationError("Git capture file contents must be valid base64.") from exc
    if len(decoded) > GitWorkingTreeCaptureAdapter.MAX_FILE_CONTENT_BYTES:
        raise ValidationError("Git capture file content exceeds the per-file byte limit.")
    return decoded


def _materialize_snapshot(manifest, root):
    root.mkdir()
    for item in manifest["files"]:
        if not item["exists"]:
            continue
        path = root / item["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(base64.b64decode(item["content_base64"], validate=True))
        path.chmod(0o755 if item["executable"] else 0o644)


def _snapshot_rules():
    return {
        "serialization_profile": SERIALIZATION_PROFILE,
        "max_snapshot_bytes": GitWorkingTreeCaptureAdapter.MAX_SNAPSHOT_BYTES,
        "max_file_content_bytes": GitWorkingTreeCaptureAdapter.MAX_FILE_CONTENT_BYTES,
        "entries": "selected regular files only; missing files are explicit",
        "mode": "regular-file executable bit",
        "symlinks": "rejected",
    }


@dataclass(frozen=True)
class CaptureJournal:
    idempotency_key: str
    request_sha256: str
    state: CaptureState
    before_artifact_sha256: str
    packet_artifact_sha256: str
    after_artifact_sha256: str | None
    expected_parent_sha256: str | None
    outcome: Mapping[str, Any]
    actor: Mapping[str, Any]
    host_lease_id: str
    committed_event_sha256: str | None


@dataclass(frozen=True)
class Reconciliation:
    status: str
    observed_artifact_sha256: str


@dataclass(frozen=True)
class CaptureRequest:
    key: str
    actor: Mapping[str, Any]
    packet_sha256: str
    parent_sha256: str | None

    def __post_init__(self):
        _validate_capture_request(self)
        actor = freeze_json(self.actor)
        object.__setattr__(self, "actor", actor)

    def as_mapping(self):
        return {"key": self.key, "actor": _plain(self.actor), "packet_sha256": self.packet_sha256, "parent_sha256": self.parent_sha256}


def capture_logical_edit(
    store, adapter: WorkspaceCaptureAdapter, *, packet: Any,
    edit: Callable[[], Any], idempotency_key: str, expected_parent_sha256: str | None,
) -> CaptureJournal:
    """Journal before/callback/after; unknown or failed outcomes never complete."""
    request = _capture_request(_admitted_actor(adapter), packet, idempotency_key, expected_parent_sha256)
    prior = store.capture_operation(idempotency_key)
    if prior is not None:
        return _retry_capture(prior, request)
    host_lease = _acquire_host_lease(adapter, idempotency_key)
    try:
        _prepare_capture(store, adapter, request, packet, expected_parent_sha256, host_lease)
    except BaseException:
        if _release_host_lease(adapter, host_lease):
            store.release_capture_lease(idempotency_key)
        raise
    _execute_capture_edit(store, adapter, idempotency_key, edit, host_lease)
    return _publish_capture_result(store, adapter, idempotency_key, expected_parent_sha256, host_lease)


def _prepare_capture(store, adapter, request, packet, expected_parent_sha256, host_lease):
    before = _snapshot(adapter)
    before_sha = store.put_artifact(before, "application/octet-stream")
    packet_sha = store.put_artifact(packet, "application/vnd.spec-relay.packet+json")
    mapping = request.as_mapping()
    store.begin_capture(request.key, mapping, before_sha, packet_sha, expected_parent_sha256, host_lease, mapping["actor"])
    if not _host_lease_valid(adapter, host_lease):
        store.set_capture_state(request.key, CaptureState.INCOMPLETE.value, before_sha,
                                _outcome_summary("lease_lost", before_sha))
        raise ConcurrentWriteError("The host workspace lease was lost before the edit began.")
    store.set_capture_state(request.key, CaptureState.CALLBACK_RUNNING.value, None, {})


def _execute_capture_edit(store, adapter, key, edit, host_lease):
    try:
        edit()
    except BaseException as callback_error:
        if not isinstance(callback_error, (KeyboardInterrupt, SystemExit)):
            after_sha = _record_observed_after(store, adapter, key)
            store.set_capture_state(
                key, CaptureState.INCOMPLETE.value, after_sha,
                _outcome_summary("callback_error", after_sha),
            )
            _release_capture_resources(store, adapter, key, host_lease)
        raise


def _publish_capture_result(store, adapter, key, expected_parent_sha256, host_lease):
    after_bytes = _snapshot(adapter)
    after_sha = store.put_artifact(after_bytes, "application/octet-stream")
    before_sha = store.capture_operation(key).before_artifact_sha256
    patch_sha, patch_artifact_sha = _store_observed_patch(
        store, adapter, store.read_artifact(before_sha), after_bytes,
    )
    outcome = _outcome_summary("completed", after_sha, patch_sha, patch_artifact_sha)
    store.set_capture_state(key, CaptureState.OUTCOME_OBSERVED.value, after_sha, outcome)
    try:
        if not _host_lease_valid(adapter, host_lease):
            store.set_capture_state(key, CaptureState.INCOMPLETE.value, after_sha,
                                    _outcome_summary("lease_lost", after_sha))
            raise ConcurrentWriteError("The host workspace lease was lost during the edit.")
        _check_workspace_parent(store, expected_parent_sha256)
        store.commit_capture(key, after_sha, outcome)
    except ConcurrentWriteError:
        if store.capture_operation(key).state == CaptureState.OUTCOME_OBSERVED:
            store.set_capture_state(key, CaptureState.INCOMPLETE.value, after_sha,
                                    _outcome_summary("capture_conflict", after_sha))
        _release_capture_resources(store, adapter, key, host_lease)
        raise
    if _release_host_lease(adapter, host_lease):
        store.finish_capture_cleanup(key)
    return store.capture_operation(key)


def _release_capture_resources(store, adapter, key, lease_id):
    if _release_host_lease(adapter, lease_id):
        store.release_capture_lease(key)


def reconcile_capture(store, adapter: WorkspaceCaptureAdapter, *, idempotency_key: str) -> Reconciliation:
    """Record current observed bytes after restart without replaying an unknown edit."""
    journal = store.capture_operation(idempotency_key)
    if journal is None:
        raise ValidationError("The capture operation does not exist.")
    _admitted_actor(adapter)
    observed_sha = _record_observed_after(store, adapter, idempotency_key)
    if journal.state == CaptureState.CLEANUP_PENDING:
        return _recover_published_capture(store, adapter, journal, idempotency_key, observed_sha)
    if journal.state in (CaptureState.BEGUN, CaptureState.CALLBACK_RUNNING):
        return _recover_observed_capture(
            store, adapter, journal, idempotency_key, observed_sha,
            CaptureState.UNKNOWN_AFTER_RESTART, "unknown_after_restart", persist_on_lease_loss=True,
        )
    if journal.state in (CaptureState.INCOMPLETE, CaptureState.OUTCOME_OBSERVED, CaptureState.UNKNOWN_AFTER_RESTART):
        return _recover_observed_capture(
            store, adapter, journal, idempotency_key, observed_sha,
            CaptureState.RECONCILED, "observed_gap",
        )
    if journal.after_artifact_sha256:
        return Reconciliation("already_recorded", journal.after_artifact_sha256)
    raise ValidationError("Capture state cannot be reconciled safely.")


def _recover_published_capture(store, adapter, journal, key, observed_sha):
    if not _release_host_lease(adapter, journal.host_lease_id):
        return Reconciliation("cleanup_pending", observed_sha)
    store.finish_capture_cleanup(key)
    return Reconciliation("committed", observed_sha)


def _recover_observed_capture(store, adapter, journal, key, observed_sha, state, category,
                              *, persist_on_lease_loss=False):
    if not _release_host_lease(adapter, journal.host_lease_id):
        if persist_on_lease_loss:
            store.set_capture_state(key, state.value, observed_sha, _outcome_summary(category, observed_sha))
        return Reconciliation("cleanup_pending", observed_sha)
    store.set_capture_state(key, state.value, observed_sha, _outcome_summary(category, observed_sha))
    store.release_capture_lease(key)
    return Reconciliation(category, observed_sha)


def _capture_request(actor, packet, key, parent):
    packet_sha = sha256_bytes(canonical_json(packet)) if not isinstance(packet, bytes) else sha256_bytes(packet)
    return CaptureRequest(key, actor, packet_sha, parent)


def _validate_capture_request(request):
    if not isinstance(request.key, str) or not request.key.strip():
        raise ValidationError("Capture idempotency key must be non-empty text.")
    if not _is_digest(request.packet_sha256) or (request.parent_sha256 is not None and not _is_digest(request.parent_sha256)):
        raise ValidationError("Capture request needs exact packet and optional parent digests.")
    _validate_capture_actor(request.actor)


def _validate_capture_actor(raw_actor):
    actor = freeze_json(raw_actor)
    if not isinstance(actor, Mapping) or set(actor) != {"principal_id", "issuer"}:
        raise ValidationError("Capture actor provenance needs principal and issuer identifiers.")
    if not all(isinstance(actor.get(field), str) and actor[field].strip() for field in ("principal_id", "issuer")):
        raise ValidationError("Capture actor provenance needs principal and issuer identifiers.")


def _retry_capture(prior, request):
    if prior.request_sha256 != sha256_json(request.as_mapping()):
        raise ConcurrentWriteError("The capture key already names a different request.")
    if prior.state == CaptureState.COMMITTED:
        return prior
    raise ConcurrentWriteError("The capture outcome is incomplete and requires reconciliation.")


def _snapshot(adapter):
    try:
        value = adapter.snapshot()
    except Exception as exc:
        raise ValidationError("The host capture adapter could not snapshot the workspace.") from exc
    if not isinstance(value, bytes):
        raise ValidationError("Workspace snapshots must return immutable bytes.")
    return value


def _acquire_host_lease(adapter, operation_id):
    acquire = getattr(adapter, "acquire_edit_lease", None)
    valid = getattr(adapter, "edit_lease_valid", None)
    release = getattr(adapter, "release_edit_lease", None)
    if not callable(acquire) or not callable(valid) or not callable(release):
        raise ValidationError("Capture requires a host adapter with an exclusive edit lease.")
    try:
        lease = acquire(operation_id)
    except Exception as exc:
        raise ConcurrentWriteError("The host workspace lease could not be acquired.") from exc
    if not isinstance(lease, str) or not lease.strip():
        raise ConcurrentWriteError("The host workspace lease is invalid.")
    return lease


def _admitted_actor(adapter):
    try:
        actor = adapter.admitted_actor()
    except Exception as exc:
        raise ValidationError("Capture requires an admitted host actor context.") from exc
    if not isinstance(actor, Mapping) or not all(isinstance(actor.get(field), str) and actor[field].strip() for field in ("principal_id", "issuer")):
        raise ValidationError("Capture requires an admitted host actor context.")
    return {"principal_id": actor["principal_id"], "issuer": actor["issuer"]}


def _host_lease_valid(adapter, lease_id):
    try:
        return adapter.edit_lease_valid(lease_id) is True
    except Exception:
        return False


def _release_host_lease(adapter, lease_id):
    try:
        result = adapter.release_edit_lease(lease_id)
    except Exception:
        # The durable journal remains incomplete if the host cannot release.
        return False
    return result is not False


def _record_observed_after(store, adapter, key):
    return store.put_artifact(_snapshot(adapter), "application/octet-stream")


def _check_workspace_parent(store, expected):
    current = store.read_head("workspace")
    current_sha = current.digest if current else None
    if current_sha != expected:
        raise ConcurrentWriteError("The workspace head changed during capture.")


def _outcome_summary(category, after_sha, patch_sha=None, patch_artifact_sha=None):
    if category not in {"completed", "callback_error", "lease_lost", "capture_conflict", "unknown_after_restart", "observed_gap"} or not _is_digest(after_sha):
        raise ValidationError("Capture outcomes use a fixed category and observed workspace artifact.")
    summary = {"category": category, "workspace_artifact_sha256": after_sha}
    if patch_sha is not None:
        if category != "completed" or not _is_digest(patch_sha):
            raise ValidationError("A patch identity is allowed only for a completed capture.")
        summary["patch_sha256"] = patch_sha
    if patch_artifact_sha is not None:
        if patch_artifact_sha != patch_sha:
            raise ValidationError("A retained Git patch artifact must match its patch digest.")
        summary["patch_artifact_sha256"] = patch_artifact_sha
    return summary


def _store_observed_patch(store, adapter, before, after):
    patch_provider = getattr(adapter, "patch_bytes", None)
    if callable(patch_provider):
        return _store_patch_bytes(store, patch_provider, before, after)
    return None, None


def _store_patch_bytes(store, provider, before, after):
    try:
        content = provider(before, after)
    except Exception as exc:
        raise ValidationError("The host capture adapter could not identify its observed patch.") from exc
    if content is None:
        return None, None
    if not isinstance(content, bytes):
        raise ValidationError("Git patch providers must return immutable patch bytes.")
    digest = store.put_artifact(content, "application/vnd.git.binary-patch")
    return digest, digest


def _actor_identity(actor):
    return sha256_json(dict(actor))


def _is_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _plain(value):
    return json_value(value)
