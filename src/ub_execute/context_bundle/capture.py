"""Durable checkpointed capture for one logical workspace edit."""

from dataclasses import dataclass, field
from enum import StrEnum
import base64
import fcntl
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tempfile
from typing import Any, Callable, Mapping, Protocol
import uuid

from .errors import ConcurrentWriteError, DigestMismatchError, ValidationError
from .identity import (
    MAX_CAPTURE_JSON_BYTES, SERIALIZATION_PROFILE, _canonical_json_with_limit,
    _parse_json_strict_with_limit, canonical_json, context_identity_sha256,
    CanonicalRecord, canonical_record_sha256, freeze_json, json_value, sha256_bytes,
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


class CapturePolicyDenied(ValidationError):
    """A fixed-category rejection that does not expose denied content."""


class WorkspaceCaptureAdapter(Protocol):
    """Host-composed capture adapter; actor labels are not identity proof."""

    def snapshot(self) -> bytes: ...
    def snapshot_for_policy(self, expected_identity: "CapturePolicyIdentity") -> bytes: ...
    def capture_policy_identity(self) -> "CapturePolicyIdentity": ...
    def admitted_actor(self) -> Mapping[str, Any]: ...
    def acquire_edit_lease(self, operation_id: str) -> str: ...
    def edit_lease_valid(self, lease_id: str) -> bool: ...
    def release_edit_lease(self, lease_id: str) -> None: ...
    def acquire_recovery_lease(self, ticket_id: str, generation: int, owner_nonce: str) -> str: ...
    def recovery_lease_valid(self, ticket_id: str, generation: int, owner_nonce: str) -> bool: ...
    def recovery_lease_cleanup_ready(self, ticket_id: str, generation: int, owner_nonce: str) -> bool: ...
    def mark_recovery_cleanup_ready(self, ticket_id: str, generation: int, owner_nonce: str) -> bool: ...
    def recovery_lease_restore_owner(self, ticket_id: str, generation: int, owner_nonce: str) -> bool: ...
    def release_recovery_lease(self, ticket_id: str, generation: int, owner_nonce: str) -> bool: ...
    def patch_bytes(self, before: bytes, after: bytes) -> bytes | None: ...


@dataclass(frozen=True)
class CapturePolicyIdentity:
    policy_id: str
    version: str
    policy_sha256: str

    def __post_init__(self):
        if not all(isinstance(value, str) and value.strip() for value in (self.policy_id, self.version)) or not _is_digest(self.policy_sha256):
            raise ValidationError("Capture policy identity needs a version and full SHA-256 digest.")


class CaptureExclusionPolicy(Protocol):
    def identity(self) -> CapturePolicyIdentity: ...
    def admit_paths(self, requested: tuple[str, ...]) -> bool: ...
    def admit_packet(self, packet: bytes) -> bool: ...
    def admit_file(self, path: str, content: bytes) -> bool: ...


@dataclass(frozen=True)
class ExplicitBaselineCapturePolicy:
    """Admit only the exact paths selected by the host for baseline capture.

    This policy does not inspect content for secrets. The host must approve
    every selected path before it constructs the policy.
    """

    policy_id: str
    allowed_paths: tuple[str, ...]
    _policy_identity: CapturePolicyIdentity = field(init=False, repr=False)
    _allowed: frozenset[str] = field(init=False, repr=False)

    def __post_init__(self):
        from .baseline import _validate_repo_path

        if (not isinstance(self.policy_id, str) or not self.policy_id.strip()
                or len(self.policy_id) > 128 or not isinstance(self.allowed_paths, tuple)
                or not self.allowed_paths or len(self.allowed_paths) > 250000):
            raise ValidationError("Baseline policy needs an ID and explicit bounded paths.")
        for path in self.allowed_paths:
            if (not isinstance(path, str) or "\x00" in path or str(PurePosixPath(path)) != path
                    or any(part.casefold() == ".git" for part in PurePosixPath(path).parts)):
                raise ValidationError("Baseline policy paths must be normalized repository paths.")
            _validate_repo_path(path)
        paths = tuple(sorted(self.allowed_paths))
        if len(paths) != len(set(paths)):
            raise ValidationError("Baseline policy paths must be unique.")
        body = {"schema": "explicit-baseline-capture-policy-v1", "policy_id": self.policy_id,
                "allowed_paths": list(paths)}
        digest = sha256_bytes(_canonical_json_with_limit(body, 64 * 1024 * 1024))
        object.__setattr__(self, "allowed_paths", paths)
        object.__setattr__(self, "_allowed", frozenset(paths))
        object.__setattr__(self, "_policy_identity", CapturePolicyIdentity(self.policy_id, "1", digest))

    def identity(self):
        return self._policy_identity

    def admit_paths(self, requested):
        return (isinstance(requested, tuple) and bool(requested)
                and all(isinstance(path, str) and path in self._allowed for path in requested))

    def admit_file(self, path, content):
        return isinstance(content, bytes) and self.admit_paths((path,))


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

    def __init__(self, repo_root: str | Path, selected_paths, actor_provider: Callable[[], Mapping[str, Any]], *, exclusion_policy: CaptureExclusionPolicy | None = None):
        self.root = Path(repo_root).resolve()
        if not self.root.is_dir():
            raise ValidationError("Git capture requires an existing working tree.")
        self.paths = _selected_git_paths(selected_paths)
        if not callable(actor_provider):
            raise ValidationError("Git capture needs a host-composed actor provider.")
        self._actor_provider = actor_provider
        self._exclusion_policy = exclusion_policy
        git_dir = _git_path(self.root, "--git-dir")
        self._lock_path = (self.root / git_dir).resolve() if not Path(git_dir).is_absolute() else Path(git_dir).resolve()
        self._lock_path = self._lock_path / "spec-relay-capture.lock"
        self._leases = {}
        self._recovery_handles = {}

    def snapshot(self) -> bytes:
        policy = self._capture_policy(required=False)
        return self._snapshot_with_policy(policy)

    def snapshot_for_policy(self, expected_identity: CapturePolicyIdentity) -> bytes:
        """Snapshot only when the current host policy matches the journal."""
        policy = self._capture_policy(required=True)
        return self._snapshot_with_policy(policy, expected_identity)

    def capture_policy_identity(self) -> CapturePolicyIdentity:
        """Check current policy identity and inventory before reading artifacts."""
        policy = self._capture_policy(required=True)
        if policy.admit_paths(self.paths) is not True:
            raise CapturePolicyDenied("The host capture policy denied the selected path inventory.")
        return policy.identity()

    def _snapshot_with_policy(self, policy, expected_identity=None):
        identity = policy.identity() if policy is not None else None
        if expected_identity is not None and identity != expected_identity:
            raise CapturePolicyDenied("The host capture policy does not match the saved operation.")
        if policy is not None and policy.admit_paths(self.paths) is not True:
            raise CapturePolicyDenied("The host capture policy denied the selected path inventory.")
        files = _snapshot_selected_files(
            self.root, self.paths, policy, self.MAX_FILE_CONTENT_BYTES,
        )
        if policy is not None and policy.identity() != identity:
            raise CapturePolicyDenied("The host capture policy changed during the snapshot.")
        manifest = {
            "snapshot_version": self.SNAPSHOT_VERSION,
            "selected_paths": list(self.paths),
            "snapshot_rules": _snapshot_rules(),
            "files": files,
        }
        encoded = _canonical_json_with_limit(manifest, self.MAX_SNAPSHOT_BYTES)
        return encoded

    def _capture_policy(self, *, required):
        policy = self._exclusion_policy
        if policy is None:
            if required:
                raise ValidationError("Git capture requires a host-composed exclusion policy.")
            return None
        if not all(callable(getattr(policy, name, None)) for name in ("identity", "admit_paths", "admit_packet", "admit_file")):
            raise ValidationError("The host capture exclusion policy is incomplete.")
        identity = policy.identity()
        if not isinstance(identity, CapturePolicyIdentity):
            raise ValidationError("The capture policy identity must be a trusted typed value.")
        return policy

    def admit_packet(self, packet: bytes):
        policy = self._capture_policy(required=True)
        if policy.admit_paths(self.paths) is not True or policy.admit_packet(packet) is not True:
            raise CapturePolicyDenied("The host capture policy denied the request.")
        return policy.identity()

    def admitted_actor(self) -> Mapping[str, Any]:
        return self._actor_provider()

    def acquire_edit_lease(self, operation_id: str) -> str:
        if not isinstance(operation_id, str) or not operation_id.strip():
            raise ConcurrentWriteError("A Git capture lease needs an operation ID.")
        handle = self._open_capture_lock()
        opened = self._lock_and_verify_resource(handle)
        lease_id = f"{uuid.uuid4().hex}:{opened.st_dev}:{opened.st_ino}"
        self._leases[lease_id] = (handle, opened.st_dev, opened.st_ino)
        return lease_id

    def acquire_recovery_lease(self, ticket_id: str, generation: int, owner_nonce: str) -> str:
        """Acquire the exact durable ticket while the store holds its writer fence."""
        device, inode = _recovery_ticket_resource(ticket_id)
        _validate_recovery_ticket_owner(generation, owner_nonce)
        if self._reuse_local_recovery_lease(ticket_id, generation, owner_nonce, device, inode):
            return ticket_id
        handle = self._open_recovery_ticket_handle(device, inode)
        self._leases[ticket_id] = (handle, device, inode)
        self._recovery_handles[ticket_id] = (generation, owner_nonce, "active")
        return ticket_id

    def _reuse_local_recovery_lease(self, ticket_id, generation, owner_nonce, device, inode):
        existing = self._leases.get(ticket_id)
        if existing is None or not self.edit_lease_valid(ticket_id):
            return False
        opened = os.fstat(existing[0].fileno())
        if (opened.st_dev, opened.st_ino) != (device, inode):
            raise ConcurrentWriteError("The recovery ticket no longer names its original Git lock resource.")
        local = self._recovery_handles.get(ticket_id)
        if local is not None:
            if local[:2] != (generation, owner_nonce):
                raise ConcurrentWriteError("Another local recovery call owns this ticket.")
            if local[2] in {"active", "cleanup_ready"}:
                return True
        self._recovery_handles[ticket_id] = (generation, owner_nonce, "active")
        return True

    def _open_recovery_ticket_handle(self, device, inode):
        handle = self._open_capture_lock()
        try:
            _verify_recovery_lock_before_acquire(handle, self._lock_path, device, inode)
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            _verify_recovery_lock_after_acquire(handle, self._lock_path, device, inode)
        except OSError as exc:
            try:
                handle.close()
            finally:
                raise ConcurrentWriteError("Another local capture owns the Git working tree.") from exc
        except BaseException:
            try:
                handle.close()
            finally:
                raise
        return handle

    def recovery_lease_valid(self, ticket_id: str, generation: int, owner_nonce: str) -> bool:
        current = self._recovery_handles.get(ticket_id)
        return current in {
            (generation, owner_nonce, "active"),
            (generation, owner_nonce, "cleanup_ready"),
        } and self.edit_lease_valid(ticket_id)

    def recovery_lease_cleanup_ready(self, ticket_id: str, generation: int, owner_nonce: str) -> bool:
        return (self._recovery_handles.get(ticket_id) == (generation, owner_nonce, "cleanup_ready")
                and self.edit_lease_valid(ticket_id))

    def mark_recovery_cleanup_ready(self, ticket_id: str, generation: int, owner_nonce: str) -> bool:
        current = self._recovery_handles.get(ticket_id)
        if current == (generation, owner_nonce, "cleanup_ready"):
            return self.edit_lease_valid(ticket_id)
        if current != (generation, owner_nonce, "active") or not self.edit_lease_valid(ticket_id):
            return False
        self._recovery_handles[ticket_id] = (generation, owner_nonce, "cleanup_ready")
        return True

    def recovery_lease_restore_owner(self, ticket_id: str, generation: int, owner_nonce: str) -> bool:
        current = self._recovery_handles.get(ticket_id)
        if current is None or current[0] != generation or current[2] != "active":
            return False
        if not self.edit_lease_valid(ticket_id):
            return False
        self._recovery_handles[ticket_id] = (generation, owner_nonce, "active")
        return True

    def release_recovery_lease(self, ticket_id: str, generation: int, owner_nonce: str) -> bool:
        if self._recovery_handles.get(ticket_id) not in {
            (generation, owner_nonce, "active"),
            (generation, owner_nonce, "cleanup_ready"),
        }:
            return False
        self._recovery_handles[ticket_id] = (generation, owner_nonce, "cleanup")
        released = self.release_edit_lease(ticket_id)
        if released:
            self._recovery_handles.pop(ticket_id, None)
        return released

    def _open_capture_lock(self):
        flags = os.O_CREAT | os.O_RDWR | _required_open_flag("O_NOFOLLOW")
        try:
            descriptor = os.open(self._lock_path, flags, 0o600)
            return os.fdopen(descriptor, "r+b")
        except OSError as exc:
            raise ConcurrentWriteError("The Git capture lock path is unavailable or unsafe.") from exc

    def _lock_and_verify_resource(self, handle):
        try:
            return self._acquire_verified_git_lock(handle)
        except OSError as exc:
            handle.close()
            raise ConcurrentWriteError("Another local capture owns the Git working tree.") from exc
        except BaseException:
            handle.close()
            raise

    def _acquire_verified_git_lock(self, handle):
        opened = os.fstat(handle.fileno())
        current = os.lstat(self._lock_path)
        _require_regular_git_lock(opened, current)
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = os.lstat(self._lock_path)
        _require_unchanged_git_lock(opened, current)
        return opened

    def edit_lease_valid(self, lease_id: str) -> bool:
        current = self._leases.get(lease_id)
        if current is None:
            return False
        handle, device, inode = current
        if handle.closed:
            return False
        try:
            opened, named = os.fstat(handle.fileno()), os.lstat(self._lock_path)
        except OSError:
            return False
        return (opened.st_dev, opened.st_ino) == (device, inode) == (named.st_dev, named.st_ino)

    def release_edit_lease(self, lease_id: str) -> bool:
        current = self._leases.get(lease_id)
        if current is None:
            return False
        recovery = self._recovery_handles.get(lease_id)
        if recovery is not None and recovery[2] != "cleanup":
            return False
        handle, _, _ = current
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            handle.close()
        except OSError:
            return False
        self._leases.pop(lease_id, None)
        return True

    def lease_resource_matches(self, old_lease_id: str, recovery_lease_id: str) -> bool:
        try:
            old_device, old_inode = map(int, old_lease_id.rsplit(":", 2)[1:])
            new_device, new_inode = map(int, recovery_lease_id.rsplit(":", 2)[1:])
        except (ValueError, IndexError):
            return False
        try:
            current = os.lstat(self._lock_path)
        except OSError:
            return False
        return (old_device, old_inode) == (new_device, new_inode) == (current.st_dev, current.st_ino)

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


def _recovery_ticket_resource(ticket_id):
    try:
        label, device_text, inode_text = ticket_id.rsplit(":", 2)
        uuid.UUID(hex=label)
        device, inode = int(device_text), int(inode_text)
        if device < 0 or inode <= 0:
            raise ValueError
    except (AttributeError, TypeError, ValueError) as exc:
        raise ConcurrentWriteError("The recovery ticket has no valid lock resource identity.") from exc
    return device, inode


def _validate_recovery_ticket_owner(generation, owner_nonce):
    if type(generation) is not int or generation < 0 or not isinstance(owner_nonce, str) or not owner_nonce:
        raise ConcurrentWriteError("The recovery ticket owner is invalid.")


def _snapshot_selected_files(root, paths, policy, max_file_bytes):
    files = []
    total_bytes = 0
    for relative in paths:
        entry, content = _snapshot_file(root, relative, max_file_bytes - total_bytes)
        if entry["exists"] and policy is not None and policy.admit_file(relative, content) is not True:
            raise CapturePolicyDenied("The host capture policy denied a selected file.")
        total_bytes += len(content)
        files.append(entry)
    return files


def _snapshot_file(root, relative, remaining_bytes):
    descriptor = _open_selected_file(root, relative)
    if descriptor is None:
        return _missing_snapshot_entry(relative), b""
    try:
        initial = os.fstat(descriptor)
        if not stat.S_ISREG(initial.st_mode):
            raise ValidationError("Git capture supports regular files only.")
        if initial.st_size > remaining_bytes:
            raise ValidationError("The selected Git files exceed the snapshot byte limit.")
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
    }, content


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
    if not isinstance(value, int) or value == 0:
        raise ValidationError("Git capture requires no-follow directory and file opens.")
    return value


def _require_regular_git_lock(opened, named):
    if not stat.S_ISREG(opened.st_mode):
        raise ConcurrentWriteError("The Git capture lock path changed during acquisition.")
    if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
        raise ConcurrentWriteError("The Git capture lock path changed during acquisition.")


def _require_unchanged_git_lock(opened, named):
    if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
        raise ConcurrentWriteError("The Git capture lock path changed during acquisition.")


def _git_lock_stats(handle, lock_path):
    opened = os.fstat(handle.fileno())
    named = os.lstat(lock_path)
    return opened, named


def _verify_recovery_lock_before_acquire(handle, lock_path, device, inode):
    opened, named = _git_lock_stats(handle, lock_path)
    _require_regular_git_lock(opened, named)
    if (opened.st_dev, opened.st_ino) != (device, inode):
        raise ConcurrentWriteError("The recovery ticket lock resource changed.")


def _verify_recovery_lock_after_acquire(handle, lock_path, device, inode):
    opened, named = _git_lock_stats(handle, lock_path)
    _require_unchanged_git_lock(opened, named)
    if (opened.st_dev, opened.st_ino) != (device, inode):
        raise ConcurrentWriteError("The recovery ticket lock resource changed during acquisition.")


def _missing_snapshot_entry(relative):
    return {"path": relative, "exists": False, "executable": False, "content_base64": ""}


def _read_limited(descriptor, limit):
    if limit < 0:
        raise ValidationError("The selected Git files exceed the snapshot byte limit.")
    chunks = []
    total = 0
    while True:
        chunk = os.read(descriptor, min(64 * 1024, limit - total))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            raise ValidationError("The selected Git files exceed the snapshot byte limit.")


def _file_signature(metadata):
    return (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns,
            metadata.st_ctime_ns, metadata.st_mode & 0o111)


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
    if expected_paths is None:
        expected_paths = _snapshot_paths(value)
    _validate_snapshot_inventory(value, expected_paths)
    _validate_snapshot_files(value, expected_paths)
    return value


def _snapshot_paths(value):
    paths = value.get("selected_paths")
    normalized = _selected_git_paths(paths)
    if list(normalized) != paths:
        raise ValidationError("Git capture snapshot path inventory is not canonical.")
    return normalized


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
    """Materialize a manifest already checked by `_parse_snapshot`."""
    root.mkdir()
    for item in manifest["files"]:
        if not item["exists"]:
            continue
        path = root / item["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(base64.b64decode(item["content_base64"]))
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
    capture_policy: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        object.__setattr__(self, "capture_policy", freeze_json(self.capture_policy))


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
    policy_identity: CapturePolicyIdentity | None = None

    def __post_init__(self):
        _validate_capture_request(self)
        if not isinstance(self.policy_identity, CapturePolicyIdentity):
            raise ValidationError("Capture requests need a host-composed policy identity.")
        actor = freeze_json(self.actor)
        object.__setattr__(self, "actor", actor)

    def as_mapping(self):
        return {"identity_version": 3, "key": self.key, "actor": _plain(self.actor),
                "actor_provenance_sha256": context_identity_sha256("actor_provenance", _plain(self.actor)),
                "packet_sha256": self.packet_sha256, "parent_sha256": self.parent_sha256,
                "capture_policy": self.policy_identity.__dict__}


def capture_logical_edit(
    store, adapter: WorkspaceCaptureAdapter, *, packet: Any,
    edit: Callable[[], Any], idempotency_key: str, expected_parent_sha256: str | None,
) -> CaptureJournal:
    """Journal before/callback/after; unknown or failed outcomes never complete."""
    packet_bytes = packet if isinstance(packet, bytes) else canonical_json(packet)
    policy_identity = _admit_packet(adapter, packet_bytes)
    request = _capture_request(_admitted_actor(adapter), packet_bytes, idempotency_key, expected_parent_sha256, policy_identity)
    prior = store.capture_operation(idempotency_key)
    if prior is not None:
        return _retry_capture(prior, request)
    host_lease = _acquire_host_lease(adapter, idempotency_key)
    try:
        _prepare_capture(store, adapter, request, packet_bytes, expected_parent_sha256, host_lease, policy_identity)
    except BaseException:
        released = _release_host_lease(adapter, host_lease)
        journal = store.capture_operation(idempotency_key)
        same_resource = getattr(adapter, "lease_resource_matches", None)
        if (released and journal is not None and journal.state == CaptureState.INCOMPLETE
                and (not callable(same_resource) or same_resource(host_lease, host_lease) is True)):
            store.finish_capture_failure_cleanup(idempotency_key)
        raise
    _execute_capture_edit(store, adapter, idempotency_key, edit, host_lease, policy_identity)
    return _publish_capture_result(store, adapter, idempotency_key, expected_parent_sha256, host_lease, policy_identity)


def _prepare_capture(store, adapter, request, packet, expected_parent_sha256, host_lease, policy_identity):
    before = _snapshot(adapter, policy_identity)
    before_sha = store.put_artifact(before, "application/octet-stream")
    packet_sha = store.put_artifact(packet, "application/vnd.spec-relay.packet+json")
    mapping = request.as_mapping()
    store.begin_capture(request.key, mapping, before_sha, packet_sha, expected_parent_sha256, host_lease, mapping["actor"])
    if not _host_lease_valid(adapter, host_lease):
        store.observe_capture(
            request.key, expected_state=CaptureState.BEGUN.value,
            next_state=CaptureState.INCOMPLETE.value, after_sha=before_sha,
            category="lease_lost", policy_identity=policy_identity.__dict__,
        )
        raise ConcurrentWriteError("The host workspace lease was lost before the edit began.")
    store.set_capture_state(request.key, CaptureState.CALLBACK_RUNNING.value, None, {})


def _execute_capture_edit(store, adapter, key, edit, host_lease, policy_identity):
    try:
        edit()
    except BaseException as callback_error:
        if not isinstance(callback_error, (KeyboardInterrupt, SystemExit)):
            journal = store.capture_operation(key)
            before = store.read_artifact(journal.before_artifact_sha256)
            if not _host_lease_valid(adapter, host_lease):
                store.observe_capture(
                    key, expected_state=CaptureState.CALLBACK_RUNNING.value,
                    next_state=CaptureState.INCOMPLETE.value, after_sha=None,
                    category="lease_lost", policy_identity=policy_identity.__dict__,
                )
                _release_capture_resources(store, adapter, key, host_lease)
                raise
            try:
                after = _snapshot(adapter, policy_identity)
            except CapturePolicyDenied:
                store.observe_capture(
                    key, expected_state=CaptureState.CALLBACK_RUNNING.value,
                    next_state=CaptureState.INCOMPLETE.value, after_sha=None,
                    category="observation_blocked_by_policy", policy_identity=policy_identity.__dict__,
                )
                _release_capture_resources(store, adapter, key, host_lease)
                raise
            except BaseException:
                _release_host_lease(adapter, host_lease)
                raise
            after_sha = store.put_artifact(after, "application/octet-stream")
            patch_sha, _ = _store_observed_patch(store, adapter, before, after)
            store.observe_capture(
                key, expected_state=CaptureState.CALLBACK_RUNNING.value,
                next_state=CaptureState.INCOMPLETE.value, after_sha=after_sha,
                category="callback_error", patch_sha=patch_sha,
                patch_unavailable=_patch_unavailable(adapter),
                policy_identity=policy_identity.__dict__,
            )
            _release_capture_resources(store, adapter, key, host_lease)
        raise


def _publish_capture_result(store, adapter, key, expected_parent_sha256, host_lease, policy_identity):
    _require_capture_lease_before_snapshot(store, adapter, key, host_lease, policy_identity)
    after_bytes = _observe_capture_after_snapshot(store, adapter, key, host_lease, policy_identity)
    after_sha = store.put_artifact(after_bytes, "application/octet-stream")
    before_sha = store.capture_operation(key).before_artifact_sha256
    patch_sha, patch_artifact_sha = _store_observed_patch(
        store, adapter, store.read_artifact(before_sha), after_bytes,
    )
    outcome = _outcome_summary("completed", after_sha, patch_sha, patch_artifact_sha)
    store.set_capture_state(key, CaptureState.OUTCOME_OBSERVED.value, after_sha, outcome)
    try:
        if not _host_lease_valid(adapter, host_lease):
            store.observe_capture(
                key, expected_state=CaptureState.OUTCOME_OBSERVED.value,
                next_state=CaptureState.INCOMPLETE.value, after_sha=after_sha,
                category="lease_lost", patch_sha=patch_sha,
                patch_unavailable=_patch_unavailable(adapter),
                policy_identity=policy_identity.__dict__,
            )
            raise ConcurrentWriteError("The host workspace lease was lost during the edit.")
        _check_workspace_parent(store, expected_parent_sha256)
        store.commit_capture(key, after_sha, outcome)
    except ConcurrentWriteError:
        if store.capture_operation(key).state == CaptureState.OUTCOME_OBSERVED:
            store.observe_capture(
                key, expected_state=CaptureState.OUTCOME_OBSERVED.value,
                next_state=CaptureState.INCOMPLETE.value, after_sha=after_sha,
                category="capture_conflict", patch_sha=patch_sha,
                patch_unavailable=_patch_unavailable(adapter),
                policy_identity=policy_identity.__dict__,
            )
        _release_capture_resources(store, adapter, key, host_lease)
        raise
    except BaseException:
        _release_host_lease(adapter, host_lease)
        raise
    if (_release_host_lease(adapter, host_lease)
            and _same_capture_lock_resource(adapter, host_lease)):
        store.finish_capture_cleanup(key)
    return store.capture_operation(key)


def _require_capture_lease_before_snapshot(store, adapter, key, host_lease, policy_identity):
    if _host_lease_valid(adapter, host_lease):
        return
    store.observe_capture(
        key, expected_state=CaptureState.CALLBACK_RUNNING.value,
        next_state=CaptureState.INCOMPLETE.value, after_sha=None,
        category="lease_lost", policy_identity=policy_identity.__dict__,
    )
    _release_capture_resources(store, adapter, key, host_lease)
    raise ConcurrentWriteError("The host workspace lease was lost before the after-snapshot.")


def _observe_capture_after_snapshot(store, adapter, key, host_lease, policy_identity):
    try:
        return _snapshot(adapter, policy_identity)
    except CapturePolicyDenied:
        store.observe_capture(
            key, expected_state=CaptureState.CALLBACK_RUNNING.value,
            next_state=CaptureState.INCOMPLETE.value, after_sha=None,
            category="observation_blocked_by_policy", policy_identity=policy_identity.__dict__,
        )
        _release_capture_resources(store, adapter, key, host_lease)
        raise
    except BaseException:
        _release_host_lease(adapter, host_lease)
        raise


def _release_capture_resources(store, adapter, key, lease_id):
    if _release_host_lease(adapter, lease_id):
        if _same_capture_lock_resource(adapter, lease_id):
            store.finish_capture_failure_cleanup(key)


def _same_capture_lock_resource(adapter, lease_id, recovery_lease_id=None):
    check = getattr(adapter, "lease_resource_matches", None)
    other = lease_id if recovery_lease_id is None else recovery_lease_id
    return not callable(check) or check(lease_id, other) is True


def reconcile_capture(store, adapter: WorkspaceCaptureAdapter, *, idempotency_key: str) -> Reconciliation:
    """Record current observed bytes after restart without replaying an unknown edit."""
    journal = store.capture_operation(idempotency_key)
    if journal is None:
        raise ValidationError("The capture operation does not exist.")
    _admitted_actor(adapter)
    saved = _already_recorded_capture(journal)
    if saved is not None:
        return saved
    if isinstance(adapter, GitWorkingTreeCaptureAdapter) and callable(
        getattr(store, "reserve_capture_recovery_attempt", None)
    ):
        return _reconcile_git_capture(store, adapter, journal, idempotency_key)
    return _reconcile_legacy_capture(store, adapter, journal, idempotency_key)


def _reconcile_legacy_capture(store, adapter, journal, idempotency_key):
    pending = store.capture_pending_recovery(idempotency_key)
    result = _finish_pending_capture_recovery(store, adapter, journal, pending, idempotency_key)
    if result is not None:
        return result
    if journal.state == CaptureState.RECONCILED and pending is None:
        return _already_recorded_capture_result(journal)
    return _recover_capture_snapshot_legacy(store, adapter, journal, idempotency_key)


def _reconcile_git_capture(store, adapter, journal, key):
    unresolved = _unresolved_git_recovery_attempt(store, adapter, journal, key)
    if unresolved is not None and unresolved["phase"] == "acquired":
        if _recovery_cleanup_ready(adapter, unresolved):
            return _finish_ready_prepublication_cleanup(store, adapter, journal, key, unresolved)
    if unresolved is not None and unresolved["phase"] in {"release_pending", "retirement_proven"}:
        return _finish_git_recovery_attempt(store, adapter, journal, unresolved, key)
    result = _terminal_git_capture_result(store, journal, key, unresolved)
    if result is not None:
        return result
    return _run_git_recovery_generation(store, adapter, journal, key, unresolved)


def _recovery_cleanup_ready(adapter, attempt):
    check = getattr(adapter, "recovery_lease_cleanup_ready", None)
    return callable(check) and check(attempt["ticket_id"], attempt["generation"], attempt["owner_nonce"]) is True


def _finish_ready_prepublication_cleanup(store, adapter, journal, key, attempt):
    try:
        pending = store.mark_capture_recovery_release_pending(key, attempt, adapter)
        released = store.release_capture_recovery_attempt(key, pending, adapter, published=False)
    except (CapturePolicyDenied, ConcurrentWriteError, DigestMismatchError, ValidationError):
        raise
    except Exception:
        return Reconciliation("recovery_required", _capture_state_digest(journal))
    status = "recovery_required" if released else "cleanup_pending"
    return Reconciliation(status, _capture_state_digest(journal))


def _terminal_git_capture_result(store, journal, key, unresolved):
    if unresolved is not None or journal.state not in {CaptureState.RECONCILED, CaptureState.UNKNOWN_AFTER_RESTART}:
        return None
    pending = store.capture_pending_recovery(key)
    if pending is None:
        if _saved_recovery_after_sha(store, journal) is None:
            raise DigestMismatchError("The terminal capture state has no verified saved observation.")
        return _already_recorded_capture_result(journal)
    if pending[0] not in {"active", "release_pending"}:
        raise ConcurrentWriteError("The saved recovery fence is in an unsupported cleanup state.")
    return None


def _unresolved_git_recovery_attempt(store, adapter, journal, key):
    attempts = store.capture_recovery_attempts(key)
    unresolved = next(
        (item for item in reversed(attempts) if item["phase"] not in {"closed_prepublication", "closed_published"}),
        None,
    )
    if unresolved is not None:
        return unresolved
    return _import_pending_legacy_recovery_attempt(store, adapter, journal, key)


def _import_pending_legacy_recovery_attempt(store, adapter, journal, key):
    pending = store.capture_pending_recovery(key)
    if pending is None:
        return None
    if pending[0] == "active" and pending[1] is not None:
        raise ConcurrentWriteError("An active capture fence cannot publish a recovery ticket.")
    if pending[0] != "release_pending" or not pending[1]:
        return None
    _, inventory = _read_original_inventory(store, journal)
    _require_adapter_inventory(adapter, inventory)
    inventory_sha = _capture_inventory_sha256(key, inventory)
    origin_sha = _capture_origin_sha256(journal, inventory_sha)
    return store.import_legacy_capture_recovery_attempt(
        key, origin_sha256=origin_sha, inventory_sha256=inventory_sha,
    )


def _run_git_recovery_generation(store, adapter, journal, key, unresolved):
    acquired = None
    observing = False
    try:
        recovery = _prepare_git_recovery_generation(store, adapter, journal, key, unresolved)
        if _reserved_ticket_is_held(adapter, recovery.attempt):
            return _close_stranded_reserved_ticket(store, adapter, journal, key, recovery.attempt)
        acquired = store.acquire_capture_recovery_attempt(key, recovery.attempt, adapter)
        current = _current_recovery_operation(store, journal, acquired, recovery.inventory)
        observing = True
        after_sha, patch_sha, patch_unavailable = _observe_git_recovery(
            store, adapter, current, recovery,
        )
        status = store.recover_capture(
            key, expected_state=current.state.value,
            old_lease_id=current.host_lease_id, recovery_lease_id=acquired["ticket_id"],
            after_sha=after_sha, patch_sha=patch_sha,
            patch_unavailable=patch_unavailable, recovery_attempt=acquired,
        )
        published = _published_recovery_attempt(store, key, acquired["generation"])
        return _finish_git_recovery_attempt(store, adapter, store.capture_operation(key), published, key, status=status)
    except BaseException as exc:
        _cleanup_failed_git_recovery(store, adapter, key, acquired)
        if isinstance(exc, (CapturePolicyDenied, ConcurrentWriteError, DigestMismatchError)):
            raise
        if isinstance(exc, ValidationError) and not observing:
            raise
        if isinstance(exc, Exception):
            return Reconciliation("recovery_required", _capture_state_digest(journal))
        raise


@dataclass(frozen=True)
class _GitRecoveryGeneration:
    before: bytes
    inventory: tuple[str, ...]
    saved_after_sha256: str | None
    packet_bytes: bytes | None
    attempt: Mapping[str, Any]


def _prepare_git_recovery_generation(store, adapter, journal, key, unresolved):
    before, inventory = _read_original_inventory(store, journal)
    _require_adapter_inventory(adapter, inventory)
    saved_after = _saved_recovery_after_sha(store, journal)
    if (journal.state in {CaptureState.UNKNOWN_AFTER_RESTART, CaptureState.RECONCILED}
            and saved_after is None):
        raise DigestMismatchError("The terminal capture state has no verified saved observation.")
    packet_bytes = None
    if saved_after is None:
        _, packet_bytes = _admit_recovery_policy(store, adapter, journal)
    inventory_sha = _capture_inventory_sha256(key, inventory)
    origin_sha = _capture_origin_sha256(journal, inventory_sha)
    attempt = unresolved or store.reserve_capture_recovery_attempt(
        key, origin_sha256=origin_sha, inventory_sha256=inventory_sha,
    )
    _validate_recovery_attempt_origin(attempt, journal, origin_sha, inventory_sha)
    if attempt["phase"] not in {"reserved", "acquired", "retirement_proven"}:
        raise ConcurrentWriteError("The capture recovery generation is not available.")
    return _GitRecoveryGeneration(before, inventory, saved_after, packet_bytes, attempt)


def _reserved_ticket_is_held(adapter, attempt):
    return attempt["phase"] == "reserved" and adapter.recovery_lease_valid(
        attempt["ticket_id"], attempt["generation"], attempt["owner_nonce"],
    )


def _close_stranded_reserved_ticket(store, adapter, journal, key, attempt):
    pending = store.mark_capture_recovery_release_pending(key, attempt, adapter)
    released = store.release_capture_recovery_attempt(key, pending, adapter, published=False)
    status = "recovery_required" if released else "cleanup_pending"
    return Reconciliation(status, _capture_state_digest(journal))


def _current_recovery_operation(store, journal, attempt, inventory):
    current = store.capture_operation(journal.idempotency_key)
    if current is None or not _same_capture_origin(journal, current):
        raise ConcurrentWriteError("Capture recovery no longer matches the saved operation.")
    inventory_sha = _capture_inventory_sha256(current.idempotency_key, inventory)
    origin_sha = _capture_origin_sha256(current, inventory_sha)
    _validate_recovery_attempt_origin(attempt, current, origin_sha, inventory_sha)
    return current


def _observe_git_recovery(store, adapter, current, recovery):
    _require_adapter_inventory(adapter, recovery.inventory)
    if recovery.saved_after_sha256 is not None:
        after_sha = recovery.saved_after_sha256
        patch_sha, unavailable = _saved_recovery_patch(store, current)
        return after_sha, patch_sha, unavailable
    policy, _ = _admit_recovery_policy(store, adapter, current, recovery.packet_bytes)
    after = _snapshot(adapter, policy)
    after_manifest = _parse_snapshot(after, recovery.inventory)
    if tuple(after_manifest["selected_paths"]) != recovery.inventory:
        raise ConcurrentWriteError("The recovery snapshot changed the original path inventory.")
    patch_sha, _ = _store_observed_patch(store, adapter, recovery.before, after)
    after_sha = store.put_artifact(after, "application/octet-stream")
    return after_sha, patch_sha, _patch_unavailable(adapter)


def _published_recovery_attempt(store, key, generation):
    return next(
        item for item in store.capture_recovery_attempts(key)
        if item["generation"] == generation
    )


def _cleanup_failed_git_recovery(store, adapter, key, acquired):
    if acquired is None or acquired["phase"] != "acquired":
        return
    try:
        mark_ready = getattr(adapter, "mark_recovery_cleanup_ready", None)
        if not callable(mark_ready) or mark_ready(
            acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
        ) is not True:
            return
        pending = store.mark_capture_recovery_release_pending(key, acquired, adapter)
        store.release_capture_recovery_attempt(key, pending, adapter, published=False)
    except Exception:
        pass


def _finish_git_recovery_attempt(store, adapter, journal, attempt, key, *, status=None):
    _, inventory = _read_original_inventory(store, journal)
    inventory_sha = _capture_inventory_sha256(key, inventory)
    origin_sha = _capture_origin_sha256(journal, inventory_sha)
    _validate_recovery_attempt_origin(attempt, journal, origin_sha, inventory_sha)
    published = attempt["published_observation_sequence"] is not None
    if not published:
        released = store.release_capture_recovery_attempt(key, attempt, adapter, published=False)
        return Reconciliation("recovery_required" if released else "cleanup_pending", _capture_state_digest(journal))
    store.verify_capture_recovery_publication(key, attempt)
    try:
        released = store.release_capture_recovery_attempt(key, attempt, adapter, published=True)
    except ConcurrentWriteError:
        return Reconciliation("cleanup_pending", _capture_state_digest(journal))
    if released is False:
        return Reconciliation("cleanup_pending", _capture_state_digest(journal))
    try:
        if journal.state == CaptureState.CLEANUP_PENDING:
            store.finish_capture_cleanup(key, recovery_attempt=released)
            return Reconciliation("committed", _capture_state_digest(journal))
        expected_state = journal.state.value
        store.finish_capture_reconciliation(key, expected_state=expected_state, recovery_attempt=released)
    except ConcurrentWriteError:
        return Reconciliation("cleanup_pending", _capture_state_digest(journal))
    if status is None:
        status = "unknown_after_restart" if expected_state == CaptureState.UNKNOWN_AFTER_RESTART else "already_recorded"
    return Reconciliation(status, _capture_state_digest(journal))


def _read_original_inventory(store, journal):
    before = store.read_artifact(journal.before_artifact_sha256)
    manifest = _parse_snapshot(before, None)
    return before, tuple(manifest["selected_paths"])


def _require_adapter_inventory(adapter, expected_paths):
    paths = getattr(adapter, "paths", None)
    try:
        actual = _selected_git_paths(paths)
    except ValidationError as exc:
        raise ConcurrentWriteError("The recovery adapter cannot prove the original path inventory.") from exc
    if actual != tuple(expected_paths):
        raise ConcurrentWriteError("The recovery adapter selected a different path inventory.")


def _capture_inventory_sha256(key, paths):
    key_sha = sha256_bytes(key.encode("utf-8"))
    record_id = f"capture-inventory:{key_sha}"
    record_revision = 1
    record_kind = "runtime_change"
    schema_version = 1
    inventory_version = 1
    record_body = {
        "role": "capture_inventory", "version": inventory_version,
        "operation_key": key, "paths": list(paths),
    }
    record = CanonicalRecord(
        record_id, record_revision, record_kind, schema_version, record_body,
    )
    return canonical_record_sha256(record)


def _capture_origin_sha256(journal, inventory_sha):
    policy = _saved_recovery_policy_identity(journal).__dict__
    _validate_capture_actor(journal.actor)
    actor = dict(journal.actor)
    key_sha = sha256_bytes(journal.idempotency_key.encode("utf-8"))
    record_id = f"capture-origin:{key_sha}"
    record_revision = 1
    record_kind = "runtime_change"
    schema_version = 1
    origin_version = 1
    record_body = {
        "role": "capture_recovery_origin", "version": origin_version,
        "operation_key": journal.idempotency_key,
        "request_sha256": journal.request_sha256,
        "before_artifact_sha256": journal.before_artifact_sha256,
        "packet_artifact_sha256": journal.packet_artifact_sha256,
        "expected_parent_sha256": journal.expected_parent_sha256,
        "actor_json": actor,
        "original_host_lease_id": journal.host_lease_id,
        "capture_policy_identity": policy,
        "inventory_sha256": inventory_sha,
    }
    record = CanonicalRecord(
        record_id, record_revision, record_kind, schema_version, record_body,
    )
    return canonical_record_sha256(record)


def _validate_recovery_attempt_origin(attempt, journal, origin_sha, inventory_sha):
    if (attempt["operation_key"] != journal.idempotency_key
            or attempt["origin_sha256"] != origin_sha
            or attempt["inventory_sha256"] != inventory_sha):
        raise ConcurrentWriteError("The recovery generation does not match the saved capture origin.")


def _already_recorded_capture(journal):
    if journal.state != CaptureState.COMMITTED:
        return None
    return Reconciliation("already_recorded", journal.after_artifact_sha256 or journal.before_artifact_sha256)


def _already_recorded_capture_result(journal):
    return Reconciliation("already_recorded", journal.after_artifact_sha256 or journal.before_artifact_sha256)


def _finish_pending_capture_recovery(store, adapter, journal, pending, key):
    if not _pending_capture_recovery_is_current(adapter, journal, pending):
        return None
    prior_recovery_lease = pending[1]
    if not _release_host_lease(adapter, prior_recovery_lease):
        return Reconciliation("cleanup_pending", _capture_state_digest(journal))
    return _complete_pending_capture_recovery(store, journal, key)


def _pending_capture_recovery_is_current(adapter, journal, pending):
    if pending is None or pending[0] != "release_pending" or not pending[1]:
        return False
    prior_lease = pending[1]
    if not _host_lease_valid(adapter, prior_lease):
        return False
    return _same_capture_lock_resource(adapter, journal.host_lease_id, prior_lease)


def _complete_pending_capture_recovery(store, journal, key):
    if journal.state == CaptureState.CLEANUP_PENDING:
        store.finish_capture_cleanup(key)
        return Reconciliation("committed", _capture_state_digest(journal))
    store.finish_capture_reconciliation(key, expected_state=journal.state.value)
    status = "unknown_after_restart" if journal.state == CaptureState.UNKNOWN_AFTER_RESTART else "already_recorded"
    return Reconciliation(status, _capture_state_digest(journal))


def _capture_state_digest(journal):
    return journal.after_artifact_sha256 or journal.before_artifact_sha256


def _recover_capture_snapshot_legacy(store, adapter, journal, key):
    _require_recovery_adapter(adapter)
    recovery_lease = adapter.acquire_edit_lease("recovery:" + key)
    try:
        current = _current_capture_recovery_operation(store, adapter, journal, key, recovery_lease)
        if current.state == CaptureState.COMMITTED:
            return _finish_committed_capture_recovery(adapter, recovery_lease, current)
        status, after_sha = _perform_capture_recovery(store, adapter, current, key, recovery_lease)
    except BaseException as exc:
        _release_host_lease(adapter, recovery_lease)
        if isinstance(exc, (CapturePolicyDenied, ConcurrentWriteError)):
            raise
        if isinstance(exc, Exception):
            return Reconciliation("recovery_required", _capture_state_digest(journal))
        raise
    return _settle_capture_recovery(store, adapter, journal, key, current, recovery_lease, status, after_sha)


def _current_capture_recovery_operation(store, adapter, journal, key, recovery_lease):
    _require_same_recovery_resource(adapter, journal.host_lease_id, recovery_lease)
    current = store.capture_operation(key)
    if current is None or not _same_capture_origin(journal, current):
        raise ConcurrentWriteError("Capture recovery no longer matches the saved operation.")
    return current


def _perform_capture_recovery(store, adapter, current, key, recovery_lease):
    after_sha, patch_sha, patch_unavailable = _capture_recovery_snapshot_data(store, adapter, current)
    status = store.recover_capture(
        key, expected_state=current.state.value,
        old_lease_id=current.host_lease_id, recovery_lease_id=recovery_lease,
        after_sha=after_sha, patch_sha=patch_sha,
        patch_unavailable=patch_unavailable,
    )
    return status, after_sha


def _capture_recovery_snapshot_data(store, adapter, current):
    saved_after = _saved_recovery_after_sha(store, current)
    if saved_after is not None:
        # Reuse the verified observation without changing its historical policy context.
        patch_sha, patch_unavailable = _saved_recovery_patch(store, current)
        return saved_after, patch_sha, patch_unavailable
    policy_identity, _ = _admit_recovery_policy(store, adapter, current)
    before = store.read_artifact(current.before_artifact_sha256)
    after = _snapshot(adapter, policy_identity)
    after_sha = store.put_artifact(after, "application/octet-stream")
    patch_sha, _ = _store_observed_patch(store, adapter, before, after)
    return after_sha, patch_sha, _patch_unavailable(adapter)


def _finish_committed_capture_recovery(adapter, recovery_lease, current):
    if not _release_host_lease(adapter, recovery_lease):
        return Reconciliation("cleanup_pending", _capture_state_digest(current))
    return Reconciliation("already_recorded", _capture_state_digest(current))


def _settle_capture_recovery(store, adapter, journal, key, current, recovery_lease, status, after_sha):
    released = _release_host_lease(adapter, recovery_lease)
    if released and _same_capture_lock_resource(adapter, journal.host_lease_id, recovery_lease):
        try:
            status = _finish_capture_recovery(store, key, current, status)
        except Exception:
            return Reconciliation("cleanup_pending", after_sha)
    elif status != "cleanup_pending":
        status = "cleanup_pending"
    return Reconciliation(status, after_sha)


def _same_capture_origin(left, right):
    return (
        left.idempotency_key == right.idempotency_key
        and left.request_sha256 == right.request_sha256
        and left.before_artifact_sha256 == right.before_artifact_sha256
        and left.packet_artifact_sha256 == right.packet_artifact_sha256
        and left.expected_parent_sha256 == right.expected_parent_sha256
        and left.actor == right.actor
        and left.host_lease_id == right.host_lease_id
        and left.capture_policy == right.capture_policy
    )


def _saved_recovery_after_sha(store, journal):
    if journal.state == CaptureState.CLEANUP_PENDING:
        return journal.after_artifact_sha256
    if journal.state in {CaptureState.UNKNOWN_AFTER_RESTART, CaptureState.RECONCILED}:
        observations = store.capture_observations(journal.idempotency_key)
        if observations:
            after_sha = observations[-1].get("after_artifact_sha256")
            if _is_digest(after_sha) and after_sha == journal.after_artifact_sha256:
                return after_sha
    return None


def _saved_recovery_patch(store, journal):
    observations = store.capture_observations(journal.idempotency_key)
    if observations:
        latest = observations[-1]
        return latest.get("patch_artifact_sha256"), latest.get("patch_unavailable") is True
    patch_sha = journal.outcome.get("patch_artifact_sha256") or journal.outcome.get("patch_sha256")
    return patch_sha, journal.outcome.get("patch_unavailable") is True


def _admit_recovery_policy(store, adapter, journal, packet_bytes=None):
    expected = _saved_recovery_policy_identity(journal)
    _verify_current_recovery_policy_identity(adapter, expected)
    packet = store.read_artifact(journal.packet_artifact_sha256) if packet_bytes is None else packet_bytes
    _verify_recovery_packet_admission(adapter, packet, expected)
    return expected, packet


def _saved_recovery_policy_identity(journal):
    raw = dict(journal.capture_policy) if isinstance(journal.capture_policy, Mapping) else {}
    if set(raw) != {"policy_id", "version", "policy_sha256"}:
        raise CapturePolicyDenied("The saved capture policy identity is unavailable.")
    try:
        return CapturePolicyIdentity(**raw)
    except (TypeError, ValidationError) as exc:
        raise CapturePolicyDenied("The saved capture policy identity is invalid.") from exc


def _verify_current_recovery_policy_identity(adapter, expected):
    identify = getattr(adapter, "capture_policy_identity", None)
    if not callable(identify):
        raise CapturePolicyDenied("The recovery adapter cannot prove the saved capture policy before reading artifacts.")
    try:
        actual_identity = identify()
    except ValidationError as exc:
        raise CapturePolicyDenied("The current host capture policy is unavailable.") from exc
    if not isinstance(actual_identity, CapturePolicyIdentity) or actual_identity != expected:
        raise CapturePolicyDenied("The host capture policy does not match the saved operation.")


def _verify_recovery_packet_admission(adapter, packet, expected):
    try:
        actual = _admit_packet(adapter, packet)
    except ValidationError as exc:
        if isinstance(exc, CapturePolicyDenied):
            raise
        raise CapturePolicyDenied("The saved capture policy could not be verified.") from exc
    if actual != expected:
        raise CapturePolicyDenied("The host capture policy does not match the saved operation.")


def _require_recovery_adapter(adapter):
    if not all(callable(getattr(adapter, name, None)) for name in (
        "acquire_edit_lease", "release_edit_lease", "lease_resource_matches",
    )):
        raise ValidationError("Restart recovery needs a host adapter that can prove the original lock resource.")


def _require_same_recovery_resource(adapter, original_lease, recovery_lease):
    if _same_capture_lock_resource(adapter, original_lease, recovery_lease):
        return
    raise ConcurrentWriteError("The Git lock resource changed; recovery cannot prove workspace ownership.")


def _finish_capture_recovery(store, key, journal, status):
    if status == "cleanup_pending":
        store.finish_capture_cleanup(key)
        return "committed"
    expected_state = "unknown_after_restart" if status == "unknown_after_restart" else journal.state.value
    store.finish_capture_reconciliation(key, expected_state=expected_state)
    return status


def _capture_request(actor, packet, key, parent, policy_identity):
    packet_sha = sha256_bytes(packet) if isinstance(packet, bytes) else sha256_bytes(canonical_json(packet))
    return CaptureRequest(key, actor, packet_sha, parent, policy_identity)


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
    if prior.request_sha256 != context_identity_sha256("capture_request", request.as_mapping()):
        raise ConcurrentWriteError("The capture key already names a different request.")
    if prior.state == CaptureState.COMMITTED:
        return prior
    raise ConcurrentWriteError("The capture outcome is incomplete and requires reconciliation.")


def _snapshot(adapter, policy_identity=None):
    try:
        snapshot_for_policy = getattr(adapter, "snapshot_for_policy", None)
        if policy_identity is not None and callable(snapshot_for_policy):
            value = snapshot_for_policy(policy_identity)
        else:
            value = adapter.snapshot()
    except CapturePolicyDenied:
        raise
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
    # BundleStore validates every generated outcome at its durable write boundary.
    summary = {"category": category, "workspace_artifact_sha256": after_sha}
    if patch_sha is not None:
        summary["patch_sha256"] = patch_sha
    if patch_artifact_sha is not None:
        summary["patch_artifact_sha256"] = patch_artifact_sha
    return summary


def _store_observed_patch(store, adapter, before, after):
    patch_provider = getattr(adapter, "patch_bytes", None)
    if callable(patch_provider):
        return _store_patch_bytes(store, patch_provider, before, after)
    return None, None


def _patch_unavailable(adapter):
    return not callable(getattr(adapter, "patch_bytes", None))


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
    return context_identity_sha256("actor_provenance", dict(actor))


def _admit_packet(adapter, packet):
    admit = getattr(adapter, "admit_packet", None)
    if not callable(admit):
        raise ValidationError("Capture requires a host-composed exclusion policy.")
    result = admit(packet)
    if not isinstance(result, CapturePolicyIdentity):
        raise ValidationError("The host capture adapter did not return an admitted policy identity.")
    return result


def _is_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _plain(value):
    return json_value(value)
