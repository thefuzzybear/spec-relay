"""Capture supported Git index content as a separate baseline attachment.

This adapter does not approve the attachment or admit a run. The caller must
hold the host source lease and bind the returned reference to reviewed state.
Non-UTF-8 paths, special index flags, gitlinks, and sparse entries fail closed.
"""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import signal
import stat
import subprocess
import time

from .baseline import (RepositoryBaseline, RepositoryBaselineSnapshot, _capture_policy_identity,
                       _require_stable_policy, _tree_identity, _write_artifact, inspect_starting_tree)
from .capture import CapturePolicyDenied
from .errors import AuthorityError, ConcurrentWriteError, DigestMismatchError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes
from .storage import ProfileArtifactBudgetV1


_INDEX_MEDIA = "application/vnd.spec-relay.git-index+json"
_SHARD_MEDIA = "application/vnd.spec-relay.git-index-shard+json"
_BLOB_MEDIA = "application/octet-stream"
_SHARD_BYTES = 512 * 1024
_INDEX_DEBUG = re.compile(rb"  ctime: [0-9]+:[0-9]+\n  mtime: [0-9]+:[0-9]+\n"
                          rb"  dev: [0-9]+\tino: [0-9]+\n  uid: [0-9]+\tgid: [0-9]+\n"
                          rb"  size: [0-9]+\tflags: ([0-9a-f]+)\n")
_GIT_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0",
            "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": ""}
_GIT_OPTIONS = ("--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                "-c", "protocol.allow=never")


@dataclass(frozen=True)
class GitIndexAttachment:
    """Exact staged entries and their retained content, without approval."""
    manifest: object
    baseline_sha256: str
    index_sha256: str
    entry_count: int


class _PinnedGitReader:
    """Use bounded, sanitized Git reads for worktree reconciliation."""

    def __init__(self, git, deadline):
        self.git, self.deadline = git, deadline

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise AuthorityError("Git index capture exceeded its deadline.")
        return remaining

    def _read(self, root, args, maximum):
        return _bounded_output([str(self.git), *_GIT_OPTIONS, "-C", str(root), *args], maximum, self.remaining())

    def repository_root(self, value):
        path = Path(value)
        if not path.is_absolute():
            raise ValidationError("Git index capture needs an absolute repository root.")
        root = path.resolve(strict=True)
        if not root.is_dir():
            raise ValidationError("Git index capture needs an existing repository.")
        try:
            raw = self._read(root, ("rev-parse", "--show-toplevel"), 8192)
            if not raw.endswith(b"\n") or b"\n" in raw[:-1]:
                raise AuthorityError("Git did not return a valid repository root.")
            actual = Path(os.fsdecode(raw[:-1])).resolve(strict=True)
        except OSError as exc:
            raise AuthorityError("Git did not return a valid repository root.") from exc
        if root != actual:
            raise ValidationError("Git index capture must name the exact repository root.")
        return root

    def identity(self, root):
        try:
            kind = self._read(root, ("rev-parse", "--show-object-format"), 128).decode("ascii").strip()
            head = self._read(root, ("rev-parse", "--verify", "HEAD^{commit}"), 128).decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise AuthorityError("Git did not return a valid repository identity.") from exc
        length = {"sha1": 40, "sha256": 64}.get(kind)
        if length is None or len(head) != length or any(c not in "0123456789abcdef" for c in head):
            raise AuthorityError("Git did not return a full commit identity.")
        return kind, head

    def inventory(self, root, max_paths, max_bytes):
        arguments = (("--cached",), ("--others", "--exclude-standard"),
                     ("--others", "--ignored", "--exclude-standard"))
        lists, remaining = [], max_bytes
        for args in arguments:
            raw = self._read(root, ("ls-files", *args, "-z"), remaining)
            remaining -= len(raw)
            if raw and not raw.endswith(b"\0"):
                raise ValidationError("Git returned a truncated path inventory.")
            paths = tuple(item.decode("utf-8", "surrogateescape") for item in raw.split(b"\0") if item)
            if len(paths) > max_paths:
                raise ValidationError("Git path inventory exceeds its host limit.")
            lists.append(paths)
        selected = tuple(sorted(set(lists[0]) | set(lists[1])))
        ignored = tuple(sorted(set(lists[2]) - set(selected)))
        if len(selected) + len(ignored) > max_paths:
            raise ValidationError("Git path inventory exceeds its host limit.")
        return selected, ignored


def _verify_git_executable(path, expected):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > 256 * 1024 * 1024:
                raise AuthorityError("The Git executable is not a bounded regular file.")
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
            after = os.fstat(stream.fileno())
    except OSError as exc:
        raise AuthorityError("The pinned Git executable is unavailable.") from exc
    if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            or digest.hexdigest() != expected):
        raise AuthorityError("The Git executable does not match its host pin.")


def _check_git_storage(reader, root, approved_roots):
    """Require host-approved Git directories and reject alternate object stores.

    The host must fence these directories against replacement through capture.
    A path check is not a substitute for that lease.
    """
    if approved_roots is None:
        default = root / ".git"
        if default.is_symlink() or not default.is_dir():
            raise AuthorityError("Linked Git storage needs explicit host approval.")
        roots = (default.resolve(strict=True),)
    else:
        if not isinstance(approved_roots, (tuple, list)) or not approved_roots:
            raise ValidationError("Git storage needs approved directory roots.")
        try:
            supplied = tuple(Path(item) for item in approved_roots)
            if any(not item.is_absolute() for item in supplied):
                raise ValidationError("Git storage needs approved directory roots.")
            roots = tuple(item.resolve(strict=True) for item in supplied)
        except (TypeError, OSError) as exc:
            raise ValidationError("Git storage needs approved directory roots.") from exc
        if any(not path.is_absolute() or not path.is_dir() for path in roots):
            raise ValidationError("Git storage needs approved directory roots.")
    try:
        def location(option):
            raw = reader._read(root, ("rev-parse", "--path-format=absolute", option), 8192)
            if not raw.endswith(b"\n") or b"\n" in raw[:-1]:
                raise AuthorityError("Git returned an invalid storage path.")
            return Path(os.fsdecode(raw[:-1])).resolve(strict=True)
        git_dir, common_dir = location("--git-dir"), location("--git-common-dir")
        if any(not any(path == allowed or allowed in path.parents for allowed in roots)
               for path in (git_dir, common_dir)):
            raise AuthorityError("Git storage is outside the host-approved directories.")
        objects = common_dir / "objects"
        if objects.is_symlink() or not objects.is_dir():
            raise AuthorityError("Git object storage is not a direct directory.")
        if (objects / "info").is_symlink():
            raise AuthorityError("Git object information is not a direct directory.")
        for name in ("alternates", "http-alternates"):
            if os.path.lexists(objects / "info" / name):
                raise AuthorityError("Git alternate object stores are unsupported.")
        visited = 0
        for directory, directories, files in os.walk(objects, followlinks=False,
                                                       onerror=lambda error: (_ for _ in ()).throw(error)):
            reader.remaining()
            visited += len(directories) + len(files)
            if visited > 1000000:
                raise AuthorityError("Git object storage exceeds its inspection limit.")
            for name in directories:
                if not stat.S_ISDIR((Path(directory) / name).lstat().st_mode):
                    raise AuthorityError("Git object storage contains an unsupported symlink or directory.")
            for name in files:
                if not stat.S_ISREG((Path(directory) / name).lstat().st_mode):
                    raise AuthorityError("Git object storage contains an unsupported symlink or file.")
    except OSError as exc:
        raise AuthorityError("The host-approved Git storage is unavailable.") from exc


def _bounded_output(command, maximum, timeout):
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, env=_GIT_ENV, close_fds=True, bufsize=0,
                               start_new_session=True)
    deadline = time.monotonic() + timeout
    data = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise AuthorityError("Git index inspection timed out.")
                chunk = os.read(process.stdout.fileno(), min(65536, maximum + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > maximum:
                    raise ValidationError("Git index output exceeds its host byte limit.")
        if process.wait(timeout=max(0.001, deadline - time.monotonic())) != 0:
            raise AuthorityError("Git could not read the repository index.")
        return bytes(data)
    finally:
        process.stdout.close()
        if process.poll() is None:
            _signal_process(process, signal.SIGKILL)
            process.wait()


def _signal_process(process, sig):
    try:
        os.killpg(process.pid, sig)
    except PermissionError:
        # Some host sandboxes deny process-group signals even for our child.
        try:
            process.send_signal(sig)
        except ProcessLookupError:
            pass
    except ProcessLookupError:
        pass


def _parse_index(raw, object_format, max_paths):
    if raw and not raw.endswith(b"\0"):
        raise ValidationError("Git returned a truncated index inventory.")
    oid_length = {"sha1": 40, "sha256": 64}.get(object_format)
    if oid_length is None:
        raise ValidationError("The Git object format is unsupported.")
    result, previous = [], None
    for item in raw.split(b"\0"):
        if not item:
            continue
        if len(result) >= max_paths:
            raise ValidationError("Git index exceeds its host path limit.")
        try:
            metadata, path_bytes = item.split(b"\t", 1)
            mode, oid, stage = metadata.decode("ascii").split(" ")
            path = path_bytes.decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError("Git returned an invalid index entry.") from exc
        parsed = PurePosixPath(path)
        if (not path or parsed.is_absolute() or str(parsed) != path or "\\" in path
                or any(part in {".", ".."} or part.casefold() == ".git" for part in parsed.parts)
                or previous is not None and path_bytes <= previous):
            raise ValidationError("Git returned unsafe or duplicate index paths.")
        if mode not in {"100644", "100755", "120000"} or stage != "0":
            raise ValidationError("Git index has an unsupported mode or unresolved merge.")
        if len(oid) != oid_length or any(c not in "0123456789abcdef" for c in oid) or set(oid) == {"0"}:
            raise ValidationError("Git index has an invalid object identity.")
        previous = path_bytes
        result.append((path, mode, oid))
    return tuple(result)


def _validate_index_flags(raw, entries):
    """Reject index semantics that the attachment cannot reconstruct."""
    cursor = 0
    for path, _, _ in entries:
        end = raw.find(b"\0", cursor)
        if end < 0 or raw[cursor:end] != path.encode("utf-8"):
            raise ValidationError("Git returned inconsistent index flags.")
        match = _INDEX_DEBUG.match(raw, end + 1)
        if match is None or int(match.group(1), 16) != 0:
            raise ValidationError("Git index has unsupported entry flags.")
        cursor = match.end()
    if cursor != len(raw):
        raise ValidationError("Git returned inconsistent index flags.")


def _read_index_blobs(git, root, entries, object_format, policy, ceiling, deadline):
    if any(policy.admit_paths((path,)) is not True for path, _, _ in entries):
        raise CapturePolicyDenied("The host policy denied a staged index path.")
    command = [str(git), *_GIT_OPTIONS, "-C", str(root), "cat-file", "--batch"]
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, env=_GIT_ENV, close_fds=True, bufsize=0,
                               start_new_session=True)
    buffer, cached, total = bytearray(), {}, 0

    def fill(count):
        while len(buffer) < count:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AuthorityError("Git staged blob capture timed out.")
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                if not selector.select(remaining):
                    raise AuthorityError("Git staged blob capture timed out.")
            chunk = os.read(process.stdout.fileno(), min(65536, max(4096, count - len(buffer))))
            if not chunk:
                raise AuthorityError("Git closed the staged blob stream.")
            buffer.extend(chunk)

    def take(count):
        fill(count)
        data = bytes(buffer[:count])
        del buffer[:count]
        return data

    try:
        for path, _, oid in entries:
            if oid not in cached:
                process.stdin.write((oid + "\n").encode("ascii"))
                header = bytearray()
                while not header.endswith(b"\n") and len(header) <= 160:
                    header.extend(take(1))
                if len(header) > 160:
                    raise AuthorityError("Git returned an oversized staged blob header.")
                try:
                    got_oid, kind, size_text = bytes(header).decode("ascii").strip().split(" ")
                    size = int(size_text)
                except (ValueError, UnicodeDecodeError) as exc:
                    raise AuthorityError("Git returned an invalid staged blob header.") from exc
                if got_oid != oid or kind != "blob" or size < 0 or size > ceiling - total:
                    raise ValidationError("A staged blob exceeds its limit or has an invalid identity.")
                blob = take(size)
                if take(1) != b"\n":
                    raise AuthorityError("Git returned a malformed staged blob frame.")
                if policy.admit_file(path, blob) is not True:
                    raise CapturePolicyDenied("The host policy denied staged source bytes.")
                native = hashlib.new(object_format, b"blob " + str(size).encode("ascii") + b"\0" + blob).hexdigest()
                if native != oid:
                    raise DigestMismatchError("A staged blob does not match its Git object identity.")
                total += size
                cached[oid] = blob
            elif policy.admit_file(path, cached[oid]) is not True:
                raise CapturePolicyDenied("The host policy denied staged source bytes.")
        return cached
    finally:
        process.stdin.close()
        process.stdout.close()
        if process.poll() is None:
            _signal_process(process, signal.SIGTERM)
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                _signal_process(process, signal.SIGKILL)
                process.wait()


def capture_git_index_attachment(repo_root, baseline, snapshot, writer, budget, policy, *,
                                 git_executable, git_sha256, operation_id, max_paths,
                                 max_inventory_bytes, timeout_seconds=60, approved_git_roots=None):
    """Retain current staged blobs only when the worktree still matches its baseline."""
    if (not isinstance(baseline, RepositoryBaseline) or not isinstance(snapshot, RepositoryBaselineSnapshot)
            or not isinstance(budget, ProfileArtifactBudgetV1) or not callable(getattr(writer, "write_profile_artifact", None))
            or not isinstance(operation_id, str) or not operation_id.strip()
            or type(max_paths) is not int or not 1 <= max_paths <= 1000000
            or type(max_inventory_bytes) is not int or not 1 <= max_inventory_bytes <= 64 * 1024 * 1024
            or type(timeout_seconds) not in (int, float) or not 1 <= timeout_seconds <= 3600):
        raise ValidationError("Git index capture needs a baseline, host limits, and an artifact writer.")
    git = Path(git_executable)
    if (not git.is_absolute() or not isinstance(git_sha256, str) or len(git_sha256) != 64
            or any(c not in "0123456789abcdef" for c in git_sha256)):
        raise ValidationError("Git index capture needs a pinned Git executable.")
    _verify_git_executable(git, git_sha256)
    manifest = json_value(snapshot.manifest)
    manifest_bytes = canonical_json(manifest)
    if (sha256_bytes(manifest_bytes) != baseline.manifest.digest or len(manifest_bytes) != baseline.manifest.byte_length
            or json_value(baseline.record.body).get("manifest") != {"digest": baseline.manifest.digest,
                "media_type": baseline.manifest.media_type, "byte_length": baseline.manifest.byte_length}
            or manifest.get("baseline_id") != baseline.record.id
            or manifest.get("repository_root") != baseline.repository_root
            or json_value(baseline.record.body).get("repository_root") != baseline.repository_root
            or manifest.get("entry_count") != baseline.entry_count
            or manifest.get("complete") is not True or manifest.get("unsupported_capabilities")
            or baseline.unsupported_capabilities
            or manifest.get("capture_policy", {}).get("policy_sha256")
                != json_value(baseline.record.body).get("capture_policy_sha256")
            or manifest.get("tree_sha256") != baseline.tree_sha256
            or manifest.get("head_commit") != baseline.head_commit
            or manifest.get("object_format") != baseline.object_format
            or _tree_identity(tuple(snapshot.entries[key] for key in sorted(snapshot.entries))) != baseline.tree_sha256):
        raise DigestMismatchError("Git index capture needs the exact verified baseline snapshot.")
    policy_identity = _capture_policy_identity(policy)
    deadline = time.monotonic() + timeout_seconds
    reader = _PinnedGitReader(git, deadline)
    root = reader.repository_root(repo_root)
    if str(root) != baseline.repository_root:
        raise AuthorityError("Git index capture needs the baseline repository.")
    _check_git_storage(reader, root, approved_git_roots)
    inspection_args = {"max_paths": max_paths, "max_inventory_bytes": max_inventory_bytes, "git_reader": reader}
    before = inspect_starting_tree(root, snapshot, budget, policy, **inspection_args)
    if (not before.head_matches_baseline or before.tree_sha256 != baseline.tree_sha256
            or before.drift.added or before.drift.removed or before.drift.changed or before.unsupported_capabilities):
        raise ConcurrentWriteError("The worktree differs from the captured baseline.")
    command = [str(git), *_GIT_OPTIONS, "-C", str(root), "ls-files", "--stage", "-z"]
    index_bytes = _bounded_output(command, max_inventory_bytes, reader.remaining())
    entries = _parse_index(index_bytes, baseline.object_format, max_paths)
    flags_command = [str(git), *_GIT_OPTIONS, "-C", str(root), "ls-files", "--debug", "-z"]
    _validate_index_flags(_bounded_output(flags_command, max_inventory_bytes, reader.remaining()), entries)
    blobs = _read_index_blobs(git, root, entries, baseline.object_format, policy, budget.byte_ceiling, deadline)
    if _bounded_output(command, max_inventory_bytes, reader.remaining()) != index_bytes:
        raise ConcurrentWriteError("The Git index changed during capture.")
    _validate_index_flags(_bounded_output(flags_command, max_inventory_bytes, reader.remaining()), entries)
    if inspect_starting_tree(root, snapshot, budget, policy, **inspection_args) != before:
        raise ConcurrentWriteError("The worktree changed during Git index capture.")
    _require_stable_policy(policy, policy_identity)
    _verify_git_executable(git, git_sha256)
    references = {}
    for oid, raw in sorted(blobs.items()):
        reader.remaining()
        references[oid] = _write_artifact(writer, raw, _BLOB_MEDIA, budget, f"{operation_id}:blob:{oid}")
    rows = [{"path": path, "mode": mode, "object_id": oid,
             "blob": {"digest": references[oid].digest, "media_type": references[oid].media_type,
                      "byte_length": references[oid].byte_length}} for path, mode, oid in entries]
    shards, group, size = [], [], 0
    for row in rows:
        row_size = len(canonical_json(row)) + 1
        if row_size > _SHARD_BYTES - 128:
            raise ValidationError("A Git index entry exceeds the shard limit.")
        if group and size + row_size > _SHARD_BYTES - 128:
            shards.append(group)
            group, size = [], 0
        group.append(row)
        size += row_size
    if group or not shards:
        shards.append(group)
    shard_refs = []
    for number, items in enumerate(shards):
        reader.remaining()
        raw = canonical_json({"schema": "spec-relay-git-index-shard-v1", "index": number, "entries": items})
        ref = _write_artifact(writer, raw, _SHARD_MEDIA, budget, f"{operation_id}:shard:{number}")
        shard_refs.append({"digest": ref.digest, "media_type": ref.media_type, "byte_length": ref.byte_length})
    index_sha = sha256_bytes(index_bytes)
    body = {"schema": "spec-relay-git-index-v1", "baseline_sha256": baseline.baseline_sha256,
            "head_commit": baseline.head_commit, "object_format": baseline.object_format,
            "capture_policy_sha256": policy_identity.policy_sha256, "git_executable_sha256": git_sha256,
            "index_inventory_sha256": index_sha, "entry_count": len(entries), "shards": shard_refs}
    reader.remaining()
    ref = _write_artifact(writer, canonical_json(body), _INDEX_MEDIA, budget, f"{operation_id}:manifest")
    reader.remaining()
    if _bounded_output(command, max_inventory_bytes, reader.remaining()) != index_bytes:
        raise ConcurrentWriteError("The Git index changed during capture.")
    _validate_index_flags(_bounded_output(flags_command, max_inventory_bytes, reader.remaining()), entries)
    if inspect_starting_tree(root, snapshot, budget, policy, **inspection_args) != before:
        raise ConcurrentWriteError("The worktree changed during Git index capture.")
    _require_stable_policy(policy, policy_identity)
    _verify_git_executable(git, git_sha256)
    _check_git_storage(reader, root, approved_git_roots)
    return GitIndexAttachment(ref, baseline.baseline_sha256, index_sha, len(entries))
