"""Stage admitted baseline bytes without publishing a run or Git worktree."""

from dataclasses import dataclass
from collections import deque
import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
import unicodedata
import uuid

from .baseline import RepositoryBaseline, RepositoryBaselineSnapshot, _tree_identity
from .errors import AuthorityError, DigestMismatchError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes


@dataclass(frozen=True)
class StagedBaseline:
    """Unpublished source bytes and explicit exclusions; not a run workspace."""

    path: str
    baseline_sha256: str
    baseline_tree_sha256: str
    staged_paths: tuple[str, ...]
    excluded_paths: tuple[tuple[str, str], ...]


def _checked_entries(baseline, snapshot, max_paths, max_bytes):
    if not isinstance(baseline, RepositoryBaseline) or not isinstance(snapshot, RepositoryBaselineSnapshot):
        raise ValidationError("Staging needs a baseline and a verified snapshot.")
    if (type(max_paths) is not int or not 1 <= max_paths <= 1000000
            or type(max_bytes) is not int or not 0 <= max_bytes <= 1024 * 1024 * 1024):
        raise ValidationError("Staging needs bounded path and byte limits.")
    manifest = json_value(snapshot.manifest)
    manifest_bytes = canonical_json(manifest)
    reference = baseline.manifest
    if (sha256_bytes(manifest_bytes) != reference.digest or len(manifest_bytes) != reference.byte_length
            or json_value(baseline.record.body).get("manifest") != {
                "digest": reference.digest, "media_type": reference.media_type, "byte_length": reference.byte_length}
            or manifest.get("baseline_id") != baseline.record.id or manifest.get("head_commit") != baseline.head_commit
            or manifest.get("object_format") != baseline.object_format or manifest.get("tree_sha256") != baseline.tree_sha256
            or manifest.get("complete") is not True or manifest.get("unsupported_capabilities")
            or baseline.unsupported_capabilities):
        raise AuthorityError("The baseline manifest does not match its retained identity.")
    entries = tuple(snapshot.entries[key] for key in sorted(snapshot.entries))
    if len(entries) > max_paths:
        raise ValidationError("Baseline inventory exceeds the staging path limit.")
    if (len(entries) != baseline.entry_count or len(entries) != manifest.get("entry_count")
            or any(key != entry.path for key, entry in snapshot.entries.items())
            or _tree_identity(entries) != baseline.tree_sha256):
        raise DigestMismatchError("The baseline inventory does not match its retained identity.")
    expected_raw = {entry.path for entry in entries if entry.kind in {"file", "symlink"}}
    if set(snapshot.raw_artifacts) != expected_raw:
        raise DigestMismatchError("The baseline source bytes do not match its inventory.")
    names, files, parents, total = {}, set(), set(), 0
    for entry in entries:
        path = entry.path
        if not isinstance(path, str) or not path or "\\" in path or "\x00" in path:
            raise ValidationError("A baseline path is unsafe for staging.")
        parsed = PurePosixPath(path)
        if (parsed.is_absolute() or str(parsed) != path or any(part in {".", ".."} or part.casefold() == ".git" for part in parsed.parts)):
            raise ValidationError("A baseline path is unsafe for staging.")
        parts = parsed.parts
        for length in range(1, len(parts) + 1):
            prefix = "/".join(parts[:length])
            key = unicodedata.normalize("NFC", prefix).casefold()
            prior = names.setdefault(key, prefix)
            if prior != prefix or (length < len(parts) and key in files):
                raise ValidationError("Baseline paths collide on a supported filesystem.")
            if length < len(parts):
                parents.add(key)
        key = unicodedata.normalize("NFC", path).casefold()
        if key in parents:
            raise ValidationError("A baseline path conflicts with a directory.")
        files.add(key)
        if entry.kind == "excluded":
            if (not isinstance(entry.exclusion_reason, str) or not entry.exclusion_reason.strip()
                    or any(value is not None for value in (entry.raw_sha256, entry.byte_length,
                                                            entry.artifact, entry.symlink_target))):
                raise ValidationError("Excluded paths need an explicit reason.")
            continue
        if entry.kind not in {"file", "symlink"} or type(entry.mode) is not int or entry.mode & ~0o777:
            raise ValidationError("The baseline contains an unsupported staged entry.")
        raw = snapshot.raw_artifacts[entry.path]
        if (type(raw) is not bytes or len(raw) != entry.byte_length or sha256_bytes(raw) != entry.raw_sha256
                or json_value(entry.artifact) != {"digest": entry.raw_sha256,
                    "media_type": "application/octet-stream", "byte_length": entry.byte_length}):
            raise DigestMismatchError("A staged source differs from its retained bytes.")
        total += len(raw)
        if total > max_bytes:
            raise ValidationError("Baseline source bytes exceed the staging limit.")
        if entry.kind == "symlink":
            _check_link(path, entry.symlink_target, raw)
        elif entry.symlink_target is not None:
            raise ValidationError("A regular file cannot contain a symlink target.")
    if total != manifest.get("captured_bytes"):
        raise DigestMismatchError("The baseline byte total does not match its manifest.")
    _check_link_graph({entry.path: entry.symlink_target for entry in entries if entry.kind == "symlink"})
    return entries


def _check_link(path, target, raw):
    if (not isinstance(target, str) or not target or "\x00" in target or "\\" in target
            or os.fsencode(target) != raw or PurePosixPath(target).is_absolute()):
        raise ValidationError("A baseline symlink target is unsafe.")
    depth = len(PurePosixPath(path).parts) - 1
    for part in PurePosixPath(target).parts:
        if part.casefold() == ".git":
            raise ValidationError("A baseline symlink cannot target Git metadata.")
        if part == "..":
            depth -= 1
            if depth < 0:
                raise ValidationError("A baseline symlink cannot escape the staging root.")
        elif part != ".":
            depth += 1


def _check_link_graph(links):
    """Resolve every retained symlink through the complete bounded link map."""
    normalized = {unicodedata.normalize("NFC", path).casefold(): target for path, target in links.items()}
    if len(normalized) != len(links):
        raise ValidationError("Baseline symlink paths collide on a supported filesystem.")
    for path, target in links.items():
        resolved = list(PurePosixPath(path).parts[:-1])
        pending = deque(target.split("/"))
        hops = 0
        while pending:
            part = pending.popleft()
            if part in {"", "."}:
                continue
            if part == "..":
                if not resolved:
                    raise ValidationError("A baseline symlink cannot escape the staging root.")
                resolved.pop()
                continue
            if part.casefold() == ".git":
                raise ValidationError("A baseline symlink cannot target Git metadata.")
            candidate = unicodedata.normalize("NFC", "/".join((*resolved, part))).casefold()
            nested = normalized.get(candidate)
            if nested is None:
                resolved.append(part)
                continue
            hops += 1
            if hops > 40:
                raise ValidationError("A baseline symlink chain exceeds the supported hop limit.")
            pending.extendleft(reversed(nested.split("/")))


def _open_private_directory(path):
    path = Path(path)
    if not path.is_absolute() or any(part == ".." for part in path.parts):
        raise ValidationError("The host staging root must be absolute.")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise AuthorityError("The host staging root must be owner-only.")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _open_stage_parent(root_fd, parts):
    fd = os.dup(root_fd)
    try:
        for part in parts:
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
                os.fsync(fd)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def stage_baseline_sources(baseline, snapshot, staging_root, *, max_paths, max_bytes):
    """Write exact eligible bytes to a new private stage, without creating a run.

    The caller must authenticate the baseline and protect the host staging root.
    Failure preserves the unpublished partial directory for inspection.
    """
    entries = _checked_entries(baseline, snapshot, max_paths, max_bytes)
    parent = _open_private_directory(staging_root)
    name = "baseline-stage-" + uuid.uuid4().hex
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
        os.fsync(parent)
        stage = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            for entry in entries:
                if entry.kind == "excluded":
                    continue
                parts = PurePosixPath(entry.path).parts
                directory = _open_stage_parent(stage, parts[:-1])
                try:
                    if entry.kind == "symlink":
                        os.symlink(entry.symlink_target, parts[-1], dir_fd=directory)
                        link = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
                        if (not stat.S_ISLNK(link.st_mode) or link.st_uid != os.geteuid()
                                or stat.S_IMODE(link.st_mode) != entry.mode
                                or os.readlink(parts[-1], dir_fd=directory) != entry.symlink_target):
                            raise DigestMismatchError("A staged symlink does not match the baseline.")
                    else:
                        fd = os.open(parts[-1], os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                     0o600, dir_fd=directory)
                        try:
                            raw = snapshot.raw_artifacts[entry.path]
                            position = 0
                            while position < len(raw):
                                count = os.write(fd, raw[position:position + 1024 * 1024])
                                if count <= 0:
                                    raise OSError("Source staging returned a short write.")
                                position += count
                            os.fchmod(fd, entry.mode)
                            os.fsync(fd)
                            info = os.fstat(fd)
                            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                                    or stat.S_IMODE(info.st_mode) != entry.mode or info.st_size != len(raw)):
                                raise DigestMismatchError("A staged file does not match the baseline metadata.")
                            os.lseek(fd, 0, os.SEEK_SET)
                            digest = hashlib.sha256()
                            while True:
                                chunk = os.read(fd, 1024 * 1024)
                                if not chunk:
                                    break
                                digest.update(chunk)
                            if digest.hexdigest() != entry.raw_sha256:
                                raise DigestMismatchError("A staged file does not match the baseline bytes.")
                        finally:
                            os.close(fd)
                    os.fsync(directory)
                finally:
                    os.close(directory)
            os.fsync(stage)
        finally:
            os.close(stage)
    finally:
        os.close(parent)
    return StagedBaseline(str(Path(staging_root) / name), baseline.baseline_sha256, baseline.tree_sha256,
                          tuple(item.path for item in entries if item.kind != "excluded"),
                          tuple((item.path, item.exclusion_reason) for item in entries if item.kind == "excluded"))
