"""Immutable snapshots of an eligible Git repository corpus."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import selectors
import time
from types import MappingProxyType
from typing import Any, Mapping, Protocol

from .capture import CapturePolicyDenied, CapturePolicyIdentity
from .contracts import ArtifactReference
from .errors import AuthorityError, ConcurrentWriteError, DigestMismatchError, ValidationError
from .identity import CanonicalRecord, MAX_JSON_BYTES, _canonical_json_with_limit, canonical_json, sha256_bytes
from .storage import BundleStore, ProfileArtifactBudgetV1


_BASELINE_SHARD_LIMIT = 512 * 1024
_BASELINE_MEDIA = "application/vnd.spec-relay.baseline+json"
_SHARD_MEDIA = "application/vnd.spec-relay.baseline-shard+json"
_RAW_MEDIA = "application/octet-stream"


class CapturePolicy(Protocol):
    """Host policy that admits paths and file bytes before publication."""

    def identity(self) -> CapturePolicyIdentity: ...
    def admit_paths(self, requested: tuple[str, ...]) -> bool: ...
    def admit_file(self, path: str, content: bytes) -> bool: ...


class ProfileArtifactWriter(Protocol):
    """Leased artifact writer, normally an AuthorityVerifier instance."""

    def write_profile_artifact(
        self, content: bytes, media_type: str, budget: ProfileArtifactBudgetV1,
        *, operation_id: str,
    ) -> ArtifactReference: ...


@dataclass(frozen=True)
class BaselineEntry:
    """One eligible file, symlink, or explicitly excluded repository path."""

    path: str
    kind: str
    mode: int | None
    raw_sha256: str | None = None
    byte_length: int | None = None
    artifact: Mapping[str, Any] | None = None
    symlink_target: str | None = None
    exclusion_reason: str | None = None

    def to_mapping(self) -> dict[str, Any]:
        value: dict[str, Any] = {"path": self.path, "kind": self.kind, "mode": self.mode}
        if self.raw_sha256 is not None:
            value["raw_sha256"] = self.raw_sha256
        if self.byte_length is not None:
            value["byte_length"] = self.byte_length
        if self.artifact is not None:
            value["artifact"] = dict(self.artifact)
        if self.symlink_target is not None:
            value["symlink_target"] = self.symlink_target
        if self.exclusion_reason is not None:
            value["exclusion_reason"] = self.exclusion_reason
        return value


@dataclass(frozen=True)
class RepositoryBaseline:
    """A content-addressed baseline record and its immutable manifest."""

    record: CanonicalRecord
    manifest: ArtifactReference
    repository_root: str
    object_format: str
    head_commit: str
    tree_sha256: str
    entry_count: int
    excluded: tuple[Mapping[str, str], ...]
    unsupported_capabilities: tuple[str, ...]

    @property
    def baseline_sha256(self) -> str:
        return self.record.content_sha256


@dataclass(frozen=True)
class RepositoryBaselineSnapshot:
    """A fully verified baseline manifest, inventory, and raw file content."""

    manifest: Mapping[str, Any]
    entries: Mapping[str, BaselineEntry]
    raw_artifacts: Mapping[str, bytes]

    def __post_init__(self):
        object.__setattr__(self, "manifest", MappingProxyType(dict(self.manifest)))
        object.__setattr__(self, "entries", MappingProxyType(dict(self.entries)))
        object.__setattr__(self, "raw_artifacts", MappingProxyType(dict(self.raw_artifacts)))


@dataclass(frozen=True)
class RepositoryBaselinePartition:
    """Verified complete inventory and raw bytes for one selected partition."""

    manifest: Mapping[str, Any]
    entries: Mapping[str, BaselineEntry]
    raw_artifacts: Mapping[str, bytes]
    selected_paths: tuple[str, ...]

    def __post_init__(self):
        object.__setattr__(self, "manifest", MappingProxyType(dict(self.manifest)))
        object.__setattr__(self, "entries", MappingProxyType(dict(self.entries)))
        object.__setattr__(self, "raw_artifacts", MappingProxyType(dict(self.raw_artifacts)))


@dataclass(frozen=True)
class RepositoryDrift:
    """Exact path changes between two immutable repository snapshots."""

    added: tuple[str, ...]
    removed: tuple[str, ...]
    changed: tuple[str, ...]
    unchanged: tuple[str, ...]
    gaps: tuple[str, ...]

    @property
    def complete(self) -> bool:
        return not self.gaps


@dataclass(frozen=True)
class StartingTreeInspection:
    """Observed starting tree and its differences from a verified baseline."""

    object_format: str
    head_commit: str
    tree_sha256: str
    drift: RepositoryDrift
    head_matches_baseline: bool
    unsupported_capabilities: tuple[str, ...]


def validate_run_start_baseline(plan, baseline, snapshot, inspection):
    """Check the baseline bindings for an unchanged starting tree.

    The caller must obtain the inputs from the trusted host. This function
    does not admit a run, lock a workspace, or verify host authority.
    """
    from .identity import RecordRef
    from .planning import PlanningSnapshot

    if (not isinstance(plan, PlanningSnapshot) or not isinstance(baseline, RepositoryBaseline)
            or not isinstance(snapshot, RepositoryBaselineSnapshot)
            or not isinstance(inspection, StartingTreeInspection)):
        raise ValidationError("Run start needs a plan, baseline, snapshot, and inspection.")
    ref = RecordRef.from_value(plan.target_inputs.get("repository_baseline"))
    if ref != baseline.record.reference() or ref.kind != "repository_baseline":
        raise AuthorityError("The plan does not bind the exact repository baseline.")
    manifest = snapshot.manifest
    record = baseline.record.body
    if (record.get("manifest") != _reference_mapping(baseline.manifest)
            or record.get("repository_root") != baseline.repository_root
            or record.get("object_format") != baseline.object_format
            or record.get("head_commit") != baseline.head_commit
            or record.get("tree_sha256") != baseline.tree_sha256
            or manifest.get("baseline_id") != baseline.record.id
            or manifest.get("object_format") != baseline.object_format
            or manifest.get("head_commit") != baseline.head_commit
            or manifest.get("tree_sha256") != baseline.tree_sha256
            or manifest.get("capture_policy", {}).get("policy_sha256") != record.get("capture_policy_sha256")
            or manifest.get("entry_count") != baseline.entry_count
            or manifest.get("complete") is not True or manifest.get("unsupported_capabilities")
            or baseline.unsupported_capabilities):
        raise AuthorityError("The baseline record and verified manifest do not match.")
    if (inspection.object_format != baseline.object_format or inspection.head_commit != baseline.head_commit
            or not inspection.head_matches_baseline or inspection.tree_sha256 != baseline.tree_sha256
            or inspection.drift.added or inspection.drift.removed or inspection.drift.changed
            or inspection.unsupported_capabilities):
        raise AuthorityError("The starting tree differs from the approved baseline.")
    return {"baseline_sha256": baseline.baseline_sha256, "starting_tree_sha256": inspection.tree_sha256,
            "object_format": inspection.object_format, "head_commit": inspection.head_commit,
            "capture_gaps": list(inspection.drift.gaps)}


def inspect_starting_tree(repo_root, snapshot, budget, policy, *, max_paths, max_inventory_bytes, git_reader=None):
    """Compare current repository bytes with a previously verified baseline.

    This inspection does not authorize a run. The caller must verify the
    baseline and hold the host's source and workspace authority separately.
    """
    if not isinstance(snapshot, RepositoryBaselineSnapshot) or not isinstance(budget, ProfileArtifactBudgetV1):
        raise ValidationError("Starting tree inspection needs a verified baseline and artifact budget.")
    if not all(callable(getattr(policy, name, None)) for name in ("identity", "admit_paths", "admit_file")):
        raise ValidationError("Starting tree inspection needs a host capture policy.")
    if (type(max_paths) is not int or not 1 <= max_paths <= 1000000
            or type(max_inventory_bytes) is not int or not 1 <= max_inventory_bytes <= 64 * 1024 * 1024):
        raise ValidationError("Starting tree inspection needs bounded inventory limits.")
    identity = _capture_policy_identity(policy)
    if snapshot.manifest.get("capture_policy") != {
            "policy_id": identity.policy_id, "version": identity.version, "policy_sha256": identity.policy_sha256}:
        raise AuthorityError("Starting tree policy differs from the baseline policy.")
    root = _repository_root(repo_root) if git_reader is None else git_reader.repository_root(repo_root)
    identity_read = _git_identity if git_reader is None else git_reader.identity
    inventory_read = _bounded_git_inventory if git_reader is None else git_reader.inventory
    object_format, head = identity_read(root)
    if snapshot.manifest.get("object_format") != object_format:
        raise AuthorityError("Starting tree Git format differs from the baseline.")
    inventory = inventory_read(root, max_paths, max_inventory_bytes)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root_fd = os.open(root, flags)
    try:
        root_signature = _stat_signature(os.fstat(root_fd))
        entries, unsupported, signatures, total = [], [], {}, 0
        for path in inventory[0]:
            _validate_repo_path(path)
            if policy.admit_paths((path,)) is not True:
                entries.append(BaselineEntry(path, "excluded", None, exclusion_reason="host_policy_denied"))
                continue
            entry, signature, used, reason = _inspect_entry_at(root_fd, path, budget, policy, total)
            entries.append(entry)
            signatures[path] = signature
            total += used
            if reason:
                unsupported.append(reason)
        entries.extend(BaselineEntry(path, "excluded", None, exclusion_reason="git_ignored") for path in inventory[1])
        entries.sort(key=lambda entry: entry.path)
        _require_stable_policy(policy, identity)
        if (identity_read(root) != (object_format, head)
                or inventory_read(root, max_paths, max_inventory_bytes) != inventory
                or _stat_signature(root.lstat()) != root_signature):
            raise ConcurrentWriteError("The repository changed during starting tree inspection.")
        for path, signature in signatures.items():
            parent, name = _open_parent_at(root_fd, path)
            try:
                if _stat_signature(os.stat(name, dir_fd=parent, follow_symlinks=False)) != signature:
                    raise ConcurrentWriteError("A repository path changed during starting tree inspection.")
            finally:
                os.close(parent)
    finally:
        os.close(root_fd)
    drift = compare_baseline_entries(tuple(snapshot.entries.values()), tuple(entries))
    return StartingTreeInspection(object_format, head, _tree_identity(entries), drift,
                                  head == snapshot.manifest.get("head_commit"), tuple(unsupported))


def _bounded_git_inventory(root, max_paths, max_bytes):
    commands = (("--cached",), ("--others", "--exclude-standard"),
                ("--others", "--ignored", "--exclude-standard"))
    lists = []
    remaining = max_bytes
    for args in commands:
        process = subprocess.Popen(["git", "-C", str(root), "ls-files", *args, "-z"],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            chunks, size, deadline = [], 0, time.monotonic() + 30
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    duration = deadline - time.monotonic()
                    if duration <= 0 or not selector.select(duration):
                        raise ValidationError("Repository inventory timed out.")
                    chunk = os.read(process.stdout.fileno(), min(65536, remaining + 1 - size))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > remaining:
                        raise ValidationError("Repository inventory exceeds its byte limit.")
            raw = b"".join(chunks)
            if process.wait(timeout=max(0.001, deadline - time.monotonic())) != 0:
                raise ValidationError("Git could not read the repository inventory.")
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.kill()
                process.wait()
        remaining -= len(raw)
        paths = _nul_paths(raw)
        if len(paths) > max_paths:
            raise ValidationError("Repository inventory exceeds its path limit.")
        lists.append(paths)
    selected = tuple(sorted(set(lists[0]) | set(lists[1])))
    ignored = tuple(sorted(set(lists[2]) - set(selected)))
    if len(selected) + len(ignored) > max_paths:
        raise ValidationError("Repository inventory exceeds its path limit.")
    return selected, ignored


def _open_parent_at(root_fd, path):
    parts = PurePosixPath(path).parts
    parent = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        return parent, parts[-1]
    except OSError as exc:
        os.close(parent)
        raise AuthorityError("A repository parent path cannot be opened safely.") from exc
    except BaseException:
        os.close(parent)
        raise


def _inspect_entry_at(root_fd, path, budget, policy, total):
    parent, name = _open_parent_at(root_fd, path)
    try:
        before = os.stat(name, dir_fd=parent, follow_symlinks=False)
        signature = _stat_signature(before)
        mode = stat.S_IMODE(before.st_mode)
        if stat.S_ISLNK(before.st_mode):
            link = os.readlink(name, dir_fd=parent)
            raw = os.fsencode(link)
            kind = "symlink"
        elif stat.S_ISREG(before.st_mode):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                if _stat_signature(os.fstat(fd)) != signature:
                    raise ConcurrentWriteError("A repository file changed before inspection.")
                raw = _read_file(fd, max(0, budget.byte_ceiling - total))
                if _stat_signature(os.fstat(fd)) != signature:
                    raise ConcurrentWriteError("A repository file changed during inspection.")
            finally:
                os.close(fd)
            kind, link = "file", None
        else:
            return BaselineEntry(path, "excluded", mode, exclusion_reason="unsupported_file_type"), signature, 0, "unsupported_file_type"
        if len(raw) > budget.byte_ceiling - total:
            raise ValidationError("Eligible repository content exceeds the admitted baseline byte ceiling.")
        if _stat_signature(os.stat(name, dir_fd=parent, follow_symlinks=False)) != signature:
            raise ConcurrentWriteError("A repository path changed during inspection.")
        if policy.admit_file(path, raw) is not True:
            denied_mode = None if kind == "symlink" else mode
            return BaselineEntry(path, "excluded", denied_mode, exclusion_reason="host_file_policy_denied"), signature, 0, "host_file_policy_denied"
        ref = ArtifactReference(sha256_bytes(raw), _RAW_MEDIA, len(raw))
        return BaselineEntry(path, kind, mode, ref.digest, len(raw), _reference_mapping(ref), link), signature, len(raw), ""
    finally:
        os.close(parent)


def capture_repository_baseline(
    repo_root: str | Path,
    store: BundleStore,
    artifact_writer: ProfileArtifactWriter,
    budget: ProfileArtifactBudgetV1,
    policy: CapturePolicy,
    *,
    baseline_id: str,
    operation_id: str,
    idempotency_key: str,
    expected_revision: int = 0,
) -> RepositoryBaseline:
    """Capture all policy-eligible Git files and publish one immutable baseline."""
    _validate_capture_inputs(store, artifact_writer, budget, policy, baseline_id, operation_id, idempotency_key, expected_revision)
    policy_identity = _capture_policy_identity(policy)
    root = _repository_root(repo_root)
    object_format, head = _git_identity(root)
    inventory = _git_inventory(root)
    entries, exclusions, unsupported, signatures, raw_total = _capture_entries(
        root, inventory, store, artifact_writer, budget, policy, operation_id,
    )
    _require_stable_policy(policy, policy_identity)
    _verify_capture_stability(root, object_format, head, inventory, signatures)
    tree_sha = _tree_identity(entries)
    shard_refs = _write_shards(entries, artifact_writer, budget, operation_id)
    manifest_body = {
        "schema": "spec-relay-repository-baseline-v1",
        "baseline_id": baseline_id,
        "repository_root": str(root),
        "object_format": object_format,
        "head_commit": head,
        "tree_sha256": tree_sha,
        "entry_count": len(entries),
        "captured_bytes": raw_total,
        "capture_policy": {
            "policy_id": policy_identity.policy_id,
            "version": policy_identity.version,
            "policy_sha256": policy_identity.policy_sha256,
        },
        "shards": [_reference_mapping(item) for item in shard_refs],
        "unsupported_capabilities": unsupported,
        "complete": not unsupported,
    }
    manifest_bytes = _canonical_json_with_limit(manifest_body, MAX_JSON_BYTES)
    manifest_ref = _write_artifact(
        artifact_writer, manifest_bytes, _BASELINE_MEDIA, budget,
        f"{operation_id}:manifest:{sha256_bytes(manifest_bytes)}",
    )
    body = {
        "manifest": _reference_mapping(manifest_ref),
        "repository_root": str(root),
        "object_format": object_format,
        "head_commit": head,
        "tree_sha256": tree_sha,
        "capture_policy_sha256": policy_identity.policy_sha256,
    }
    record = CanonicalRecord(baseline_id, 1, "repository_baseline", 1, body)
    record_bytes = canonical_json({
        "id": record.id, "revision": record.revision, "kind": record.kind,
        "schema_version": record.schema_version, "content_sha256": record.content_sha256,
        "body": dict(record.body),
    })
    record_ref = _write_artifact(
        artifact_writer, record_bytes, _BASELINE_MEDIA, budget,
        f"{operation_id}:record:{record.content_sha256}",
    )
    _require_stable_policy(policy, policy_identity)
    stream = _baseline_stream(baseline_id)
    event_payload = {
        "baseline_id": baseline_id,
        "baseline_sha256": record.content_sha256,
        "record_artifact": _reference_mapping(record_ref),
        "manifest_artifact": _reference_mapping(manifest_ref),
        "tree_sha256": tree_sha,
        "object_format": object_format,
        "head_commit": head,
    }
    store.append_event(stream, expected_revision, "repository_baseline_captured", event_payload,
                       idempotency_key=idempotency_key)
    return RepositoryBaseline(
        record, manifest_ref, str(root), object_format, head, tree_sha, len(entries),
        tuple(exclusions), tuple(unsupported),
    )


def read_repository_baseline(
    store: BundleStore,
    artifact_reader: Any,
    manifest_ref: ArtifactReference,
    budget: ProfileArtifactBudgetV1,
    *,
    operation_id: str,
) -> RepositoryBaselineSnapshot:
    """Read and verify every manifest, shard, and raw file through leased access."""
    reader = getattr(artifact_reader, "read_profile_artifact", None)
    if not callable(reader):
        raise ValidationError("Baseline reads require a leased profile artifact reader.")
    value = _read_json_artifact(reader, manifest_ref, budget, operation_id, _BASELINE_MEDIA)
    if not isinstance(value, dict) or value.get("schema") != "spec-relay-repository-baseline-v1":
        raise DigestMismatchError("The stored artifact is not a supported repository baseline.")
    raw_entries = []
    expected_shards = value.get("shards")
    if not isinstance(expected_shards, list):
        raise DigestMismatchError("The baseline manifest does not list its immutable shards.")
    for index, item in enumerate(expected_shards):
        reference = _parse_reference(item, _SHARD_MEDIA)
        shard = _read_json_artifact(
            reader, reference, budget, f"{operation_id}:shard:{index}", _SHARD_MEDIA,
        )
        if (not isinstance(shard, dict) or shard.get("schema") != "spec-relay-baseline-shard-v1"
                or shard.get("index") != index or not isinstance(shard.get("entries"), list)):
            raise DigestMismatchError("A baseline shard does not match its manifest position.")
        raw_entries.extend(shard["entries"])
    entries = {}
    raw_artifacts = {}
    captured_bytes = 0
    for item in raw_entries:
        entry, raw_content = _read_baseline_entry(item, reader, budget, operation_id)
        if entry.path in entries:
            raise DigestMismatchError("The baseline shards contain a duplicate repository path.")
        entries[entry.path] = entry
        if raw_content is not None:
            raw_artifacts[entry.path] = raw_content
            captured_bytes += len(raw_content)
    if (len(entries) != value.get("entry_count") or captured_bytes != value.get("captured_bytes")
            or captured_bytes > budget.byte_ceiling):
        raise DigestMismatchError("The baseline manifest does not match its complete path inventory or byte total.")
    ordered = tuple(entries[path] for path in sorted(entries))
    if _tree_identity(ordered) != value.get("tree_sha256"):
        raise DigestMismatchError("The baseline tree identity does not match its exact path records.")
    return RepositoryBaselineSnapshot(value, entries, raw_artifacts)


def read_repository_baseline_partition(
    store: BundleStore, artifact_reader: Any, manifest_ref: ArtifactReference,
    budget: ProfileArtifactBudgetV1, *, operation_id: str, selected_paths: tuple[str, ...],
    _inventory_only: bool = False, _inventory_check=None,
) -> RepositoryBaselinePartition:
    """Verify the complete inventory and read only exact selected file artifacts."""
    reader = getattr(artifact_reader, "read_profile_artifact", None)
    if not callable(reader):
        raise ValidationError("Baseline reads require a leased profile artifact reader.")
    if (type(_inventory_only) is not bool or (_inventory_check is not None and not callable(_inventory_check))
            or not isinstance(selected_paths, tuple)
            or (not selected_paths and not _inventory_only) or (_inventory_only and selected_paths)
            or len(selected_paths) > 4096
            or any(not isinstance(path, str) for path in selected_paths)
            or list(selected_paths) != sorted(set(selected_paths))):
        raise ValidationError("Baseline partitions need unique sorted selected paths.")
    for path in selected_paths:
        _validate_repo_path(path)
    selected = set(selected_paths)
    value = _read_json_artifact(reader, manifest_ref, budget, operation_id, _BASELINE_MEDIA)
    if not isinstance(value, dict) or value.get("schema") != "spec-relay-repository-baseline-v1":
        raise DigestMismatchError("The stored artifact is not a supported repository baseline.")
    shards = value.get("shards")
    if not isinstance(shards, list) or len(shards) > 4096:
        raise DigestMismatchError("The baseline manifest does not list its immutable shards.")
    entries, raw_artifacts, selected_entries, inventory_bytes, selected_bytes = {}, {}, {}, 0, 0
    metadata_bytes = manifest_ref.byte_length
    for index, item in enumerate(shards):
        ref = _parse_reference(item, _SHARD_MEDIA)
        metadata_bytes += ref.byte_length
        if metadata_bytes > 64 * 1024 * 1024:
            raise ValidationError("Baseline partition inventory exceeds the metadata byte limit.")
        shard = _read_json_artifact(reader, ref, budget, f"{operation_id}:shard:{index}", _SHARD_MEDIA)
        if (not isinstance(shard, dict) or shard.get("schema") != "spec-relay-baseline-shard-v1"
                or shard.get("index") != index or not isinstance(shard.get("entries"), list)):
            raise DigestMismatchError("A baseline shard does not match its manifest position.")
        for raw_entry in shard["entries"]:
            entry, reference = _parse_baseline_entry(raw_entry)
            if entry.path in entries or len(entries) >= 100000:
                raise DigestMismatchError("The baseline inventory contains duplicate or excessive paths.")
            if reference is not None:
                if reference.digest != raw_entry.get("raw_sha256") or reference.byte_length != raw_entry.get("byte_length"):
                    raise DigestMismatchError("A baseline file does not match its exact raw artifact reference.")
                if entry.kind == "symlink" and (not isinstance(entry.symlink_target, str)
                        or sha256_bytes(os.fsencode(entry.symlink_target)) != reference.digest
                        or len(os.fsencode(entry.symlink_target)) != reference.byte_length):
                    raise DigestMismatchError("A baseline symlink target does not match its raw artifact bytes.")
                if entry.kind == "file" and entry.symlink_target is not None:
                    raise DigestMismatchError("A regular baseline file cannot contain a symlink target.")
                inventory_bytes += reference.byte_length
            entries[entry.path] = entry
            if entry.path in selected:
                if entry.kind != "file" or reference is None:
                    raise AuthorityError("A baseline partition can select only captured regular files.")
                selected_bytes += reference.byte_length
                if selected_bytes > budget.byte_ceiling:
                    raise ValidationError("Baseline partition exceeds the admitted byte ceiling.")
                selected_entries[entry.path] = raw_entry
    if (len(entries) != value.get("entry_count") or inventory_bytes != value.get("captured_bytes")
            or set(selected_entries) != selected):
        raise DigestMismatchError("The baseline manifest does not match its complete path inventory or byte total.")
    if _tree_identity(tuple(entries[path] for path in sorted(entries))) != value.get("tree_sha256"):
        raise DigestMismatchError("The baseline tree identity does not match its exact path records.")
    if _inventory_check is not None:
        _inventory_check(RepositoryBaselinePartition(value, entries, {}, ()))
    for path in selected_paths:
        _, raw_artifacts[path] = _read_baseline_entry(selected_entries[path], reader, budget, operation_id)
    return RepositoryBaselinePartition(value, entries, raw_artifacts, selected_paths)


def read_repository_baseline_inventory(
    store: BundleStore, artifact_reader: Any, manifest_ref: ArtifactReference,
    budget: ProfileArtifactBudgetV1, *, operation_id: str,
) -> RepositoryBaselinePartition:
    """Verify a complete baseline inventory without reading raw file contents."""
    return read_repository_baseline_partition(store, artifact_reader, manifest_ref, budget,
        operation_id=operation_id, selected_paths=(), _inventory_only=True)


def compare_baseline_entries(before: tuple[BaselineEntry, ...], after: tuple[BaselineEntry, ...]) -> RepositoryDrift:
    """Compare exact immutable entries and expose every uncaptured path gap."""
    old, new = _entry_map(before), _entry_map(after)
    old_paths, new_paths = set(old), set(new)
    added = sorted(new_paths - old_paths)
    removed = sorted(old_paths - new_paths)
    common = old_paths & new_paths
    changed = sorted(path for path in common if old[path].to_mapping() != new[path].to_mapping())
    unchanged = sorted(common - set(changed))
    gaps = sorted(
        f"{entry.path}:{entry.exclusion_reason}"
        for entry in (*before, *after)
        if entry.kind == "excluded" and entry.exclusion_reason
    )
    return RepositoryDrift(tuple(added), tuple(removed), tuple(changed), tuple(unchanged), tuple(gaps))


def _validate_capture_inputs(store, writer, budget, policy, baseline_id, operation_id, key, revision):
    if not isinstance(store, BundleStore):
        raise ValidationError("Repository baselines require the isolated BundleStore.")
    if not callable(getattr(writer, "write_profile_artifact", None)):
        raise ValidationError("Repository baseline writes require a leased profile artifact writer.")
    if not isinstance(budget, ProfileArtifactBudgetV1):
        raise ValidationError("Repository baseline capture requires a typed host byte budget.")
    if not all(callable(getattr(policy, name, None)) for name in ("identity", "admit_paths", "admit_file")):
        raise ValidationError("Repository baseline capture requires a complete host exclusion policy.")
    if not all(isinstance(item, str) and item.strip() for item in (baseline_id, operation_id, key)):
        raise ValidationError("Repository baselines need stable IDs and an operation key.")
    if type(revision) is not int or revision < 0:
        raise ValidationError("Repository baseline publication needs a non-negative expected revision.")


def _repository_root(value):
    root = Path(value).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValidationError("Repository baseline capture needs a Git working tree directory.")
    result = _git(root, "rev-parse", "--show-toplevel").decode().strip()
    actual = Path(result).resolve(strict=True)
    if actual != root:
        raise ValidationError("Repository baseline capture must name the Git root exactly.")
    return actual


def _git_identity(root):
    object_format = _git(root, "rev-parse", "--show-object-format").decode().strip()
    if object_format not in {"sha1", "sha256"}:
        raise ValidationError("The repository uses an unsupported Git object format.")
    head = _git(root, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    expected_length = 40 if object_format == "sha1" else 64
    if len(head) != expected_length or any(char not in "0123456789abcdef" for char in head):
        raise ValidationError("Git did not return a full commit object ID.")
    return object_format, head


def _git_inventory(root):
    tracked = _nul_paths(_git(root, "ls-files", "--cached", "-z"))
    untracked = _nul_paths(_git(root, "ls-files", "--others", "--exclude-standard", "-z"))
    ignored = _nul_paths(_git(root, "ls-files", "--others", "--ignored", "--exclude-standard", "-z"))
    paths = tuple(sorted(set(tracked) | set(untracked)))
    ignored_only = tuple(sorted(set(ignored) - set(paths)))
    return paths, ignored_only


def _capture_entries(root, inventory, store, writer, budget, policy, operation_id):
    paths, ignored = inventory
    entries: list[BaselineEntry] = []
    exclusions: list[dict[str, str]] = [{"path": path, "reason": "git_ignored"} for path in ignored]
    unsupported: list[str] = []
    signatures: dict[str, tuple[int, ...]] = {}
    total = 0
    for path in paths:
        _validate_repo_path(path)
        if policy.admit_paths((path,)) is not True:
            exclusions.append({"path": path, "reason": "host_policy_denied"})
            entries.append(BaselineEntry(path, "excluded", None, exclusion_reason="host_policy_denied"))
            continue
        item = _capture_entry(root, path, writer, budget, policy, operation_id, total)
        if item[0] is None:
            entry, signature, byte_count, unsupported_reason = item[1:]
            entries.append(entry)
            if unsupported_reason:
                unsupported.append(unsupported_reason)
            if signature is not None:
                signatures[path] = signature
            total += byte_count
            if total > budget.byte_ceiling:
                raise ValidationError("Eligible repository content exceeds the admitted baseline byte ceiling.")
        else:
            entry, signature, byte_count, exclusion = item
            entries.append(entry)
            signatures[path] = signature
            total += byte_count
            if total > budget.byte_ceiling:
                raise ValidationError("Eligible repository content exceeds the admitted baseline byte ceiling.")
            if exclusion:
                exclusions.append({"path": path, "reason": exclusion})
    entries.extend(BaselineEntry(path, "excluded", None, exclusion_reason="git_ignored") for path in ignored)
    entries.sort(key=lambda entry: entry.path)
    return entries, exclusions, sorted(set(unsupported)), signatures, total


def _capture_entry(root, path, writer, budget, policy, operation_id, total):
    target = root.joinpath(*PurePosixPath(path).parts)
    try:
        before = target.lstat()
    except OSError as exc:
        raise ValidationError(f"Repository path became unavailable during capture: {path}.") from exc
    signature = _stat_signature(before)
    if stat.S_ISLNK(before.st_mode):
        link = os.readlink(target)
        after = target.lstat()
        if _stat_signature(after) != signature:
            raise ConcurrentWriteError(f"Repository path changed during baseline capture: {path}.")
        raw = os.fsencode(link)
        if policy.admit_file(path, raw) is not True:
            return BaselineEntry(path, "excluded", None, exclusion_reason="host_file_policy_denied"), signature, 0, "host_file_policy_denied"
        reference = _write_artifact(
            writer, raw, _RAW_MEDIA, budget,
            f"{operation_id}:symlink:{path}:{sha256_bytes(raw)}",
        )
        return BaselineEntry(path, "symlink", stat.S_IMODE(before.st_mode), sha256_bytes(raw), len(raw), _reference_mapping(reference), link), signature, len(raw), ""
    if not stat.S_ISREG(before.st_mode):
        reason = "unsupported_file_type"
        return None, BaselineEntry(path, "excluded", stat.S_IMODE(before.st_mode), exclusion_reason=reason), signature, 0, reason
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(target, flags)
    except OSError as exc:
        raise ValidationError(f"Repository file could not be opened safely: {path}.") from exc
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or _stat_signature(opened) != signature:
            raise ConcurrentWriteError(f"Repository file changed before capture: {path}.")
        raw = _read_file(descriptor, max(0, budget.byte_ceiling - total))
        if _stat_signature(os.fstat(descriptor)) != signature:
            raise ConcurrentWriteError(f"Repository file changed during capture: {path}.")
    finally:
        os.close(descriptor)
    if policy.admit_file(path, raw) is not True:
        return BaselineEntry(path, "excluded", stat.S_IMODE(before.st_mode), exclusion_reason="host_file_policy_denied"), signature, 0, "host_file_policy_denied"
    reference = _write_artifact(
        writer, raw, _RAW_MEDIA, budget,
        f"{operation_id}:raw:{path}:{sha256_bytes(raw)}",
    )
    entry = BaselineEntry(path, "file", stat.S_IMODE(before.st_mode), reference.digest, len(raw), _reference_mapping(reference))
    return entry, signature, len(raw), ""


def _read_file(descriptor, remaining):
    chunks = []
    size = 0
    while True:
        chunk = os.read(descriptor, min(1024 * 1024, remaining + 1 - size))
        if not chunk:
            break
        size += len(chunk)
        if size > remaining:
            raise ValidationError("Eligible repository content exceeds the admitted baseline byte ceiling.")
        chunks.append(chunk)
    return b"".join(chunks)


def _verify_capture_stability(root, object_format, head, inventory, signatures):
    after_format, after_head = _git_identity(root)
    after_inventory = _git_inventory(root)
    if (object_format, head, inventory) != (after_format, after_head, after_inventory):
        raise ConcurrentWriteError("The Git identity or path inventory changed during baseline capture.")
    for path, signature in signatures.items():
        try:
            current = root.joinpath(*PurePosixPath(path).parts).lstat()
        except OSError as exc:
            raise ConcurrentWriteError(f"Repository path changed during baseline capture: {path}.") from exc
        if _stat_signature(current) != signature:
            raise ConcurrentWriteError(f"Repository path changed during baseline capture: {path}.")


def _write_shards(entries, writer, budget, operation_id):
    shards: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    empty_size = len(canonical_json({"entries": []}))
    current_size = empty_size
    for entry in entries:
        value = entry.to_mapping()
        single_size = len(canonical_json({"entries": [value]}))
        candidate_size = current_size + single_size - empty_size + bool(current)
        if candidate_size > MAX_JSON_BYTES:
            # Preserve the original canonical-JSON failure before considering a split.
            canonical_json({"entries": [*current, value]})
        if current and candidate_size > _BASELINE_SHARD_LIMIT:
            shards.append(current)
            current = [value]
            current_size = single_size
        else:
            current.append(value)
            current_size = candidate_size
        if current_size > _BASELINE_SHARD_LIMIT:
            raise ValidationError("One baseline entry exceeds the canonical shard size limit.")
    if current or not shards:
        shards.append(current)
    references = []
    for index, items in enumerate(shards):
        payload = canonical_json({"schema": "spec-relay-baseline-shard-v1", "index": index, "entries": items})
        reference = _write_artifact(
            writer, payload, _SHARD_MEDIA, budget,
            f"{operation_id}:shard:{index}:{sha256_bytes(payload)}",
        )
        references.append(reference)
    return tuple(references)


def _tree_identity(entries):
    digest = hashlib.sha256()
    for item in entries:
        material = {
            "path": item.path, "kind": item.kind, "mode": item.mode,
            "raw_sha256": item.raw_sha256, "symlink_target": item.symlink_target,
            "exclusion_reason": item.exclusion_reason,
        }
        encoded = canonical_json(material)
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return digest.hexdigest()


def _entry_map(entries):
    result = {}
    for entry in entries:
        if entry.path in result:
            raise ValidationError("A baseline cannot contain duplicate repository paths.")
        result[entry.path] = entry
    return result


def _validate_repo_path(path):
    parsed = PurePosixPath(path)
    if not isinstance(path, str) or not path or parsed.is_absolute() or ".." in parsed.parts or "\\" in path:
        raise ValidationError("A repository inventory contains an unsafe relative path.")


def _git(root, *args):
    result = subprocess.run(["git", "-C", str(root), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode:
        raise ValidationError("Git could not read the requested repository identity or inventory.")
    return result.stdout


def _nul_paths(raw):
    return tuple(item.decode("utf-8", "surrogateescape") for item in raw.split(b"\0") if item)


def _stat_signature(metadata):
    return metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns


def _reference_mapping(reference):
    if not isinstance(reference, ArtifactReference):
        raise ValidationError("Artifact writers must return exact immutable references.")
    return {"digest": reference.digest, "media_type": reference.media_type, "byte_length": reference.byte_length}


def _capture_policy_identity(policy):
    identity = policy.identity()
    if not isinstance(identity, CapturePolicyIdentity):
        raise ValidationError("The host capture policy must provide one typed policy identity.")
    return identity


def _require_stable_policy(policy, expected):
    if _capture_policy_identity(policy) != expected:
        raise CapturePolicyDenied("The host capture policy changed during repository capture.")


def _read_json_artifact(reader, reference, budget, operation_id, media_type):
    raw = reader(reference, budget, operation_id=operation_id)
    if (not isinstance(raw, bytes) or len(raw) != reference.byte_length
            or sha256_bytes(raw) != reference.digest):
        raise DigestMismatchError("A baseline artifact does not match its immutable reference.")
    try:
        value = json.loads(raw)
        if canonical_json(value) != raw:
            raise ValueError("non-canonical JSON")
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise DigestMismatchError("A baseline artifact is not canonical JSON.") from exc
    if reference.media_type != media_type:
        raise DigestMismatchError("A baseline artifact has an unexpected media type.")
    return value


def _parse_baseline_entry(item):
    if not isinstance(item, dict) or set(item) - {
        "path", "kind", "mode", "raw_sha256", "byte_length", "artifact", "symlink_target", "exclusion_reason",
    }:
        raise DigestMismatchError("A baseline path entry has an invalid shape.")
    path = item.get("path")
    _validate_repo_path(path)
    kind = item.get("kind")
    mode = item.get("mode")
    if mode is not None and (type(mode) is not int or mode < 0 or mode > 0o7777):
        raise DigestMismatchError("A baseline path entry has an invalid file mode.")
    if kind == "excluded":
        reason = item.get("exclusion_reason")
        if not isinstance(reason, str) or not reason.strip() or any(
            key in item for key in ("raw_sha256", "byte_length", "artifact", "symlink_target")
        ):
            raise DigestMismatchError("An excluded path must contain a reason and no source content.")
        return BaselineEntry(path, kind, mode, exclusion_reason=reason), None
    if kind not in {"file", "symlink"}:
        raise DigestMismatchError("A baseline path entry has an unsupported content kind.")
    reference = _parse_reference(item.get("artifact"), _RAW_MEDIA)
    return BaselineEntry(path, kind, mode, reference.digest, reference.byte_length,
                         _reference_mapping(reference), item.get("symlink_target")), reference


def _read_baseline_entry(item, reader, budget, operation_id):
    entry, reference = _parse_baseline_entry(item)
    if reference is None:
        return entry, None
    path, kind = entry.path, entry.kind
    raw = reader(reference, budget, operation_id=f"{operation_id}:raw:{path}")
    if (not isinstance(raw, bytes) or len(raw) != reference.byte_length
            or sha256_bytes(raw) != reference.digest
            or reference.digest != item.get("raw_sha256")
            or reference.byte_length != item.get("byte_length")):
        raise DigestMismatchError("A baseline file does not match its exact raw artifact reference.")
    symlink_target = entry.symlink_target
    if kind == "symlink":
        if not isinstance(symlink_target, str) or os.fsencode(symlink_target) != raw:
            raise DigestMismatchError("A baseline symlink target does not match its raw artifact bytes.")
    elif symlink_target is not None:
        raise DigestMismatchError("A regular baseline file cannot contain a symlink target.")
    return entry, raw


def _parse_reference(value, expected_media):
    if not isinstance(value, dict) or set(value) != {"digest", "media_type", "byte_length"}:
        raise DigestMismatchError("A baseline manifest contains an invalid artifact reference.")
    try:
        reference = ArtifactReference(value["digest"], value["media_type"], value["byte_length"])
    except ValidationError as exc:
        raise DigestMismatchError("A baseline manifest contains an invalid artifact reference.") from exc
    if reference.media_type != expected_media:
        raise DigestMismatchError("A baseline manifest links an artifact with the wrong media type.")
    return reference


def _write_artifact(writer, content, media_type, budget, operation_id):
    reference = writer.write_profile_artifact(
        content, media_type, budget, operation_id=operation_id,
    )
    if (not isinstance(reference, ArtifactReference)
            or reference.digest != sha256_bytes(content)
            or reference.media_type != media_type
            or reference.byte_length != len(content)):
        raise DigestMismatchError("The artifact writer returned a reference that does not match its bytes.")
    return reference


def _baseline_stream(baseline_id):
    return f"repository-baseline:{baseline_id}"
