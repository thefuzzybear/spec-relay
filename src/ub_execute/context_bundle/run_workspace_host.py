"""Compose run-start inspection with a trusted workspace writer fence.

The caller must isolate the writer authority from workers and route every
trusted-owner writer through it. The authority must also protect the Git
executable and its runtime dependencies. This module cannot establish those
boundaries.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import sys
import time
import uuid

from .baseline_git_index import (_GIT_OPTIONS, _PinnedGitReader, _bounded_output,
                                 _check_git_storage, _verify_git_executable)
from .errors import AuthorityError, ValidationError
from .identity import canonical_json, sha256_bytes
from .protected_workspace import ProtectedWorkspace


@dataclass(frozen=True)
class RunWorkspaceSpec:
    """Host-selected inputs for one protected run workspace."""

    project_id: str
    repository_root: str
    host_uid: int
    approved_volumes: tuple
    baseline: object
    snapshot: object
    budget: object
    policy: object
    max_paths: int
    max_inventory_bytes: int
    git_executable: str
    git_sha256: str
    timeout_seconds: int = 120

    def __post_init__(self):
        if (not isinstance(self.project_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", self.project_id)
                or not isinstance(self.repository_root, str) or not Path(self.repository_root).is_absolute()
                or not isinstance(self.git_executable, str) or not Path(self.git_executable).is_absolute()
                or (sys.platform == "darwin" and os.path.realpath(self.git_executable) == "/usr/bin/git")
                or type(self.host_uid) is not int or self.host_uid <= 0
                or not isinstance(self.approved_volumes, tuple) or not 1 <= len(self.approved_volumes) <= 8
                or any(not isinstance(volume, tuple) or len(volume) != 3
                       or any(type(value) is not int for value in volume) for volume in self.approved_volumes)
                or not isinstance(self.git_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", self.git_sha256)
                or not isinstance(getattr(self.baseline, "baseline_sha256", None), str)
                or not re.fullmatch(r"[0-9a-f]{64}", self.baseline.baseline_sha256)
                or type(self.max_paths) is not int or not 1 <= self.max_paths <= 1000000
                or type(self.max_inventory_bytes) is not int or not 1 <= self.max_inventory_bytes <= 64 * 1024 * 1024
                or type(self.timeout_seconds) is not int or not 1 <= self.timeout_seconds <= 3600):
            raise ValidationError("The host run workspace specification is invalid.")


def compose_verified_run_workspace(*, project_id, repository_root, host_uid, approved_volumes,
                                   baseline, artifact_store, artifact_reader, budget, policy,
                                   writer_authority, max_paths, max_inventory_bytes,
                                   git_executable, git_sha256, timeout_seconds=120):
    """Build a run host from verified baseline artifacts and a host capture policy."""
    from .baseline import RepositoryBaseline, _capture_policy_identity, read_repository_baseline
    from .baseline_staging import _checked_entries
    from .identity import json_value
    from .workspace_writer_ipc import WorkspaceWriterIPCClient

    if (not isinstance(baseline, RepositoryBaseline)
            or not isinstance(writer_authority, WorkspaceWriterIPCClient)
            or writer_authority._server_uid != host_uid or host_uid == os.geteuid()):
        raise AuthorityError("Run workspace composition needs a separate owner and its writer service.")
    if not all(callable(getattr(policy, name, None)) for name in ("identity", "admit_paths", "admit_file")):
        raise AuthorityError("Run workspace composition needs a host capture policy.")
    identity = _capture_policy_identity(policy)
    snapshot = read_repository_baseline(
        artifact_store, artifact_reader, baseline.manifest, budget,
        operation_id="run-workspace-baseline-" + uuid.uuid4().hex,
    )
    _checked_entries(baseline, snapshot, max_paths, budget.byte_ceiling)
    if (json_value(snapshot.manifest).get("capture_policy") != {
            "policy_id": identity.policy_id, "version": identity.version,
            "policy_sha256": identity.policy_sha256}
            or baseline.record.body.get("capture_policy_sha256") != identity.policy_sha256
            or _capture_policy_identity(policy) != identity):
        raise AuthorityError("Run workspace capture policy differs from the approved baseline.")
    spec = RunWorkspaceSpec(project_id, repository_root, host_uid, approved_volumes,
                            baseline, snapshot, budget, policy, max_paths, max_inventory_bytes,
                            git_executable, git_sha256, timeout_seconds)
    return ProtectedRunWorkspaceHost((spec,), writer_authority)


class _RunGitReader(_PinnedGitReader):
    """Repeat executable and Git storage checks for each tree inspection."""

    def __init__(self, path, digest, deadline):
        super().__init__(path, deadline)
        self._digest = digest

    def _read(self, root, args, maximum):
        _require_private_git_config(root)
        _verify_git_executable(self.git, self._digest)
        result = _bounded_output([str(self.git), *_GIT_OPTIONS, "-c", "core.excludesFile=/dev/null",
                                  "-C", str(root), *args], maximum, self.remaining())
        _verify_git_executable(self.git, self._digest)
        return result

    def repository_root(self, value):
        _verify_git_executable(self.git, self._digest)
        root = super().repository_root(value)
        _check_git_storage(self, root, None)
        _verify_git_executable(self.git, self._digest)
        return root


def _require_private_git_config(root):
    """Allow only the local settings needed by a host-managed Git directory."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    root_fd = git_fd = config_fd = None
    try:
        root_fd = os.open(root, directory_flags)
        git_fd = os.open(".git", directory_flags, dir_fd=root_fd)
        try:
            os.stat("config.worktree", dir_fd=git_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise AuthorityError("The host Git directory cannot use worktree configuration.")
        config_fd = os.open("config", file_flags, dir_fd=git_fd)
        before = os.fstat(config_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > 65536:
            raise AuthorityError("The host Git configuration is invalid.")
        data = bytearray()
        while len(data) <= 65536:
            chunk = os.read(config_fd, min(8192, 65537 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(config_fd)
        if (len(data) > 65536 or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise AuthorityError("The host Git configuration changed during inspection.")
        if any((value < 32 and value not in (9, 10, 13)) or value == 127 for value in data):
            raise AuthorityError("The host Git configuration has unsupported text.")
        try:
            lines = data.decode("ascii").splitlines()
        except UnicodeDecodeError as exc:
            raise AuthorityError("The host Git configuration has unsupported text.") from exc
        allowed = {"core.repositoryformatversion": {"0", "1"}, "core.filemode": {"true", "false"},
                   "core.bare": {"false"}, "core.logallrefupdates": {"true", "false"},
                   "core.ignorecase": {"true", "false"}, "core.precomposeunicode": {"true", "false"},
                   "extensions.objectformat": {"sha1", "sha256"}}
        section, seen = None, set()
        for line in lines:
            line = line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            header = re.fullmatch(r"\[(core|extensions)\]", line, re.IGNORECASE)
            if header:
                section = header.group(1).lower()
                continue
            item = re.fullmatch(r"([A-Za-z][A-Za-z0-9]*)\s*=\s*([A-Za-z0-9]+)", line)
            key = None if item is None or section is None else section + "." + item.group(1).lower()
            if key not in allowed or key in seen or item.group(2).lower() not in allowed[key]:
                raise AuthorityError("The host Git configuration contains an unsupported setting.")
            seen.add(key)
        if not {"core.repositoryformatversion", "core.bare"}.issubset(seen):
            raise AuthorityError("The host Git configuration is incomplete.")
    except OSError as exc:
        raise AuthorityError("The host Git configuration is unavailable.") from exc
    finally:
        for fd in (config_fd, git_fd, root_fd):
            if fd is not None:
                os.close(fd)


class _RunStartLease:
    guarantee = "through_commit"

    def __init__(self, spec, workspace, writer, binding_sha256, resource_sha256, reader):
        self.repository_root, self.snapshot, self.budget, self.policy = (
            spec.repository_root, spec.snapshot, spec.budget, spec.policy)
        self.baseline, self.max_paths, self.max_inventory_bytes = (
            spec.baseline, spec.max_paths, spec.max_inventory_bytes)
        self.git_reader = reader
        self._workspace, self._writer, self._binding_sha256 = workspace, writer, binding_sha256
        self._resource_sha256 = resource_sha256
        self._active = True

    def current(self):
        return (self._active and self._writer.guarantee == "through_commit"
                and self._writer.binding_sha256 == self._binding_sha256
                and self._writer.resource_sha256 == self._resource_sha256
                and self._writer.current() is True and self._workspace.current() is True)


class _TaskCandidateLease:
    """Keep the inspected candidate behind the workspace writer fence."""

    guarantee = "through_commit"

    def __init__(self, workspace_lease, evidence, history_lease=None):
        from .identity import json_value
        self._workspace_lease = workspace_lease
        self._evidence = json_value(evidence)
        self._history_lease = history_lease
        self._active = True

    @property
    def evidence(self):
        from .identity import json_value
        if self.current() is not True:
            raise AuthorityError("The candidate workspace lease is no longer current.")
        return json_value(self._evidence)

    def current(self):
        return (self._active and self._workspace_lease.current() is True
                and (self._history_lease is None or self._history_lease.current() is True))


def inspect_task_candidate(lease, task_map, task_id, *, approved_plan_sha256, accepted_base=None):
    """Inspect a committed candidate while the workspace writer fence is held.

    This is a host-only operation. The trusted host must create the lease and
    select the task map and approved plan identity. This inspection does not
    authorize a task or a check.
    """
    from .baseline import _inspect_entry_at, inspect_starting_tree
    from .baseline_git_index import _parse_index, _read_index_blobs, _validate_index_flags
    from .task_map import TaskMapRevisionV1

    if (not isinstance(lease, _RunStartLease) or lease.current() is not True
            or not isinstance(task_map, TaskMapRevisionV1)
            or task_map.source_plan_sha256 != approved_plan_sha256
            or not isinstance(task_id, str) or not task_id):
        raise AuthorityError("Candidate inspection needs the current workspace and exact approved task map.")
    task = next((item for item in task_map.tasks if item.task_id == task_id), None)
    if task is None or task.state not in {"pending", "active"} or not task.paths:
        raise AuthorityError("Candidate inspection needs an unfinished task with an exact path scope.")
    reader = lease.git_reader
    root = reader.repository_root(lease.repository_root)
    object_format, head = reader.identity(root)
    index_raw = reader._read(root, ("ls-files", "--stage", "-z"), lease.max_inventory_bytes)
    entries = _parse_index(index_raw, object_format, lease.max_paths)
    flags_raw = reader._read(root, ("ls-files", "--debug", "-z"), lease.max_inventory_bytes)
    _validate_index_flags(flags_raw, entries)
    reader._read(root, ("diff", "--cached", "--quiet", "HEAD", "--"), 1)
    if reader._read(root, ("status", "--porcelain=v1", "-z", "--untracked-files=all"),
                    lease.max_inventory_bytes):
        raise AuthorityError("Candidate inspection needs a clean committed workspace.")
    _verify_git_executable(reader.git, reader._digest)
    blobs = _read_index_blobs(reader.git, root, entries, object_format, lease.policy,
                              lease.budget.byte_ceiling, reader.deadline)
    _verify_git_executable(reader.git, reader._digest)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        total = 0
        for path, mode, oid in entries:
            item, _signature, used, reason = _inspect_entry_at(fd, path, lease.budget, lease.policy, total)
            total += used
            expected_kind = "symlink" if mode == "120000" else "file"
            if (reason or item.kind != expected_kind or item.raw_sha256 != sha256_bytes(blobs[oid])
                    or expected_kind == "file" and bool(item.mode & 0o111) != (mode == "100755")):
                raise AuthorityError("Candidate source differs from its committed Git content.")
    finally:
        os.close(fd)
    inspection = inspect_starting_tree(root, lease.snapshot, lease.budget, lease.policy,
        max_paths=lease.max_paths, max_inventory_bytes=lease.max_inventory_bytes, git_reader=reader)
    if (inspection.object_format != object_format or inspection.head_commit != head
            or inspection.unsupported_capabilities or inspection.drift.gaps):
        raise AuthorityError("Candidate inspection needs a complete current source inventory.")
    changed = tuple(sorted(set(inspection.drift.added) | set(inspection.drift.removed)
                           | set(inspection.drift.changed)))
    scope_changed = changed
    base_binding = None
    if accepted_base is not None:
        base_binding = _accepted_candidate_base(accepted_base, task_map, task_id, lease, object_format)
        reader._read(root, ("merge-base", "--is-ancestor", base_binding["head_commit"], head), 1)
        raw = reader._read(root, ("diff", "--no-ext-diff", "--no-renames", "--name-only", "-z",
                                  base_binding["head_commit"], head, "--"), lease.max_inventory_bytes)
        if raw and not raw.endswith(b"\0"):
            raise AuthorityError("Git returned an invalid candidate path list.")
        try:
            scope_changed = tuple(sorted(path.decode("utf-8") for path in raw.split(b"\0") if path))
        except UnicodeDecodeError as exc:
            raise AuthorityError("Candidate paths must use UTF-8.") from exc
        from .baseline import _validate_repo_path
        for path in scope_changed:
            _validate_repo_path(path)
        if len(scope_changed) > lease.max_paths or len(set(scope_changed)) != len(scope_changed):
            raise AuthorityError("Candidate path inventory is invalid.")
    if any(not any(path == scope or path.startswith(scope + "/") for scope in task.paths) for path in scope_changed):
        raise AuthorityError("Candidate changes are outside the task path scope.")
    if (reader.identity(root) != (object_format, head)
            or reader._read(root, ("ls-files", "--stage", "-z"), lease.max_inventory_bytes) != index_raw
            or reader._read(root, ("ls-files", "--debug", "-z"), lease.max_inventory_bytes) != flags_raw
            or reader._read(root, ("diff", "--cached", "--quiet", "HEAD", "--"), 1)
            or reader._read(root, ("status", "--porcelain=v1", "-z", "--untracked-files=all"),
                            lease.max_inventory_bytes) or lease.current() is not True
            or (accepted_base is not None and accepted_base[0].current() is not True)):
        raise AuthorityError("The candidate changed during inspection.")
    source = {"schema": "context-task-source-snapshot-v1", "object_format": object_format,
              "head_commit": head, "tree_sha256": inspection.tree_sha256,
              "baseline_sha256": lease.baseline.baseline_sha256, "changed_paths": list(changed)}
    if base_binding is not None:
        source["scope_base"] = base_binding
        source["scope_changed_paths"] = list(scope_changed)
    source_sha = sha256_bytes(canonical_json(source))
    candidate = {"schema": "context-task-candidate-v1", "task_id": task_id,
                 "task_map_sha256": task_map.map_sha256, "source_snapshot_sha256": source_sha}
    return {"candidate_sha256": sha256_bytes(canonical_json(candidate)),
            "source_snapshot_sha256": source_sha, "source": source, "candidate": candidate}


def _accepted_candidate_base(accepted_base, task_map, task_id, workspace, object_format):
    """Bind a task starting commit to an accepted event under its history lease."""
    from .host_event_admission import _TaskMapHistoryLease
    from .identity import json_value

    if (not isinstance(accepted_base, tuple) or len(accepted_base) != 2
            or not isinstance(accepted_base[0], _TaskMapHistoryLease)):
        raise AuthorityError("The task starting revision needs an authenticated history lease.")
    history_lease, source = accepted_base
    if history_lease.current() is not True or history_lease.task_map != task_map:
        raise AuthorityError("The task starting revision needs the current task map history.")
    source = json_value(source)
    fields = {"schema", "object_format", "head_commit", "tree_sha256", "baseline_sha256", "changed_paths"}
    if (not isinstance(source, dict) or set(source) not in (fields, fields | {"scope_base", "scope_changed_paths"})
            or source.get("schema") != "context-task-source-snapshot-v1"
            or source.get("object_format") != object_format
            or source.get("baseline_sha256") != workspace.baseline.baseline_sha256
            or not isinstance(source.get("head_commit"), str)
            or not re.fullmatch(r"[0-9a-f]{40}" if object_format == "sha1" else r"[0-9a-f]{64}", source["head_commit"])):
        raise AuthorityError("The task starting source snapshot is invalid.")
    history = history_lease.owner.event_service._history_snapshot(history_lease.run_id,
                                                                   "context-run:" + history_lease.run_id)
    if (history_lease.current() is not True
            or history.get("head") != {"revision": history_lease.run_head.revision,
                                        "event_sha256": history_lease.run_head.digest}):
        raise AuthorityError("The task starting revision history changed.")
    digest = sha256_bytes(canonical_json(source))
    events = [event for event in history.get("events", ())
              if event.get("event_type") == "context_task_accepted"
              and event.get("payload", {}).get("source_snapshot_sha256") == digest]
    if len(events) != 1:
        raise AuthorityError("The task starting revision needs one authenticated accepted candidate.")
    event = events[0]
    payload = event["payload"]
    tasks = {task.task_id: task for task in task_map.tasks}
    pending = list(tasks[task_id].depends_on)
    dependencies = set()
    while pending:
        dependency = pending.pop()
        if dependency not in dependencies:
            dependencies.add(dependency)
            pending.extend(tasks[dependency].depends_on)
    if payload.get("task_id") not in dependencies:
        raise AuthorityError("The accepted starting revision must belong to a task dependency.")
    candidate = {"schema": "context-task-candidate-v1", "task_id": payload.get("task_id"),
                 "task_map_sha256": payload.get("task_map_sha256"), "source_snapshot_sha256": digest}
    if (payload.get("run_id") != history_lease.run_id
            or payload.get("candidate_sha256") != sha256_bytes(canonical_json(candidate))):
        raise AuthorityError("The accepted candidate does not bind the task starting revision.")
    return {"head_commit": source["head_commit"], "source_snapshot_sha256": digest,
            "acceptance_event_sha256": event["event_sha256"]}


class ProtectedRunWorkspaceHost:
    """Admit a workspace while its host writer fence is held.

    The authority must serialize writers by the pinned filesystem identity,
    including path aliases, and bind each lease to the exact request digest.
    """

    def __init__(self, specs, writer_authority):
        if (not isinstance(specs, (tuple, list)) or not specs or len(specs) > 1024
                or any(not isinstance(spec, RunWorkspaceSpec) for spec in specs)
                or len({spec.project_id for spec in specs}) != len(specs)
                or not callable(getattr(writer_authority, "admit_workspace", None))):
            raise ValidationError("Run workspace host needs unique projects and a writer authority.")
        self._specs = {spec.project_id: spec for spec in specs}
        self._writer_authority = writer_authority

    @contextmanager
    def admit_task_candidate(self, run_id, project_id, envelope, task_map, task_id, *, approved_plan_sha256,
                             accepted_base=None):
        """Hold the protected workspace fence for a host-inspected candidate."""
        with self.admit_run_start(run_id, project_id, envelope) as workspace:
            options = {} if accepted_base is None else {"accepted_base": accepted_base}
            evidence = inspect_task_candidate(workspace, task_map, task_id,
                                              approved_plan_sha256=approved_plan_sha256, **options)
            if accepted_base is not None and accepted_base[0].run_id != run_id:
                raise AuthorityError("The task starting revision belongs to another run.")
            lease = _TaskCandidateLease(workspace, evidence,
                                        None if accepted_base is None else accepted_base[0])
            try:
                if lease.current() is not True:
                    raise AuthorityError("The candidate workspace lease is no longer current.")
                yield lease
                if lease.current() is not True:
                    raise AuthorityError("The candidate workspace lease changed during admission.")
            finally:
                lease._active = False

    @contextmanager
    def admit_run_start(self, run_id, project_id, envelope):
        spec = self._specs.get(project_id)
        identity = envelope.get("identity") if isinstance(envelope, dict) else None
        if (spec is None or not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", run_id)
                or not isinstance(identity, dict) or not isinstance(identity.get("derived_envelope_sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", identity["derived_envelope_sha256"])):
            raise AuthorityError("The host has no workspace for this run and envelope.")
        binding = {"schema": "context-run-workspace-v1", "run_id": run_id, "project_id": project_id,
                   "repository_root": spec.repository_root, "baseline_sha256": spec.baseline.baseline_sha256,
                   "envelope_sha256": identity["derived_envelope_sha256"],
                   "host_uid": spec.host_uid, "approved_volumes": [list(item) for item in spec.approved_volumes],
                   "git_executable": spec.git_executable, "git_sha256": spec.git_sha256,
                   "max_paths": spec.max_paths, "max_inventory_bytes": spec.max_inventory_bytes}
        digest = sha256_bytes(canonical_json(binding))
        workspace = ProtectedWorkspace(spec.repository_root, host_uid=spec.host_uid,
                                       approved_volumes=spec.approved_volumes,
                                       max_nodes=min(1000000, max(250000, spec.max_paths * 4)),
                                       deadline_seconds=spec.timeout_seconds)
        with self._writer_authority.admit_workspace(binding) as writer:
            if (getattr(writer, "guarantee", None) != "through_commit"
                    or getattr(writer, "binding_sha256", None) != digest
                    or not callable(getattr(writer, "current", None)) or writer.current() is not True):
                raise AuthorityError("The host did not hold the exact workspace writer lease.")
            workspace.open()
            lease = None
            try:
                resource_sha256 = sha256_bytes(canonical_json(workspace.resource_identity()))
                if getattr(writer, "resource_sha256", None) != resource_sha256:
                    raise AuthorityError("The host writer lease names another workspace.")
                reader = _RunGitReader(Path(spec.git_executable), spec.git_sha256,
                                       time.monotonic() + spec.timeout_seconds)
                lease = _RunStartLease(spec, workspace, writer, digest, resource_sha256, reader)
                if not lease.current():
                    raise AuthorityError("The host workspace lease is no longer current.")
                yield lease
                if not lease.current():
                    raise AuthorityError("The host workspace lease changed before release.")
            finally:
                if lease is not None:
                    lease._active = False
                workspace.close()
