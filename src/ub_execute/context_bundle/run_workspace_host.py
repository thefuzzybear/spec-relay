"""Compose run-start inspection with a trusted workspace writer fence.

The caller must isolate the writer authority from workers and route every
trusted-owner writer through it. The authority must also protect the Git
executable and its runtime dependencies. This module cannot establish those
boundaries.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import re
import time

from .baseline_git_index import _PinnedGitReader, _check_git_storage, _verify_git_executable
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


class _RunGitReader(_PinnedGitReader):
    """Repeat executable and Git storage checks for each tree inspection."""

    def __init__(self, path, digest, deadline):
        super().__init__(path, deadline)
        self._digest = digest

    def _read(self, root, args, maximum):
        _verify_git_executable(self.git, self._digest)
        result = super()._read(root, args, maximum)
        _verify_git_executable(self.git, self._digest)
        return result

    def repository_root(self, value):
        _verify_git_executable(self.git, self._digest)
        root = super().repository_root(value)
        _check_git_storage(self, root, None)
        _verify_git_executable(self.git, self._digest)
        return root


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
