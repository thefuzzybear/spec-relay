"""Test host run lease composition without claiming OS isolation."""

from contextlib import contextmanager
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import canonical_json, sha256_bytes
from ub_execute.context_bundle.run_workspace_host import ProtectedRunWorkspaceHost, RunWorkspaceSpec, _RunGitReader
from ub_execute.context_bundle.workspace_writer_authority import WorkspaceWriterAuthority


class _Workspace:
    def __init__(self, *args, **kwargs):
        self.active = False

    def open(self):
        self.active = True
        return self

    def current(self):
        return self.active

    def resource_identity(self):
        return {"device": 1, "inode": 2, "filesystem_id": [3, 4]}

    def close(self):
        self.active = False


class _WriterAuthority:
    def __init__(self):
        self.live = False
        self.mismatch = False
        self.resource_mismatch = False

    @contextmanager
    def admit_workspace(self, binding):
        self.live = True
        digest = sha256_bytes(canonical_json(binding)) if not self.mismatch else "0" * 64
        try:
            resource = {"device": 1, "inode": 2, "filesystem_id": [3, 4]}
            resource_sha256 = sha256_bytes(canonical_json(resource)) if not self.resource_mismatch else "0" * 64
            yield SimpleNamespace(guarantee="through_commit", binding_sha256=digest,
                                  resource_sha256=resource_sha256,
                                  current=lambda: self.live)
        finally:
            self.live = False


class RunWorkspaceHostTests(unittest.TestCase):
    def setUp(self):
        self.authority = _WriterAuthority()
        self.spec = RunWorkspaceSpec("project", "/host/workspace", 1234, ((1, 2, 3),),
            SimpleNamespace(baseline_sha256="a" * 64), object(), object(), object(), 100, 1024,
            "/opt/host/bin/git", "b" * 64)
        self.host = ProtectedRunWorkspaceHost([self.spec], self.authority)
        self.envelope = {"identity": {"derived_envelope_sha256": "c" * 64}}

    @patch("ub_execute.context_bundle.run_workspace_host.ProtectedWorkspace", _Workspace)
    def test_exact_writer_lease_is_held_and_retired_with_workspace(self):
        with self.host.admit_run_start("run", "project", self.envelope) as lease:
            self.assertTrue(lease.current())
            self.assertIs(lease.baseline, self.spec.baseline)
            self.assertIs(lease.snapshot, self.spec.snapshot)
            self.assertEqual(str(lease.git_reader.git), self.spec.git_executable)
        self.assertFalse(lease.current())
        self.assertFalse(self.authority.live)

    @patch("ub_execute.context_bundle.run_workspace_host.ProtectedWorkspace", _Workspace)
    def test_candidate_lease_keeps_workspace_fenced_and_evidence_immutable(self):
        evidence = {"candidate_sha256": "a" * 64, "source": {"changed_paths": ["src/a.py"]}}
        with patch("ub_execute.context_bundle.run_workspace_host.inspect_task_candidate", return_value=evidence):
            with self.host.admit_task_candidate("run", "project", self.envelope, object(), "task",
                                                 approved_plan_sha256="b" * 64) as lease:
                self.assertTrue(self.authority.live)
                self.assertTrue(lease.current())
                lease.evidence["source"]["changed_paths"].append("changed")
                self.assertEqual(["src/a.py"], lease.evidence["source"]["changed_paths"])
            self.assertFalse(lease.current())
            with self.assertRaises(AuthorityError):
                _ = lease.evidence
            self.assertFalse(self.authority.live)
            with self.assertRaisesRegex(AuthorityError, "changed during admission"):
                with self.host.admit_task_candidate("run", "project", self.envelope, object(), "task",
                                                     approved_plan_sha256="b" * 64):
                    self.authority.live = False

    @patch("ub_execute.context_bundle.run_workspace_host.ProtectedWorkspace", _Workspace)
    def test_changed_or_wrong_writer_lease_fails_closed(self):
        self.authority.mismatch = True
        with self.assertRaises(AuthorityError):
            with self.host.admit_run_start("run", "project", self.envelope):
                self.fail("A mismatched lease must not be admitted")
        self.authority.mismatch = False
        self.authority.resource_mismatch = True
        with self.assertRaises(AuthorityError):
            with self.host.admit_run_start("run", "project", self.envelope):
                self.fail("A different workspace must not be admitted")
        self.authority.resource_mismatch = False
        with self.assertRaises(AuthorityError):
            with self.host.admit_run_start("run", "project", self.envelope) as lease:
                self.authority.live = False
                self.assertFalse(lease.current())

    @patch("ub_execute.context_bundle.run_workspace_host.ProtectedWorkspace", _Workspace)
    def test_unregistered_project_is_rejected(self):
        with self.assertRaises(AuthorityError):
            with self.host.admit_run_start("run", "other", self.envelope):
                self.fail("An unknown project must not be admitted")

    @patch("ub_execute.context_bundle.run_workspace_host.ProtectedWorkspace", _Workspace)
    def test_host_uses_durable_writer_arbitration(self):
        binding = {"schema": "context-run-workspace-v1", "project_id": self.spec.project_id,
            "repository_root": self.spec.repository_root, "baseline_sha256": self.spec.baseline.baseline_sha256,
            "host_uid": self.spec.host_uid, "approved_volumes": [list(item) for item in self.spec.approved_volumes],
            "git_executable": self.spec.git_executable, "git_sha256": self.spec.git_sha256,
            "max_paths": self.spec.max_paths, "max_inventory_bytes": self.spec.max_inventory_bytes}
        resource = {"device": 1, "inode": 2, "filesystem_id": [3, 4]}
        with tempfile.TemporaryDirectory() as directory:
            authority = WorkspaceWriterAuthority(Path(directory) / "writers.sqlite3", {
                "project": {"binding": binding, "resource": resource}})
            host = ProtectedRunWorkspaceHost([self.spec], authority)
            with host.admit_run_start("run", "project", self.envelope) as lease:
                self.assertTrue(lease.current())
                with self.assertRaisesRegex(AuthorityError, "Another writer"):
                    with host.admit_run_start("other", "project", self.envelope):
                        self.fail("A second run must not share the workspace")

    def test_git_reader_checks_real_repository_and_executable_pin(self):
        if sys.platform == "darwin":
            result = subprocess.run(["/usr/bin/xcrun", "--find", "git"], capture_output=True, text=True)
            executable = Path(result.stdout.strip()) if result.returncode == 0 else Path("/missing")
        else:
            executable = Path("/usr/bin/git")
        if not executable.is_file():
            self.skipTest("The test needs the system Git executable")
        digest = hashlib.sha256(executable.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            subprocess.run([str(executable), "init", "-q", str(root)], check=True, capture_output=True)
            reader = _RunGitReader(executable, digest, time.monotonic() + 30)
            self.assertEqual(root, reader.repository_root(root))
            bad_reader = _RunGitReader(executable, "0" * 64, time.monotonic() + 30)
            with self.assertRaises(AuthorityError):
                bad_reader.repository_root(root)
            (root / ".git" / "config.worktree").write_text("[core]\n", encoding="ascii")
            with self.assertRaisesRegex(AuthorityError, "worktree configuration"):
                reader.repository_root(root)
            # Restore the fixture to test an external include separately.
            (root / ".git" / "config.worktree").rename(root / "worktree-config-fixture")
            with (root / ".git" / "config").open("a", encoding="ascii") as config:
                config.write("\n[include]\n path = /tmp/external-config\n")
            with self.assertRaisesRegex(AuthorityError, "unsupported setting"):
                reader.repository_root(root)


if __name__ == "__main__":
    unittest.main()
