"""Fail-closed cleanup tests for the Docker check runner."""

import hashlib
import json
from contextlib import contextmanager
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.host_check_runner import HostIsolatedCheckRunner
from ub_execute.context_bundle.identity import canonical_json, sha256_bytes


class HostCheckRunnerCleanupTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="host-check-cleanup-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.runner = object.__new__(HostIsolatedCheckRunner)
        self.runner.result_directory = self.root
        # This fixture mocks the host admission and isolates cleanup behavior only.
        self.runner._daemon_trust_qualified = True

    def test_remove_failure_keeps_durable_container_intent(self):
        name = "context-check-" + "a" * 32
        container_id = "b" * 64
        self.runner._write_container_intent(name, container_id)
        with patch.object(self.runner, "_docker_raw", side_effect=AuthorityError("daemon unavailable")):
            with self.assertRaisesRegex(AuthorityError, "daemon unavailable"):
                self.runner._remove_container(container_id)
        self.assertTrue((self.root / (".container-intent-" + name + ".json")).exists())

    def test_ambiguous_inspect_error_does_not_prove_container_absent(self):
        name = "context-check-" + "c" * 32
        container_id = "d" * 64
        self.runner._write_container_intent(name, container_id)
        with patch.object(self.runner, "_docker_raw", side_effect=[
                 subprocess.CompletedProcess(["docker", "rm"], 0, b"", b""),
                 subprocess.CompletedProcess(["docker", "inspect"], 1, b"", b"permission denied")]) as remove:
            with self.assertRaisesRegex(AuthorityError, "could not prove"):
                self.runner._remove_container(container_id)
        self.assertEqual(2, remove.call_count)
        self.assertTrue((self.root / (".container-intent-" + name + ".json")).exists())

    def test_lost_create_response_keeps_intent_until_recovery_proves_removal(self):
        name = "context-check-" + "e" * 32
        container_id = "f" * 64
        calls = []

        def docker_call(args, **_kwargs):
            calls.append(args)
            if args[0] == "create":
                raise AuthorityError("create response was lost")
            if args[0] == "ps":
                return b""
            raise AssertionError("Unexpected Docker request: " + repr(args))

        with patch.object(self.runner, "_docker_call", side_effect=docker_call):
            with self.assertRaisesRegex(AuthorityError, "remains unresolved"):
                self.runner._create_named_container(name, ["create", "--name", name], timeout=1)
        intent = self.root / (".container-intent-" + name + ".json")
        self.assertTrue(intent.exists())
        self.assertEqual({"schema": "context-check-container-intent-v1", "name": name,
                          "container_id": None}, json.loads(intent.read_bytes()))

        def recover_call(args, **_kwargs):
            if args[0] == "ps":
                return (container_id + "\n").encode("ascii")
            if args == ["rm", "-f", container_id]:
                return b""
            raise AssertionError("Unexpected Docker request: " + repr(args))

        with patch.object(self.runner, "_docker_call", side_effect=recover_call), \
             patch.object(self.runner, "_docker_raw", side_effect=[
                 subprocess.CompletedProcess(["docker", "rm"], 1, b"", b"Error: No such container: " + container_id.encode("ascii")),
                 subprocess.CompletedProcess(["docker", "inspect"], 1, b"", b"Error: No such container: " + container_id.encode("ascii"))]):
            self.runner._reconcile_container_intents()
        self.assertFalse(intent.exists())

    def test_snapshot_cleanup_runs_when_container_cleanup_fails(self):
        from ub_execute.context_bundle.host_event_admission import _TaskMapHistoryLease
        from ub_execute.context_bundle.run_workspace_host import _RunStartLease, _TaskCandidateLease

        task_map = SimpleNamespace(map_sha256="1" * 64,
                                   tasks=(SimpleNamespace(task_id="task-1", checks=("check-1",)),))
        admission = SimpleNamespace()
        history_lease = _TaskMapHistoryLease(
            admission, None, None, task_map, (), "plan-1", None, "run-1",
            SimpleNamespace(revision=1, digest="2" * 64), None,
        )
        history_lease.current = lambda: True
        source = {"schema": "source-v1", "head_commit": "3" * 40, "tree_sha256": "4" * 64,
                  "baseline_sha256": "5" * 64}
        source_sha = sha256_bytes(canonical_json(source))
        candidate = {"task_id": "task-1", "task_map_sha256": task_map.map_sha256,
                     "source_snapshot_sha256": source_sha}
        evidence = {"candidate": candidate, "source": source,
                    "candidate_sha256": sha256_bytes(canonical_json(candidate)),
                    "source_snapshot_sha256": source_sha}
        workspace = SimpleNamespace(
            guarantee="through_commit", binding_sha256="6" * 64, resource_sha256="7" * 64,
            current=lambda: True,
        )
        run_workspace = _RunStartLease(
            SimpleNamespace(repository_root="/repo", snapshot=None, budget=None, policy=None,
                            baseline=SimpleNamespace(baseline_sha256=source["baseline_sha256"]),
                            max_paths=10, max_inventory_bytes=1000),
            SimpleNamespace(current=lambda: True), workspace, "6" * 64, "7" * 64, None,
        )
        candidate_lease = _TaskCandidateLease(run_workspace, evidence)
        candidate_lease.current = lambda: True

        self.runner.task_map_admission = admission
        @contextmanager
        def unlocked_runner():
            yield
        self.runner._exclusive_execution_lock = unlocked_runner
        candidate_result = SimpleNamespace(
            execution_config={
                "schema": "context-check-execution-v2",
                "runtime": {"image_ref": "image@sha256:" + "8" * 64,
                            "image_digest": "8" * 64, "executable": "/bin/test",
                            "executable_sha256": "9" * 64},
                "isolation_policy": {"profile": "docker_container_v1",
                                     "network": {"mode": "none", "endpoints": []},
                                     "candidate_access": "read_only", "scratch_access": "private",
                                     "credential_access": "deny", "child_processes": "contained"},
                "working_directory": ".", "timeout_seconds": 10, "argv": [], "environment": {},
            },
            plan_stream="plan-1", plan_sha256="a" * 64, catalog_sha256="b" * 64,
            check_sha256="c" * 64,
        )
        self.runner._reconcile_container_intents = Mock()
        self.runner._verify_run_candidate_binding = Mock()
        self.runner._resolver = Mock(return_value=SimpleNamespace(resolve=Mock(return_value=candidate_result)))
        self.runner._check_runner_identity = Mock()
        self.runner._verify_image_and_executable = Mock(return_value=({}, "image-id"))
        self.runner._effective_environment = Mock(return_value={})
        self.runner._create_container = Mock(return_value=("a" * 64, {"image_id": "image-id"}))
        self.runner._start_container = Mock(return_value=(0, hashlib.sha256(), 0,
                                                          hashlib.sha256(), 0, False))
        self.runner._remove_container = Mock(side_effect=AuthorityError("container cleanup failed"))
        snapshot = self.root / "snapshot"
        snapshot.mkdir()
        with patch("ub_execute.context_bundle.host_check_runner._materialize_git_candidate",
                   return_value=(snapshot, "d" * 64)), \
             patch("ub_execute.context_bundle.host_check_runner._remove_snapshot") as remove_snapshot:
            with self.assertRaisesRegex(AuthorityError, "container cleanup failed"):
                self.runner.run(history_lease, candidate_lease, "check-1")
        remove_snapshot.assert_called_once_with(snapshot)

        current = [True]
        candidate_lease.current = lambda: current[0]
        self.runner._remove_container = Mock(side_effect=lambda _container: current.__setitem__(0, False))
        self.runner._save_result = Mock()
        with patch("ub_execute.context_bundle.host_check_runner._materialize_git_candidate",
                   return_value=(snapshot, "d" * 64)), \
             patch("ub_execute.context_bundle.host_check_runner._remove_snapshot"):
            with self.assertRaisesRegex(AuthorityError, "before check evidence was signed"):
                self.runner.run(history_lease, candidate_lease, "check-1")
        self.runner._save_result.assert_not_called()


if __name__ == "__main__":
    unittest.main()
