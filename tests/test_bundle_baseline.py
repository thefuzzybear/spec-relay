"""Behavior tests for immutable repository baselines."""

import json
import os
from dataclasses import replace
from pathlib import Path
import subprocess
import shutil
import tempfile
import unittest
from unittest.mock import patch

from ub_execute.context_bundle.baseline import (capture_repository_baseline, read_repository_baseline,
                                                read_repository_baseline_inventory, read_repository_baseline_partition,
                                                inspect_starting_tree, validate_run_start_baseline)
from ub_execute.context_bundle.capture import CapturePolicyDenied, CapturePolicyIdentity, ExplicitBaselineCapturePolicy
from ub_execute.context_bundle.errors import AuthorityError, DigestMismatchError, ValidationError
from ub_execute.context_bundle.identity import sha256_bytes
from ub_execute.context_bundle.storage import BundleStore, ProfileArtifactBudgetV1
from ub_execute.context_bundle.identity import canonical_json


class TestCapturePolicy:
    def __init__(self, denied_paths=()):
        self.denied_paths = set(denied_paths)
        self.file_checks = []

    def identity(self):
        return CapturePolicyIdentity("test-policy", "1", "a" * 64)

    def admit_paths(self, requested):
        return all(path not in self.denied_paths for path in requested)

    def admit_packet(self, packet):
        return True

    def admit_file(self, path, content):
        self.file_checks.append(path)
        return path not in self.denied_paths


class TestProfileArtifactWriter:
    def __init__(self, store):
        self.store = store
        self.operations = []

    def write_profile_artifact(self, content, media_type, budget, *, operation_id):
        self.operations.append(operation_id)
        digest = self.store.put_artifact(content, media_type)
        return self.store.artifact_reference(digest)

    def read_profile_artifact(self, reference, budget, *, operation_id):
        self.operations.append(operation_id)
        return self.store.read_artifact_reference(reference)


class RepositoryBaselineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "repo"
        self.root.mkdir()
        self._git("init", "-q")
        self._git("config", "user.email", "test@example.invalid")
        self._git("config", "user.name", "Test Runner")
        (self.root / "tracked.txt").write_bytes(b"original\x00content")
        (self.root / "run.sh").write_text("#!/bin/sh\necho ready\n", encoding="utf-8")
        os.chmod(self.root / "run.sh", 0o755)
        (self.root / "ignored.cache").write_bytes(b"excluded generated data")
        (self.root / ".gitignore").write_text("ignored.cache\n", encoding="utf-8")
        (self.root / "private.txt").write_bytes(b"private source bytes")
        (self.root / "link.txt").symlink_to("tracked.txt")
        self._git("add", ".gitignore", "tracked.txt", "run.sh", "private.txt", "link.txt")
        self._git("commit", "-qm", "fixture")
        self.store = BundleStore(Path(self.temp.name) / "profile" / "store.sqlite")
        self.writer = TestProfileArtifactWriter(self.store)
        self.budget = ProfileArtifactBudgetV1("baseline-test", "b" * 64, 2 * 1024 * 1024, "test-profile")

    def tearDown(self):
        self.temp.cleanup()

    def _git(self, *args):
        result = subprocess.run(["git", "-C", str(self.root), *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return result.stdout

    def test_candidate_inspection_binds_committed_source_and_task_scope(self):
        import hashlib
        import time
        from types import SimpleNamespace
        from ub_execute.context_bundle.baseline_git_index import _PinnedGitReader
        from ub_execute.context_bundle.run_workspace_host import _RunStartLease, inspect_task_candidate
        from ub_execute.context_bundle.task_map import TaskMapTaskV1, _make_task_map

        executable = Path(shutil.which("git")).resolve()
        if str(executable) == "/usr/bin/git" and os.uname().sysname == "Darwin":
            result = subprocess.run(["/usr/bin/xcrun", "--find", "git"], capture_output=True, text=True)
            if result.returncode:
                self.skipTest("The test needs a pinned Git executable.")
            executable = Path(result.stdout.strip()).resolve()
        (self.root / "ignored.cache").rename(Path(self.temp.name) / "ignored.cache")
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="candidate-baseline", operation_id="candidate-capture", idempotency_key="candidate-capture")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                            operation_id="candidate-read")
        (self.root / "tracked.txt").write_text("candidate content", encoding="utf-8")
        self._git("add", "tracked.txt")
        self._git("commit", "-qm", "candidate")
        reader = _PinnedGitReader(executable, time.monotonic() + 30)
        reader._digest = hashlib.sha256(executable.read_bytes()).hexdigest()
        spec = SimpleNamespace(repository_root=str(self.root), snapshot=snapshot, budget=self.budget,
                               policy=policy, baseline=baseline, max_paths=100, max_inventory_bytes=65536)
        workspace = SimpleNamespace(current=lambda: True)
        writer = SimpleNamespace(guarantee="through_commit", binding_sha256="binding",
                                 resource_sha256="resource", current=lambda: True)
        lease = _RunStartLease(spec, workspace, writer, "binding", "resource", reader)
        task = TaskMapTaskV1("task", "task", "owner", ("req",), ("criterion",), (),
                             ("tracked.txt",), ("unit",), state="active")
        task_map = _make_task_map(0, "a" * 64, None, ("tracked.txt",), ("req",),
                                  ("criterion",), (task,), ())
        result = inspect_task_candidate(lease, task_map, "task", approved_plan_sha256="a" * 64)
        self.assertEqual(["tracked.txt"], result["source"]["changed_paths"])
        self.assertEqual(self._git("rev-parse", "HEAD").decode().strip(), result["source"]["head_commit"])
        self.assertEqual(64, len(result["candidate_sha256"]))
        ignored = Path(self.temp.name) / "ignored.cache"
        ignored.rename(self.root / "ignored.cache")
        with self.assertRaisesRegex(AuthorityError, "complete current source inventory"):
            inspect_task_candidate(lease, task_map, "task", approved_plan_sha256="a" * 64)
        (self.root / "ignored.cache").rename(ignored)
        (self.root / "tracked.txt").write_text("uncommitted", encoding="utf-8")
        with self.assertRaises(AuthorityError):
            inspect_task_candidate(lease, task_map, "task", approved_plan_sha256="a" * 64)
        self._git("add", "tracked.txt")
        self._git("commit", "-qm", "another candidate")
        self._git("update-index", "--assume-unchanged", "tracked.txt")
        (self.root / "tracked.txt").write_text("hidden modification", encoding="utf-8")
        with self.assertRaises(ValidationError):
            inspect_task_candidate(lease, task_map, "task", approved_plan_sha256="a" * 64)
        self._git("update-index", "--no-assume-unchanged", "tracked.txt")
        (self.root / "tracked.txt").write_text("uncommitted", encoding="utf-8")
        (self.root / "run.sh").write_text("outside scope", encoding="utf-8")
        self._git("add", "run.sh")
        self._git("commit", "-qm", "outside scope")
        with self.assertRaisesRegex(AuthorityError, "outside the task"):
            inspect_task_candidate(lease, task_map, "task", approved_plan_sha256="a" * 64)

    def test_later_candidate_uses_authenticated_accepted_starting_revision(self):
        import hashlib
        import time
        from types import SimpleNamespace
        from ub_execute.context_bundle.baseline_git_index import _PinnedGitReader
        from ub_execute.context_bundle.host_event_admission import _TaskMapHistoryLease
        from ub_execute.context_bundle.run_workspace_host import _RunStartLease, inspect_task_candidate
        from ub_execute.context_bundle.task_map import TaskMapTaskV1, _make_task_map

        executable = Path(shutil.which("git")).resolve()
        (self.root / "ignored.cache").rename(Path(self.temp.name) / "ignored.cache")
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="two-tasks", operation_id="two-capture", idempotency_key="two-capture")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                            operation_id="two-read")
        reader = _PinnedGitReader(executable, time.monotonic() + 30)
        reader._digest = hashlib.sha256(executable.read_bytes()).hexdigest()
        spec = SimpleNamespace(repository_root=str(self.root), snapshot=snapshot, budget=self.budget,
                               policy=policy, baseline=baseline, max_paths=100, max_inventory_bytes=65536)
        writer = SimpleNamespace(guarantee="through_commit", binding_sha256="binding",
                                 resource_sha256="resource", current=lambda: True)
        lease = _RunStartLease(spec, SimpleNamespace(current=lambda: True), writer, "binding", "resource", reader)
        first = TaskMapTaskV1("first", "first", "one", ("req",), ("criterion",), (),
                              ("tracked.txt",), ("unit",))
        second = TaskMapTaskV1("second", "second", "two", ("req-2",), ("criterion-2",), ("first",),
                               ("run.sh",), ("unit",))
        task_map = _make_task_map(0, "a" * 64, None, ("tracked.txt", "run.sh"), ("req", "req-2"),
                                  ("criterion", "criterion-2"), (first, second), ())
        (self.root / "tracked.txt").write_text("first task", encoding="utf-8")
        self._git("add", "tracked.txt")
        self._git("commit", "-qm", "first task")
        accepted = inspect_task_candidate(lease, task_map, "first", approved_plan_sha256="a" * 64)
        payload = {"run_id": "run", "task_id": "first", "task_map_sha256": task_map.map_sha256,
                   "source_snapshot_sha256": accepted["source_snapshot_sha256"],
                   "candidate_sha256": accepted["candidate_sha256"]}
        history = {"head": {"revision": 4, "event_sha256": "b" * 64}, "events": [{
            "event_type": "context_task_accepted", "event_sha256": "c" * 64, "payload": payload}]}
        history_lease = object.__new__(_TaskMapHistoryLease)
        history_lease.run_id = "run"
        history_lease.task_map = task_map
        history_lease.run_head = SimpleNamespace(revision=4, digest="b" * 64)
        history_lease.owner = SimpleNamespace(event_service=SimpleNamespace(
            _history_snapshot=lambda *_args: history))
        (self.root / "run.sh").write_text("second task", encoding="utf-8")
        self._git("add", "run.sh")
        self._git("commit", "-qm", "second task")
        with patch.object(_TaskMapHistoryLease, "current", return_value=True):
            with self.assertRaisesRegex(AuthorityError, "outside the task"):
                inspect_task_candidate(lease, task_map, "second", approved_plan_sha256="a" * 64)
            result = inspect_task_candidate(lease, task_map, "second", approved_plan_sha256="a" * 64,
                                            accepted_base=(history_lease, accepted["source"]))
            self.assertEqual(["run.sh"], result["source"]["scope_changed_paths"])
            self.assertEqual("c" * 64, result["source"]["scope_base"]["acceptance_event_sha256"])
            payload["task_id"] = "second"
            payload["candidate_sha256"] = sha256_bytes(canonical_json({
                "schema": "context-task-candidate-v1", "task_id": "second",
                "task_map_sha256": task_map.map_sha256,
                "source_snapshot_sha256": accepted["source_snapshot_sha256"],
            }))
            with self.assertRaisesRegex(AuthorityError, "task dependency"):
                inspect_task_candidate(lease, task_map, "second", approved_plan_sha256="a" * 64,
                                       accepted_base=(history_lease, accepted["source"]))
            payload["task_id"] = "first"
            payload["candidate_sha256"] = accepted["candidate_sha256"]
            altered = dict(accepted["source"], head_commit="d" * 40)
            with self.assertRaises(AuthorityError):
                inspect_task_candidate(lease, task_map, "second", approved_plan_sha256="a" * 64,
                                       accepted_base=(history_lease, altered))
            (self.root / "tracked.txt").write_text("unapproved second change", encoding="utf-8")
            self._git("add", "tracked.txt")
            self._git("commit", "-qm", "out of scope")
            with self.assertRaisesRegex(AuthorityError, "outside the task"):
                inspect_task_candidate(lease, task_map, "second", approved_plan_sha256="a" * 64,
                                       accepted_base=(history_lease, accepted["source"]))
        with patch.object(_TaskMapHistoryLease, "current", return_value=False):
            with self.assertRaises(AuthorityError):
                inspect_task_candidate(lease, task_map, "second", approved_plan_sha256="a" * 64,
                                       accepted_base=(history_lease, accepted["source"]))

    def test_verified_baseline_builds_run_workspace_with_exact_policy(self):
        from ub_execute.context_bundle.run_workspace_host import compose_verified_run_workspace
        from ub_execute.context_bundle.workspace_writer_ipc import WorkspaceWriterIPCClient

        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(
            self.root, self.store, self.writer, self.budget, policy,
            baseline_id="workspace-baseline", operation_id="workspace-capture",
            idempotency_key="workspace-capture",
        )
        owner = os.geteuid() + 1000
        writer = WorkspaceWriterIPCClient("/private/tmp/spec-relay-writer.sock", b"w" * 32,
                                          server_uid=owner)
        args = dict(project_id="project", repository_root=str(self.root), host_uid=owner,
                    approved_volumes=((1, 2, 3),), baseline=baseline, artifact_store=self.store,
                    artifact_reader=self.writer, budget=self.budget, policy=policy,
                    writer_authority=writer, max_paths=100, max_inventory_bytes=65536,
                    git_executable="/usr/bin/false", git_sha256="b" * 64)
        host = compose_verified_run_workspace(**args)
        self.assertEqual(host._specs["project"].baseline.baseline_sha256, baseline.baseline_sha256)
        self.assertEqual(host._specs["project"].snapshot.raw_artifacts["tracked.txt"], b"original\x00content")

        class ChangedPolicy(TestCapturePolicy):
            def identity(self):
                return CapturePolicyIdentity("other-policy", "1", "c" * 64)

        with self.assertRaises(AuthorityError):
            compose_verified_run_workspace(**{**args, "policy": ChangedPolicy()})
        with self.assertRaises(AuthorityError):
            compose_verified_run_workspace(**{**args, "host_uid": os.geteuid()})

    def test_explicit_baseline_policy_binds_paths_and_excludes_unapproved_files(self):
        paths = ("tracked.txt", ".gitignore", "link.txt", "run.sh")
        policy = ExplicitBaselineCapturePolicy("approved-paths", paths)
        self.assertEqual(policy.identity(), ExplicitBaselineCapturePolicy("approved-paths", tuple(reversed(paths))).identity())
        self.assertNotEqual(policy.identity(), ExplicitBaselineCapturePolicy("approved-paths", paths[:-1]).identity())
        self.assertFalse(policy.admit_paths(("private.txt",)))
        self.assertFalse(policy.admit_file("private.txt", b"private source bytes"))
        with self.assertRaises(ValidationError):
            ExplicitBaselineCapturePolicy("approved-paths", ("../secret",))
        for unsafe in ("a/./b", ".git/config", "a\x00b", None):
            with self.assertRaises(ValidationError):
                ExplicitBaselineCapturePolicy("approved-paths", (unsafe,))
        baseline = capture_repository_baseline(
            self.root, self.store, self.writer, self.budget, policy,
            baseline_id="explicit-baseline", operation_id="explicit-capture",
            idempotency_key="explicit-capture",
        )
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                            operation_id="explicit-read")
        self.assertEqual(snapshot.entries["private.txt"].exclusion_reason, "host_policy_denied")
        self.assertNotIn("private.txt", snapshot.raw_artifacts)
        self.assertEqual(snapshot.manifest["capture_policy"]["policy_sha256"], policy.identity().policy_sha256)
        inspection = inspect_starting_tree(self.root, snapshot, self.budget, policy,
                                           max_paths=100, max_inventory_bytes=65536)
        self.assertEqual(inspection.tree_sha256, baseline.tree_sha256)

    def test_configured_run_host_loads_verified_baseline_and_writer_key(self):
        from types import SimpleNamespace
        from ub_execute.context_bundle.host_config import _compose_run_workspace_host
        from ub_execute.context_bundle.identity import json_value

        paths = ("tracked.txt", ".gitignore", "link.txt", "run.sh")
        policy = ExplicitBaselineCapturePolicy("configured-policy", paths)
        baseline = capture_repository_baseline(
            self.root, self.store, self.writer, self.budget, policy,
            baseline_id="configured-baseline", operation_id="configured-capture",
            idempotency_key="configured-capture",
        )
        record = baseline.record
        reference = baseline.manifest
        baseline_config = {"record": {"id": record.id, "revision": record.revision, "kind": record.kind,
                                      "schema_version": record.schema_version, "body": json_value(record.body),
                                      "content_sha256": record.content_sha256},
                           "manifest": {"digest": reference.digest, "media_type": reference.media_type,
                                        "byte_length": reference.byte_length},
                           "repository_root": baseline.repository_root, "object_format": baseline.object_format,
                           "head_commit": baseline.head_commit, "tree_sha256": baseline.tree_sha256,
                           "entry_count": baseline.entry_count, "excluded": list(baseline.excluded),
                           "unsupported_capabilities": list(baseline.unsupported_capabilities)}
        key = Path(self.temp.name) / "writer.key"
        key.write_bytes(b"w" * 32)
        key.chmod(0o600)
        config = {"project_id": "project", "repository_root": str(self.root), "host_uid": os.geteuid() + 1000,
                  "approved_volumes": [[1, 2, 3]], "baseline": baseline_config,
                  "writer_socket_path": "/private/tmp/spec-relay-writer.sock", "writer_key_path": str(key),
                  "writer_key_sha256": sha256_bytes(key.read_bytes()), "max_paths": 100,
                  "max_inventory_bytes": 65536, "git_executable": "/usr/bin/false", "git_sha256": "b" * 64,
                  "timeout_seconds": 120}
        verifier = SimpleNamespace(_store=self.store, read_profile_artifact=self.writer.read_profile_artifact)
        runtime = SimpleNamespace(context_baseline_capture_policy=policy, context_source_artifact_budget=self.budget,
                                  _context_planning_store=lambda: verifier)
        host = _compose_run_workspace_host(runtime, config)
        self.assertEqual(host._specs["project"].baseline.baseline_sha256, baseline.baseline_sha256)
        self.assertEqual(host._specs["project"].snapshot.raw_artifacts["tracked.txt"], b"original\x00content")
        with self.assertRaises(AuthorityError):
            _compose_run_workspace_host(runtime, {**config, "writer_key_sha256": "0" * 64})
        changed = {**baseline_config, "record": {**baseline_config["record"], "content_sha256": "0" * 64}}
        with self.assertRaises(AuthorityError):
            _compose_run_workspace_host(runtime, {**config, "baseline": changed})

    def test_full_eligible_baseline_records_git_identity_inventory_and_raw_artifacts(self):
        """The manifest captures tracked, untracked, binary, executable, and symlink state."""
        (self.root / "untracked.bin").write_bytes(b"new\x00untracked")
        policy = TestCapturePolicy()
        result = capture_repository_baseline(
            self.root, self.store, self.writer, self.budget, policy,
            baseline_id="baseline-fixture", operation_id="capture-1",
            idempotency_key="baseline-fixture-1",
        )

        self.assertEqual(result.object_format, "sha1")
        self.assertEqual(result.head_commit, self._git("rev-parse", "HEAD").decode().strip())
        self.assertEqual(result.entry_count, 7)
        self.assertEqual(result.record.kind, "repository_baseline")
        self.assertEqual(len(result.baseline_sha256), 64)
        snapshot = read_repository_baseline(
            self.store, self.writer, result.manifest, self.budget, operation_id="read-manifest",
        )
        manifest = snapshot.manifest
        self.assertEqual(manifest["tree_sha256"], result.tree_sha256)
        self.assertEqual(manifest["complete"], True)
        shard_ref = manifest["shards"][0]
        shard = json.loads(self.store.read_artifact_reference(self._reference(shard_ref)))
        entries = {item["path"]: item for item in shard["entries"]}
        self.assertEqual(entries["ignored.cache"]["exclusion_reason"], "git_ignored")
        self.assertEqual(entries["tracked.txt"]["raw_sha256"], sha256_bytes(b"original\x00content"))
        self.assertEqual(self.store.read_artifact_reference(self._reference(entries["tracked.txt"]["artifact"])), b"original\x00content")
        self.assertEqual(snapshot.raw_artifacts["tracked.txt"], b"original\x00content")
        self.assertEqual(snapshot.entries["link.txt"].symlink_target, "tracked.txt")
        self.assertEqual(entries["run.sh"]["mode"] & 0o111, 0o111)
        self.assertEqual(entries["link.txt"]["symlink_target"], "tracked.txt")
        self.assertTrue(any(item.startswith("capture-1:raw:tracked.txt:") for item in self.writer.operations))
        event = self.store.events("repository-baseline:baseline-fixture")
        self.assertEqual(event[0]["payload"]["baseline_sha256"], result.baseline_sha256)

    def test_starting_tree_inspection_detects_content_mode_and_inventory_changes(self):
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="start-baseline", operation_id="capture-start", idempotency_key="capture-start")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-start")
        limits = {"max_paths": 100, "max_inventory_bytes": 65536}
        before = inspect_starting_tree(self.root, snapshot, self.budget, policy, **limits)
        self.assertEqual(baseline.tree_sha256, before.tree_sha256)
        self.assertTrue(before.head_matches_baseline)
        self.assertEqual((), before.drift.changed)
        (self.root / "tracked.txt").write_bytes(b"changed while HEAD stays the same")
        (self.root / "new.txt").write_text("new source", encoding="utf-8")
        os.chmod(self.root / "run.sh", 0o644)
        operations = tuple(self.writer.operations)
        after = inspect_starting_tree(self.root, snapshot, self.budget, policy, **limits)
        self.assertTrue(after.head_matches_baseline)
        self.assertNotEqual(before.tree_sha256, after.tree_sha256)
        self.assertEqual(("new.txt",), after.drift.added)
        self.assertEqual(("run.sh", "tracked.txt"), after.drift.changed)
        self.assertEqual(operations, tuple(self.writer.operations))
        self.assertIn("ignored.cache:git_ignored", after.drift.gaps)
        with self.assertRaises(ValidationError):
            inspect_starting_tree(self.root, snapshot, self.budget, policy, max_paths=1, max_inventory_bytes=65536)
        with self.assertRaises(ValidationError):
            inspect_starting_tree(self.root, snapshot, self.budget, policy, max_paths=100, max_inventory_bytes=4)

    def test_starting_tree_rejects_symlinked_parent(self):
        folder = self.root / "nested"
        folder.mkdir()
        (folder / "source.txt").write_text("inside", encoding="utf-8")
        self._git("add", "nested/source.txt")
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="symlink-baseline", operation_id="capture-symlink", idempotency_key="capture-symlink")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-symlink")
        folder.rename(self.root / "preserved-nested")
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        (outside / "source.txt").write_text("outside", encoding="utf-8")
        folder.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(AuthorityError):
            inspect_starting_tree(self.root, snapshot, self.budget, policy, max_paths=100, max_inventory_bytes=65536)

    def test_run_start_checks_exact_plan_baseline_and_current_tree(self):
        from ub_execute.context_bundle.planning import compile_planning_snapshot
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="run-baseline", operation_id="capture-run", idempotency_key="capture-run")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-run")
        inspection = inspect_starting_tree(self.root, snapshot, self.budget, policy,
                                           max_paths=100, max_inventory_bytes=65536)
        plan = compile_planning_snapshot((), (), target_inputs={"repository_baseline": baseline.record.reference().to_mapping()})
        result = validate_run_start_baseline(plan, baseline, snapshot, inspection)
        self.assertEqual(baseline.baseline_sha256, result["baseline_sha256"])
        self.assertEqual(baseline.tree_sha256, result["starting_tree_sha256"])
        other = compile_planning_snapshot((), (), target_inputs={"repository_baseline": {
            **baseline.record.reference().to_mapping(), "content_sha256": "c" * 64}})
        with self.assertRaises(AuthorityError):
            validate_run_start_baseline(other, baseline, snapshot, inspection)
        (self.root / "tracked.txt").write_bytes(b"unreviewed change")
        changed = inspect_starting_tree(self.root, snapshot, self.budget, policy,
                                        max_paths=100, max_inventory_bytes=65536)
        with self.assertRaises(AuthorityError):
            validate_run_start_baseline(plan, baseline, snapshot, changed)

    def test_stage_baseline_preserves_bytes_modes_links_and_exclusions(self):
        from ub_execute.context_bundle.baseline_staging import stage_baseline_sources
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="stage-baseline", operation_id="capture-stage", idempotency_key="capture-stage")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-stage")
        root = (Path(self.temp.name) / "private-stage").resolve()
        root.mkdir(mode=0o700)
        staged = stage_baseline_sources(baseline, snapshot, root, max_paths=100, max_bytes=2000000)
        directory = Path(staged.path)
        self.assertEqual(b"original\x00content", (directory / "tracked.txt").read_bytes())
        self.assertEqual(0o755, (directory / "run.sh").stat().st_mode & 0o777)
        self.assertTrue((directory / "link.txt").is_symlink())
        self.assertEqual("tracked.txt", os.readlink(directory / "link.txt"))
        self.assertFalse((directory / ".git").exists())
        self.assertFalse((directory / "ignored.cache").exists())
        self.assertIn(("ignored.cache", "git_ignored"), staged.excluded_paths)
        self.assertEqual(baseline.baseline_sha256, staged.baseline_sha256)

    def test_stage_rejects_tampered_bytes_and_limits_before_writing(self):
        from ub_execute.context_bundle.baseline_staging import stage_baseline_sources
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="stage-tamper", operation_id="capture-tamper", idempotency_key="capture-tamper")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-tamper")
        root = (Path(self.temp.name) / "private-stage").resolve()
        root.mkdir(mode=0o700)
        bad = replace(snapshot, raw_artifacts={**snapshot.raw_artifacts, "tracked.txt": b"changed"})
        with self.assertRaises(DigestMismatchError):
            stage_baseline_sources(baseline, bad, root, max_paths=100, max_bytes=2000000)
        with self.assertRaises(ValidationError):
            stage_baseline_sources(baseline, snapshot, root, max_paths=1, max_bytes=2000000)
        with self.assertRaises(ValidationError):
            stage_baseline_sources(baseline, snapshot, root, max_paths=100, max_bytes=1)
        self.assertEqual([], list(root.iterdir()))

    def test_stage_rejects_escaping_symlink_before_writing(self):
        from ub_execute.context_bundle.baseline_staging import stage_baseline_sources
        (self.root / "outside-link").symlink_to("../outside")
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="stage-escape", operation_id="capture-escape", idempotency_key="capture-escape")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-escape")
        root = (Path(self.temp.name) / "private-stage").resolve()
        root.mkdir(mode=0o700)
        with self.assertRaises(ValidationError):
            stage_baseline_sources(baseline, snapshot, root, max_paths=100, max_bytes=2000000)
        self.assertEqual([], list(root.iterdir()))

    def test_stage_rejects_escape_through_an_in_tree_symlink_chain(self):
        from ub_execute.context_bundle.baseline_staging import stage_baseline_sources
        (self.root / "redirect").symlink_to(".")
        (self.root / "escape").symlink_to("redirect/../outside")
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="stage-chain", operation_id="capture-chain", idempotency_key="capture-chain")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-chain")
        root = (Path(self.temp.name) / "private-stage").resolve()
        root.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValidationError, "escape"):
            stage_baseline_sources(baseline, snapshot, root, max_paths=100, max_bytes=2000000)
        self.assertEqual([], list(root.iterdir()))

    def test_stage_rejects_symlink_cycles(self):
        from ub_execute.context_bundle.baseline_staging import stage_baseline_sources
        (self.root / "cycle-a").symlink_to("cycle-b")
        (self.root / "cycle-b").symlink_to("cycle-a")
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="stage-cycle", operation_id="capture-cycle", idempotency_key="capture-cycle")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-cycle")
        root = (Path(self.temp.name) / "private-stage").resolve()
        root.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValidationError, "hop limit"):
            stage_baseline_sources(baseline, snapshot, root, max_paths=100, max_bytes=2000000)
        self.assertEqual([], list(root.iterdir()))

    def test_stage_rejects_nonprivate_root_and_preserves_failed_stage(self):
        from ub_execute.context_bundle.baseline_staging import stage_baseline_sources
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="stage-failure", operation_id="capture-failure", idempotency_key="capture-failure")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-failure")
        root = (Path(self.temp.name) / "private-stage").resolve()
        root.mkdir(mode=0o755)
        os.chmod(root, 0o755)
        with self.assertRaises(AuthorityError):
            stage_baseline_sources(baseline, snapshot, root, max_paths=100, max_bytes=2000000)
        self.assertEqual([], list(root.iterdir()))
        os.chmod(root, 0o700)
        with patch("ub_execute.context_bundle.baseline_staging.os.write", side_effect=OSError("fixture write failure")):
            with self.assertRaises(OSError):
                stage_baseline_sources(baseline, snapshot, root, max_paths=100, max_bytes=2000000)
        children = list(root.iterdir())
        self.assertEqual(1, len(children))
        self.assertFalse((children[0] / ".git").exists())
        self.assertEqual(1, len(self.store.events("repository-baseline:stage-failure")))

    def test_stage_rejects_a_symlinked_staging_root(self):
        from ub_execute.context_bundle.baseline_staging import stage_baseline_sources
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="stage-root", operation_id="capture-root", idempotency_key="capture-root")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-root")
        root = (Path(self.temp.name) / "private-stage").resolve()
        root.mkdir(mode=0o700)
        link = root.parent / "stage-link"
        link.symlink_to(root, target_is_directory=True)
        with self.assertRaises(OSError):
            stage_baseline_sources(baseline, snapshot, link, max_paths=100, max_bytes=2000000)
        self.assertEqual([], list(root.iterdir()))

    def test_stage_rejects_corrupted_write_before_return(self):
        from ub_execute.context_bundle.baseline_staging import stage_baseline_sources
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="stage-write-check", operation_id="capture-write-check", idempotency_key="capture-write-check")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-write-check")
        root = (Path(self.temp.name) / "private-stage").resolve()
        root.mkdir(mode=0o700)
        actual_write = os.write

        def corrupted_write(fd, data):
            return actual_write(fd, b"\x00" * len(data))

        with patch("ub_execute.context_bundle.baseline_staging.os.write", side_effect=corrupted_write):
            with self.assertRaises(DigestMismatchError):
                stage_baseline_sources(baseline, snapshot, root, max_paths=100, max_bytes=2000000)

    def test_stage_rejects_case_collisions_before_writing(self):
        from ub_execute.context_bundle.baseline import _tree_identity
        from ub_execute.context_bundle.baseline_staging import stage_baseline_sources
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.identity import CanonicalRecord
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="stage-case", operation_id="capture-case", idempotency_key="capture-case")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-case")
        original = snapshot.entries["tracked.txt"]
        entries = {**snapshot.entries, "Tracked.txt": replace(original, path="Tracked.txt")}
        raw = {**snapshot.raw_artifacts, "Tracked.txt": snapshot.raw_artifacts["tracked.txt"]}
        tree = _tree_identity(tuple(entries[key] for key in sorted(entries)))
        manifest = {**snapshot.manifest, "entry_count": len(entries), "tree_sha256": tree,
                    "captured_bytes": snapshot.manifest["captured_bytes"] + original.byte_length}
        manifest_bytes = canonical_json(manifest)
        reference = ArtifactReference(sha256_bytes(manifest_bytes), baseline.manifest.media_type, len(manifest_bytes))
        record = CanonicalRecord(baseline.record.id, baseline.record.revision, baseline.record.kind,
            baseline.record.schema_version, {**baseline.record.body, "tree_sha256": tree,
                "manifest": {"digest": reference.digest, "media_type": reference.media_type,
                             "byte_length": reference.byte_length}})
        conflicting = replace(baseline, record=record, manifest=reference, tree_sha256=tree, entry_count=len(entries))
        altered = replace(snapshot, manifest=manifest, entries=entries, raw_artifacts=raw)
        root = (Path(self.temp.name) / "private-stage").resolve()
        root.mkdir(mode=0o700)
        with self.assertRaises(ValidationError):
            stage_baseline_sources(conflicting, altered, root, max_paths=100, max_bytes=2000000)
        self.assertEqual([], list(root.iterdir()))

    def test_git_index_attachment_retains_staged_bytes_and_deletion(self):
        from ub_execute.context_bundle.baseline_git_index import capture_git_index_attachment
        from ub_execute.context_bundle.contracts import ArtifactReference
        (self.root / "tracked.txt").write_bytes(b"staged version")
        self._git("add", "tracked.txt")
        (self.root / "tracked.txt").write_bytes(b"later working version")
        self._git("rm", "--cached", "private.txt")
        (self.root / "untracked.txt").write_bytes(b"untracked content")
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="index-baseline", operation_id="capture-index-base", idempotency_key="capture-index-base")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-index-base")
        git = Path(shutil.which("git")).resolve(strict=True)
        result = capture_git_index_attachment(self.root.resolve(), baseline, snapshot, self.writer, self.budget, policy,
            git_executable=git, git_sha256=sha256_bytes(git.read_bytes()), operation_id="capture-index",
            max_paths=100, max_inventory_bytes=65536)
        manifest = json.loads(self.store.read_artifact_reference(result.manifest))
        rows = []
        for shard in manifest["shards"]:
            rows.extend(json.loads(self.store.read_artifact_reference(ArtifactReference(**shard)))["entries"])
        by_path = {row["path"]: row for row in rows}
        self.assertEqual(baseline.baseline_sha256, manifest["baseline_sha256"])
        self.assertEqual("sha1", manifest["object_format"])
        self.assertNotIn("private.txt", by_path)
        self.assertNotIn("untracked.txt", by_path)
        self.assertEqual(b"staged version", self.store.read_artifact_reference(ArtifactReference(**by_path["tracked.txt"]["blob"])))
        self.assertEqual(b"later working version", snapshot.raw_artifacts["tracked.txt"])
        self.assertEqual(1, len(self.store.events("repository-baseline:index-baseline")))

    def test_git_index_attachment_denies_restricted_staged_bytes_before_writes(self):
        from ub_execute.context_bundle.baseline_git_index import capture_git_index_attachment
        class ContentPolicy(TestCapturePolicy):
            def admit_file(self, path, content):
                return content != b"restricted fixture content"
        (self.root / "tracked.txt").write_bytes(b"restricted fixture content")
        self._git("add", "tracked.txt")
        (self.root / "tracked.txt").write_bytes(b"approved working content")
        policy = ContentPolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="index-policy", operation_id="capture-policy-base", idempotency_key="capture-policy-base")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-policy-base")
        before = tuple(self.writer.operations)
        git = Path(shutil.which("git")).resolve(strict=True)
        with self.assertRaises(CapturePolicyDenied):
            capture_git_index_attachment(self.root.resolve(), baseline, snapshot, self.writer, self.budget, policy,
                git_executable=git, git_sha256=sha256_bytes(git.read_bytes()), operation_id="capture-policy-index",
                max_paths=100, max_inventory_bytes=65536)
        self.assertEqual(before, tuple(self.writer.operations))

    def test_git_index_attachment_rejects_intent_to_add_and_skip_worktree(self):
        from ub_execute.context_bundle.baseline_git_index import capture_git_index_attachment
        git = Path(shutil.which("git")).resolve(strict=True)
        (self.root / "intent.txt").write_bytes(b"not staged")
        self._git("add", "-N", "intent.txt")
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="index-flags", operation_id="capture-flags-base", idempotency_key="capture-flags-base")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-flags-base")
        before = tuple(self.writer.operations)
        with self.assertRaisesRegex(ValidationError, "unsupported entry flags"):
            capture_git_index_attachment(self.root.resolve(), baseline, snapshot, self.writer, self.budget, policy,
                git_executable=git, git_sha256=sha256_bytes(git.read_bytes()), operation_id="capture-flags-index",
                max_paths=100, max_inventory_bytes=65536)
        self.assertEqual(before, tuple(self.writer.operations))
        self._git("reset", "-q", "--", "intent.txt")
        self._git("update-index", "--skip-worktree", "tracked.txt")
        with self.assertRaisesRegex(ValidationError, "unsupported entry flags"):
            capture_git_index_attachment(self.root.resolve(), baseline, snapshot, self.writer, self.budget, policy,
                git_executable=git, git_sha256=sha256_bytes(git.read_bytes()), operation_id="capture-skip-index",
                max_paths=100, max_inventory_bytes=65536)
        self.assertEqual(before, tuple(self.writer.operations))

    def test_git_index_attachment_rejects_alternate_object_stores(self):
        from ub_execute.context_bundle.baseline_git_index import capture_git_index_attachment
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="index-alternate", operation_id="capture-alt-base", idempotency_key="capture-alt-base")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-alt-base")
        before = tuple(self.writer.operations)
        (self.root / ".git" / "objects" / "info" / "alternates").write_text("/unapproved/objects\n")
        git = Path(shutil.which("git")).resolve(strict=True)
        with self.assertRaisesRegex(AuthorityError, "alternate object stores"):
            capture_git_index_attachment(self.root.resolve(), baseline, snapshot, self.writer, self.budget, policy,
                git_executable=git, git_sha256=sha256_bytes(git.read_bytes()), operation_id="capture-alt-index",
                max_paths=100, max_inventory_bytes=65536)
        self.assertEqual(before, tuple(self.writer.operations))

    def test_git_index_attachment_rechecks_worktree_after_artifact_writes(self):
        from ub_execute.context_bundle.baseline_git_index import capture_git_index_attachment
        from ub_execute.context_bundle.errors import ConcurrentWriteError
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="index-race", operation_id="capture-race-base", idempotency_key="capture-race-base")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-race-base")
        writer = self.writer

        class RacingWriter:
            def write_profile_artifact(inner_self, content, media_type, budget, *, operation_id):
                result = writer.write_profile_artifact(content, media_type, budget, operation_id=operation_id)
                if ":blob:" in operation_id:
                    (self.root / "tracked.txt").write_bytes(b"changed during artifact publication")
                return result

        git = Path(shutil.which("git")).resolve(strict=True)
        with self.assertRaises(ConcurrentWriteError):
            capture_git_index_attachment(self.root.resolve(), baseline, snapshot, RacingWriter(), self.budget, policy,
                git_executable=git, git_sha256=sha256_bytes(git.read_bytes()), operation_id="capture-race-index",
                max_paths=100, max_inventory_bytes=65536)

    def test_git_index_attachment_rejects_symlink_in_object_store(self):
        from ub_execute.context_bundle.baseline_git_index import capture_git_index_attachment
        policy = TestCapturePolicy()
        baseline = capture_repository_baseline(self.root, self.store, self.writer, self.budget, policy,
            baseline_id="index-object-link", operation_id="capture-link-base", idempotency_key="capture-link-base")
        snapshot = read_repository_baseline(self.store, self.writer, baseline.manifest, self.budget,
                                           operation_id="read-link-base")
        before = tuple(self.writer.operations)
        (self.root / ".git" / "objects" / "pack" / "outside.idx").symlink_to("/unapproved/objects.idx")
        git = Path(shutil.which("git")).resolve(strict=True)
        with self.assertRaisesRegex(AuthorityError, "unsupported symlink"):
            capture_git_index_attachment(self.root.resolve(), baseline, snapshot, self.writer, self.budget, policy,
                git_executable=git, git_sha256=sha256_bytes(git.read_bytes()), operation_id="capture-link-index",
                max_paths=100, max_inventory_bytes=65536)
        self.assertEqual(before, tuple(self.writer.operations))

    def test_partition_verifies_full_inventory_but_reads_only_selected_files(self):
        (self.root / "private.txt").write_bytes(b"x" * 16000)
        result = capture_repository_baseline(self.root, self.store, self.writer, self.budget, TestCapturePolicy(),
            baseline_id="baseline-partition", operation_id="capture-partition", idempotency_key="capture-partition")
        self.writer.operations.clear()
        selected = ("run.sh", "tracked.txt")
        limited = ProfileArtifactBudgetV1("partition", "b" * 64, 4096, "test-profile")
        part = read_repository_baseline_partition(self.store, self.writer, result.manifest, limited,
                                                 operation_id="read-partition", selected_paths=selected)
        self.assertEqual(result.tree_sha256, part.manifest["tree_sha256"])
        self.assertEqual(set(selected), set(part.raw_artifacts))
        self.assertEqual((self.root / "tracked.txt").read_bytes(), part.raw_artifacts["tracked.txt"])
        self.assertFalse(any(":raw:private.txt" in op for op in self.writer.operations))
        self.assertFalse(any(":raw:link.txt" in op for op in self.writer.operations))
        with self.assertRaises(DigestMismatchError):
            read_repository_baseline(self.store, self.writer, result.manifest, limited, operation_id="full-too-large")
        with self.assertRaises(ValidationError):
            read_repository_baseline_partition(self.store, self.writer, result.manifest, limited,
                operation_id="selected-too-large", selected_paths=("private.txt",))
        with self.assertRaises(ValidationError):
            read_repository_baseline_partition(self.store, self.writer, result.manifest, self.budget,
                operation_id="unsorted", selected_paths=("tracked.txt", "run.sh"))
        with self.assertRaises(DigestMismatchError):
            read_repository_baseline_partition(self.store, self.writer, result.manifest, self.budget,
                operation_id="missing", selected_paths=("missing.txt",))
        from ub_execute.context_bundle.errors import AuthorityError
        with self.assertRaises(AuthorityError):
            read_repository_baseline_partition(self.store, self.writer, result.manifest, self.budget,
                operation_id="symlink", selected_paths=("link.txt",))

    def test_partition_rejects_corrupt_selected_artifact(self):
        result = capture_repository_baseline(self.root, self.store, self.writer, self.budget, TestCapturePolicy(),
            baseline_id="baseline-corrupt-partition", operation_id="capture-corrupt-partition",
            idempotency_key="capture-corrupt-partition")
        class CorruptReader:
            def read_profile_artifact(inner_self, reference, budget, *, operation_id):
                value = self.writer.read_profile_artifact(reference, budget, operation_id=operation_id)
                return b"corrupt" if operation_id.endswith(":raw:tracked.txt") else value
        with self.assertRaises(DigestMismatchError):
            read_repository_baseline_partition(self.store, CorruptReader(), result.manifest, self.budget,
                operation_id="corrupt-read", selected_paths=("tracked.txt",))

    def test_shard_boundaries_and_bytes_match_the_original_algorithm(self):
        from ub_execute.context_bundle.baseline import BaselineEntry, _write_shards
        entries = [BaselineEntry(f"path/{index:04d}-漢", "excluded", None, exclusion_reason="policy")
                   for index in range(200)]
        limit = 1024
        expected, current = [], []
        for entry in entries:
            candidate = [*current, entry.to_mapping()]
            if current and len(canonical_json({"entries": candidate})) > limit:
                expected.append(current)
                current = [entry.to_mapping()]
            else:
                current = candidate
            self.assertLessEqual(len(canonical_json({"entries": current})), limit)
        if current:
            expected.append(current)
        with patch("ub_execute.context_bundle.baseline._BASELINE_SHARD_LIMIT", limit):
            refs = _write_shards(entries, self.writer, self.budget, "shard-differential")
        actual = [self.store.read_artifact_reference(ref) for ref in refs]
        expected_bytes = [canonical_json({"schema": "spec-relay-baseline-shard-v1", "index": index,
                                          "entries": values}) for index, values in enumerate(expected)]
        self.assertEqual(expected_bytes, actual)

    def test_inventory_plans_bounded_partitions_without_reading_file_artifacts(self):
        from ub_execute.context_bundle.index_sources import plan_repository_partitions, verify_repository_partition_plan
        from ub_execute.context_bundle.errors import AuthorityError
        result = capture_repository_baseline(self.root, self.store, self.writer, self.budget, TestCapturePolicy(),
            baseline_id="baseline-inventory", operation_id="capture-inventory", idempotency_key="capture-inventory")
        self.writer.operations.clear()
        inventory = read_repository_baseline_inventory(self.store, self.writer, result.manifest, self.budget,
                                                       operation_id="inventory")
        self.assertFalse(inventory.raw_artifacts)
        self.assertFalse(any(":raw:" in op for op in self.writer.operations))
        plans = plan_repository_partitions(inventory, chunk_bytes=8, max_sources=8, max_bytes=40,
                                           reserved_sources=1, reserved_bytes=1)
        self.assertGreater(len(plans), 1)
        self.assertEqual(plans, plan_repository_partitions(inventory, chunk_bytes=8, max_sources=8, max_bytes=40,
                                                           reserved_sources=1, reserved_bytes=1))
        files = {path for path, entry in inventory.entries.items() if entry.kind == "file"}
        self.assertEqual(files, {path for part in plans for path in part.paths})
        self.assertTrue(all(part.max_chunks <= 7 and part.byte_count <= 39 for part in plans))
        limits = dict(chunk_bytes=8, max_sources=8, max_bytes=40, reserved_sources=1, reserved_bytes=1)
        self.assertEqual(plans, verify_repository_partition_plan(inventory, plans, **limits))
        changed_count = (replace(plans[0], byte_count=plans[0].byte_count + 1), *plans[1:])
        for invalid in (plans[:-1], plans + (plans[0],), tuple(reversed(plans)), changed_count):
            with self.assertRaises(AuthorityError):
                verify_repository_partition_plan(inventory, invalid, **limits)
        with self.assertRaises(ValidationError):
            plan_repository_partitions(inventory, chunk_bytes=8, max_sources=1, max_bytes=4)

    def test_path_policy_denies_private_file_before_file_admission_or_publication(self):
        """A denied path is listed without reading or hashing its content."""
        policy = TestCapturePolicy({"private.txt"})
        result = capture_repository_baseline(
            self.root, self.store, self.writer, self.budget, policy,
            baseline_id="baseline-denied", operation_id="capture-denied",
            idempotency_key="baseline-denied-1",
        )
        self.assertNotIn("private.txt", policy.file_checks)
        snapshot = read_repository_baseline(
            self.store, self.writer, result.manifest, self.budget, operation_id="read-denied",
        )
        manifest = snapshot.manifest
        private = snapshot.entries["private.txt"].to_mapping()
        self.assertEqual(private["kind"], "excluded")
        self.assertNotIn("raw_sha256", private)
        self.assertNotIn("artifact", private)
        self.assertNotIn("private.txt", snapshot.raw_artifacts)

    def test_missing_host_capture_policy_and_overbudget_content_fail_closed(self):
        """Capture requires host exclusion and byte admission before publication."""
        with self.assertRaisesRegex(ValidationError, "exclusion policy"):
            capture_repository_baseline(
                self.root, self.store, self.writer, self.budget, object(),
                baseline_id="no-policy", operation_id="no-policy", idempotency_key="no-policy",
            )
        small_budget = ProfileArtifactBudgetV1("small", "b" * 64, 4, "test-profile")
        with self.assertRaisesRegex(ValidationError, "byte ceiling"):
            capture_repository_baseline(
                self.root, self.store, self.writer, small_budget, TestCapturePolicy(),
                baseline_id="overbudget", operation_id="overbudget", idempotency_key="overbudget",
            )
        self.assertEqual(self.store.events("repository-baseline:overbudget"), [])

    def test_artifact_writer_digest_mismatch_blocks_baseline_publication(self):
        """The manifest never binds a raw path to an artifact with different bytes."""
        class CorruptWriter(TestProfileArtifactWriter):
            def write_profile_artifact(inner_self, content, media_type, budget, *, operation_id):
                super(CorruptWriter, inner_self).write_profile_artifact(
                    content, media_type, budget, operation_id=operation_id,
                )
                return self._reference({
                    "digest": "0" * 64, "media_type": media_type, "byte_length": len(content),
                })

        writer = CorruptWriter(self.store)
        with self.assertRaisesRegex(DigestMismatchError, "reference"):
            capture_repository_baseline(
                self.root, self.store, writer, self.budget, TestCapturePolicy(),
                baseline_id="baseline-corrupt", operation_id="capture-corrupt",
                idempotency_key="baseline-corrupt-1",
            )
        self.assertEqual(self.store.events("repository-baseline:baseline-corrupt"), [])

    def test_capture_rejects_a_host_policy_that_changes_during_inventory_read(self):
        """One exact host policy identity must govern every path and file decision."""
        class ChangingPolicy(TestCapturePolicy):
            def __init__(inner_self):
                super().__init__()
                inner_self.identity_calls = 0

            def identity(inner_self):
                inner_self.identity_calls += 1
                digest = "a" * 64 if inner_self.identity_calls == 1 else "c" * 64
                return CapturePolicyIdentity("test-policy", "1", digest)

        with self.assertRaisesRegex(CapturePolicyDenied, "changed during"):
            capture_repository_baseline(
                self.root, self.store, self.writer, self.budget, ChangingPolicy(),
                baseline_id="baseline-policy-change", operation_id="capture-policy-change",
                idempotency_key="baseline-policy-change-1",
            )
        self.assertEqual(self.store.events("repository-baseline:baseline-policy-change"), [])

    @staticmethod
    def _reference(value):
        from ub_execute.context_bundle.contracts import ArtifactReference
        return ArtifactReference(value["digest"], value["media_type"], value["byte_length"])


if __name__ == "__main__":
    unittest.main()
