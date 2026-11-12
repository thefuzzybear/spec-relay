import sys
import sqlite3
import subprocess
import time
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ub_execute.diagnostics import bundle_advice, task_readiness
from ub_execute.store import Store
from ub_execute.telemetry import Recorder, performance_report
from ub_execute.provenance import runner_fingerprint
from ub_execute.runtime import Runtime
from ub_execute.workspace import fingerprints


class DiagnosticsTests(unittest.TestCase):
    def test_candidate_import_uses_child_source(self):
        import ub_execute.diagnostics as diagnostics
        self.assertEqual(Path(diagnostics.__file__).resolve().parents[1], Path(__file__).resolve().parents[1] / "src")

    def test_recorder_is_opt_in_and_report_splits_outcomes(self):
        with tempfile.TemporaryDirectory() as root:
            store = Store(root)
            disabled = Recorder(store)
            with disabled.span("command", run_id="run-1", correlation_id="op-1"):
                pass
            self.assertFalse((Path(root) / "performance.sqlite3").exists())
            recorder = Recorder(store, enabled=True)
            with recorder.span("command", run_id="run-1", correlation_id="op-1", operation="suite"):
                pass
            with recorder.span("queue", run_id="run-1"):
                in_flight = performance_report(store, run_id="run-1")
                self.assertEqual(in_flight["metrics"]["running"], 1)
                self.assertEqual(in_flight["duration_summary"]["count"], 1)
            with self.assertRaises(RuntimeError):
                with recorder.span("database_wait", run_id="run-1", correlation_id="abcdef0123456789"):
                    raise RuntimeError("secret output must not persist")

            report = performance_report(store, run_id="run-1")
            self.assertEqual(report["version"], 1)
            self.assertEqual(report["metrics"]["succeeded"], 2)
            self.assertEqual(report["metrics"]["failed"], 1)
            self.assertEqual(report["metrics"]["running"], 0)
            self.assertEqual(len(report["details"]), 3)
            self.assertEqual(report["details"][2]["error_type"], "RuntimeError")
            self.assertEqual(report["duration_summary"]["count"], 3)
            self.assertTrue(report["details"][0]["metadata"]["release"])
            self.assertNotIn("secret", (Path(root) / "performance.sqlite3").read_bytes().decode(errors="ignore"))


    def test_report_deduplicates_only_correlated_legacy_spans(self):
        with tempfile.TemporaryDirectory() as root:
            store = Store(root)
            recorder = Recorder(store, enabled=True)
            first_id = "tool-0123456789abcdef"
            second_id = "tool-fedcba9876543210"
            started = time.time()
            with store.transaction() as db:
                for span_id in (first_id, second_id):
                    db.execute("INSERT INTO tool_spans(id,tool_name,run_id,started_at,finished_at,duration_ms,outcome) VALUES(?,?,?,?,?,?,?)",
                               (span_id, "check_start", "run-1", started, started + .01, 10, "succeeded"))
            with recorder.span("operation", run_id="run-1", operation="check_start", correlation_id=first_id):
                pass
            report = performance_report(store, run_id="run-1")
            self.assertEqual(report["metrics"]["succeeded"], 2)
            self.assertEqual(len(report["details"]), 1)
            self.assertEqual([item["id"] for item in report["historical_details"]], [second_id])

    def test_report_deduplicates_operation_across_detail_pages(self):
        with tempfile.TemporaryDirectory() as root:
            store = Store(root)
            recorder = Recorder(store, enabled=True)
            correlated_id = "tool-0123456789abcdef"
            with store.transaction() as db:
                db.execute("INSERT INTO tool_spans(id,tool_name,run_id,started_at,finished_at,duration_ms,outcome) VALUES(?,?,?,?,?,?,?)",
                           ("tool-unrelated123456", "check_start", "run-1", 10, 10.1, 100, "succeeded"))
                db.execute("INSERT INTO tool_spans(id,tool_name,run_id,started_at,finished_at,duration_ms,outcome) VALUES(?,?,?,?,?,?,?)",
                           (correlated_id, "check_start", "run-1", 20, 20.1, 100, "succeeded"))
            for phase in ("red", "green"):
                with recorder.span("validation", run_id="run-1", phase=phase):
                    pass
            with recorder.span("operation", run_id="run-1", operation="check_start", correlation_id=correlated_id):
                pass
            report = performance_report(store, run_id="run-1", after=1, limit=1)
            self.assertEqual(report["metrics"]["succeeded"], 4)
            self.assertEqual(len(report["details"]), 1)
            self.assertEqual(report["historical_details"], [])

    def test_report_paginates_and_labels_legacy_intervals(self):
        with tempfile.TemporaryDirectory() as root:
            store = Store(root)
            with store.transaction() as db:
                db.execute("INSERT INTO tool_spans(id,tool_name,run_id,started_at,finished_at,duration_ms,outcome) VALUES(?,?,?,?,?,?,?)",
                           ("old-1", "check_start", "run-1", 10, 12, 2000, "passed"))
                db.execute("INSERT INTO tool_spans(id,tool_name,run_id,started_at,finished_at,duration_ms,outcome) VALUES(?,?,?,?,?,?,?)",
                           ("old-2", "job_status", "run-1", 20, 21, 1000, "passed"))
            report = performance_report(store, run_id="run-1", after=1, limit=1)
            self.assertEqual(len(report["details"]), 1)
            self.assertTrue(report["details"][0]["historical"])
            self.assertFalse(report["details"][0]["reconstructed"])
            self.assertTrue(report["gaps"])
            self.assertEqual(report["historical_duration_summary"]["count"], 2)

    def test_report_pairs_paged_task_claims_with_end_events(self):
        with tempfile.TemporaryDirectory() as root:
            store = Store(root)
            with store.transaction() as db:
                store.event(db, "run-1", "task_claimed", "claim", {"attempt_id": "attempt-1"})
                store.event(db, "run-1", "task_submitted", "submit", {"attempt_id": "attempt-1"})
                store.event(db, "run-1", "task_claimed", "claim", {"attempt_id": "attempt-2"})
                store.event(db, "run-1", "task_submitted", "submit", {"attempt_id": "attempt-2"})
                store.event(db, "run-1", "task_claimed", "claim", {"attempt_id": "attempt-3"})
            second = performance_report(store, run_id="run-1", after=1, limit=1)["task_intervals"]
            self.assertEqual([item["id"] for item in second], ["attempt-2"])
            self.assertEqual(second[0]["outcome"], "submitted")
            missing = performance_report(store, run_id="run-1", after=2, limit=1)["task_intervals"]
            self.assertEqual([item["id"] for item in missing], ["attempt-3"])
            self.assertEqual(missing[0]["outcome"], "unknown")
            self.assertTrue(missing[0]["endpoint_missing"])
            self.assertNotIn("duration_ms", missing[0])

    def test_bundle_advice_reports_independent_plan_risks(self):
        bundle = {
            "checks": {
                "mutate": {"kind": "mutator", "argv": ["ub-execute", "quality", "--tool", "mutator", "--paths", "src/a.py", "--test-plan-json", "{}"]},
                "diff": {"kind": "command", "argv": ["git", "diff"]},
                "batch": {"kind": "quality-suite", "argv": ["ub-execute", "quality-suite", "--paths", "src/a.py", "--workers", "3", "--coverage-json", "[]", "--test-json", "null", "--test-plan-json", "{}"]},
                "valid-diff-check": {"kind": "command", "argv": ["git", "diff", "--check", "BASE", "HEAD"]},
            },
            "tasks": [
                {"id": "one", "scope": ["src/**"], "checks": ["mutate", "diff", "valid-diff-check"]},
                {"id": "two", "scope": ["src/**"], "checks": ["batch"]},
            ],
        }
        advice = bundle_advice(bundle)
        codes = {item["code"] for item in advice["findings"]}
        self.assertTrue({"ownership_conflict", "ineffective_diff_check", "missing_mutation_mapping", "incompatible_batch"} <= codes)
        self.assertFalse(advice["test_completeness_certified"])
        self.assertFalse(any("valid-diff-check" in item.get("task_ids", []) for item in advice["findings"]))


    def test_readiness_allows_applied_provisional_schema_commit(self):
        with tempfile.TemporaryDirectory() as root:
            subprocess.run(["git", "init", "-q", root], check=True)
            subprocess.run(["git", "-C", root, "config", "user.email", "test@example.invalid"], check=True)
            subprocess.run(["git", "-C", root, "config", "user.name", "Test"], check=True)
            schema_path = Path(root, "schema.sql")
            schema_path.write_text("CREATE TABLE base_value (id INTEGER);\n")
            subprocess.run(["git", "-C", root, "add", "schema.sql"], check=True)
            subprocess.run(["git", "-C", root, "commit", "-qm", "base"], check=True)
            base = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
            schema_path.write_text("CREATE TABLE base_value (id INTEGER);\nCREATE TABLE next_value (id INTEGER);\n")
            subprocess.run(["git", "-C", root, "commit", "-qam", "schema proposal"], check=True)
            staged = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
            runtime = Runtime(root + "-state")
            with runtime.store.transaction() as db:
                runtime.store.put(db, "run", {"id": "run-1", "status": "active", "worktree": root,
                                                "provisional_commits": {base: staged}})
                runtime.store.put(db, "attempt", {"id": "attempt-1", "run_id": "run-1", "task_id": "schema",
                                                   "status": "running", "worktree": root, "base_commit": staged})
                runtime.store.put(db, "task", {"id": "run-1/schema", "run_id": "run-1", "task_id": "schema",
                                                "scope": ["schema.sql"], "checks": [], "test_paths": [],
                                                "tdd_exception": True, "attempts": ["attempt-1"]})
                runtime.store.put(db, "schema_proposal", {"id": "proposal-1", "run_id": "run-1",
                                                           "attempt_id": "attempt-1", "status": "applied",
                                                           "proposal": {"commit": base}, "staged_commit": staged})
            result = task_readiness(runtime, "run-1", "attempt-1")
            self.assertTrue(result["ready"])
            self.assertNotIn("no_candidate_changes", {item["code"] for item in result["blockers"]})
            self.assertIn("authoritative_submission_required", result["advisory"])

    def test_readiness_lists_blockers_without_changing_runtime(self):
        with tempfile.TemporaryDirectory() as root:
            subprocess.run(["git", "init", "-q", root], check=True)
            subprocess.run(["git", "-C", root, "config", "user.email", "test@example.invalid"], check=True)
            subprocess.run(["git", "-C", root, "config", "user.name", "Test"], check=True)
            Path(root, "tracked.txt").write_text("base\n")
            subprocess.run(["git", "-C", root, "add", "tracked.txt"], check=True)
            subprocess.run(["git", "-C", root, "commit", "-qm", "base"], check=True)
            runtime = Runtime(root + "-state")
            with runtime.store.transaction() as db:
                base = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
                digest = fingerprints(root, [None, ["tracked.txt"]])[0]
                runtime.store.put(db, "run", {"id": "run-1", "repository": root, "status": "active", "workspace_id": "workspace-1", "schema_staging": {"pending": True}, "bundle": {"checks": {}}})
                runtime.store.put(db, "parent_workspace", {"id": "workspace-1", "run_id": "run-1", "status": "ready"})
                runtime.store.put(db, "cleanup_lease", {"id": "lease-1", "run_id": "run-1", "active": True})
                runtime.store.put(db, "attempt", {"id": "attempt-1", "run_id": "run-1", "task_id": "task-1", "status": "submitted", "worktree": root, "base_commit": base})
                runtime.store.put(db, "task", {"id": "run-1/task-1", "run_id": "run-1", "task_id": "task-1", "scope": ["tracked.txt"], "checks": ["check-1"], "test_paths": ["tracked.txt"], "attempts": ["attempt-1"]})
                runtime.store.put(db, "job", {"id": "job-1", "run_id": "run-1", "attempt_id": "attempt-1", "check_id": "check-1", "status": "passed", "phase": "green", "fingerprint": digest, "runner_fingerprint": runner_fingerprint(), "environment": {}})
            before = runtime.store.path.read_bytes()
            with patch("ub_execute.diagnostics.runner_fingerprint", side_effect=RuntimeError("failure detail")):
                failed_result = task_readiness(runtime, "run-1", "attempt-1")
            self.assertIn("evidence_unavailable", {item["code"] for item in failed_result["blockers"]})
            result = task_readiness(runtime, "run-1", "attempt-1")
            self.assertEqual(runtime.store.path.read_bytes(), before)
            self.assertFalse(result["ready"])
            codes = {item["code"] for item in result["blockers"]}
            self.assertIn("check_evidence_missing", codes)
            self.assertIn("schema_staging_pending", codes)
            self.assertIn("cleanup_lease_active", codes)
            self.assertIn("authoritative_submission_required", result["advisory"])


if __name__ == "__main__":
    unittest.main()
