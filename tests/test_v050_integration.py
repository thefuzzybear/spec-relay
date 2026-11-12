"""Integration wiring checks for the 0.5.0 runtime APIs."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import json
import hashlib
import os
import sys
import tempfile
import unittest

from ub_execute.cli import build_parser
from ub_execute.runtime import Runtime
from ub_execute.store import Store
from ub_execute.tools import catalog
from ub_execute import quality


class IntegrationWiringTest(unittest.TestCase):
    def test_runtime_exposes_diagnostic_apis_and_tool_catalog_appends_read_only_tools(self):
        names = [item["name"] for item in catalog()]
        self.assertEqual(names[39:42], ["performance_report", "bundle_advice", "task_readiness"])
        definitions = {item["name"]: item for item in catalog()}
        self.assertTrue(all(definitions[name]["annotations"]["readOnlyHint"] for name in names[39:42]))
        with tempfile.TemporaryDirectory() as directory:
            runtime = Runtime(directory)
            report = runtime.performance_report()
            self.assertEqual(report["version"], 1)
            self.assertEqual(report["details"], [])
            self.assertTrue(any(gap["source"] == "legacy_tool_spans" for gap in report["gaps"]))
            self.assertEqual(runtime.bundle_advice({})["version"], 1)
            self.assertIn("ready", runtime.task_readiness("missing-run", "missing-attempt"))

    def test_performance_flag_defaults_off_and_is_available_to_cli(self):
        parser = build_parser()
        args = parser.parse_args(["--state", "/tmp/state", "tools"])
        self.assertFalse(args.performance_details)
        enabled = parser.parse_args(["--performance-details", "--state", "/tmp/state", "tools"])
        self.assertTrue(enabled.performance_details)

    def test_legacy_tool_catalog_entries_are_unchanged(self):
        current = catalog()
        current_old = current[:39]
        digest = hashlib.sha256(json.dumps(current_old, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(digest, "e790352a3c52f902734c9269cc5c4e825e6828119fc1aad2c290e72441c8d96b")
        first = current_old[0]
        self.assertEqual(list(first), ["name", "description", "inputSchema", "annotations"])
        self.assertEqual(list(first["inputSchema"]["properties"]), ["run_id", "role", "target_id"])

    def test_suite_tree_fence_ignores_only_declared_coverage_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sample.py"
            output = root / "reports" / "custom.lcov"
            other = root / "reports" / "note.txt"
            source.write_text("def run():\n    return 1\n")
            output.parent.mkdir()
            output.write_text("before")
            other.write_text("before")
            files = [source]
            selected = quality._selected_revision(root, files)
            revision = quality._suite_tree_revision(root, ["reports/custom.lcov"])
            output.write_text("fresh coverage")
            self.assertEqual(quality._suite_tree_revision(root, ["reports/custom.lcov"]), revision)
            self.assertEqual(quality._selected_revision(root, files), selected)
            other.write_text("changed unrelated file")
            self.assertNotEqual(quality._suite_tree_revision(root, ["reports/custom.lcov"]), revision)
            output.write_text("coverage changed source")
            source.write_text("def run():\n    return 2\n")
            self.assertNotEqual(quality._selected_revision(root, files), selected)

    def test_opt_in_operation_spans_correlate_with_legacy_tool_spans(self):
        from ub_execute.tools import call
        with tempfile.TemporaryDirectory() as directory:
            runtime = Runtime(directory, performance_details=True)
            call(runtime, "bundle_advice", {"bundle": {"repository": "private-path-sentinel"}})
            report = runtime.performance_report()
            operations = [entry for entry in report["details"] if entry["category"] == "operation"]
            self.assertEqual(len(operations), 1)
            self.assertEqual(operations[0]["operation"], "bundle_advice")
            self.assertTrue(operations[0]["correlation_id"].startswith("tool-"))
            self.assertNotIn("arguments", operations[0]["metadata"])
            self.assertIn("operation", {row["category"] for row in report["by_category_operation"]})
            self.assertNotIn("private-path-sentinel", Path(directory, "performance.sqlite3").read_bytes().decode("latin1"))

    def test_telemetry_setup_failure_does_not_change_tool_result(self):
        from unittest.mock import patch
        from ub_execute.tools import call
        with tempfile.TemporaryDirectory() as directory:
            runtime = Runtime(directory, performance_details=True)
            with patch.object(runtime.recorder, "_release_metadata", side_effect=OSError("private error detail")):
                result = call(runtime, "bundle_advice", {"bundle": {}})
            self.assertFalse(result["test_completeness_certified"])

    def test_failed_command_and_rejected_lease_have_failed_trace_outcomes(self):
        from unittest.mock import Mock, patch
        from ub_execute.telemetry import Recorder, performance_report
        from ub_execute.store import Store
        from ub_execute.worker import _command_result, _invalid_reason
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state")
            recorder = Recorder(store, enabled=True)
            store.recorder = recorder
            job_dir = root / "job"
            job_dir.mkdir()
            worktree = root / "worktree"
            worktree.mkdir()
            job = {"id": "job-trace-test", "run_id": "run-trace-test", "task_id": "task-one",
                   "check_id": "unit", "directory": str(job_dir), "worktree": str(worktree),
                   "check": {"argv": [sys.executable, "-c", "raise SystemExit(3)"], "timeout_seconds": 10}}
            with store.transaction() as db:
                store.put(db, "job", job)
            with patch("ub_execute.worker.ParentManager.worker_environment", return_value=os.environ.copy()):
                result = _command_result(job, store, recorder)
            self.assertEqual(result["status"], "failed")
            manager = Mock()
            manager.check_lease.return_value = False
            reason = _invalid_reason(store, manager, {"id": "run-trace-test"}, job, recorder)
            self.assertEqual(reason, "The environment lease changed")
            report = performance_report(store)
            results = {(row["category"], row["operation"]): row["failed"]
                       for row in report["by_category_operation"]}
            self.assertGreater(results[("command", "check_command")], 0)
            self.assertGreater(results[("validation", "lease")], 0)
