import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ub_execute import quality
from ub_execute.cli import build_parser, execute
from ub_execute.worker import _quality_result


class QualitySuiteTest(unittest.TestCase):
    def test_imports_resolve_to_the_candidate_source(self):
        candidate = Path(__file__).resolve().parents[1] / "src"
        self.assertTrue(Path(quality.__file__).resolve().is_relative_to(candidate))

    def test_status_precedence_and_all_reports_are_required(self):
        reports = {
            name: {"version": 1, "tool": name, "status": status} for name, status in
            (("dryer", "passed"), ("crapper", "failed"), ("mutator", "unsupported"))
        }
        self.assertEqual(quality.evaluate_suite(reports)["status"], "unsupported")
        reports["dryer"]["status"] = "error"
        self.assertEqual(quality.evaluate_suite(reports)["status"], "error")
        del reports["mutator"]
        self.assertEqual(quality.evaluate_suite(reports)["status"], "error")
        reports["mutator"] = {"version": 1, "tool": "mutator", "status": "passed"}
        reports["crapper"]["status"] = "unsupported"
        self.assertEqual(quality.evaluate_suite(reports)["status"], "error")

    def test_coverage_failure_stops_before_any_analyzer(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "calc.py"
            source.write_text("value = 1\n")
            with patch.object(quality, "load_tools"), \
                 patch.object(quality, "_source_files", return_value=[source.resolve()]), \
                 patch.object(quality, "_fresh_coverage", side_effect=RuntimeError("coverage failed")), \
                 patch.object(quality, "_dryer") as dryer:
                result = quality.analyze_suite(root, ["calc.py"], [["coverage"]], ["coverage/lcov.info"],
                                               ["tests"], 30, 2, {})
            dryer.assert_not_called()
            self.assertEqual(result["status"], "error")
            self.assertEqual(set(result["reports"]), {"dryer", "crapper", "mutator"})

    def test_cancellation_stops_the_suite(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "calc.py"
            source.write_text("value = 1\n")
            with patch.object(quality, "load_tools"), \
                 patch.object(quality, "_source_files", return_value=[source.resolve()]), \
                 patch.object(quality, "_fresh_coverage", return_value=object()), \
                 patch.object(quality, "_dryer", side_effect=InterruptedError("cancelled")):
                with self.assertRaises(InterruptedError):
                    quality.analyze_suite(root, ["calc.py"], [["coverage"]], ["coverage/lcov.info"],
                                           ["tests"], 30, 2, {})

    def test_suite_resolves_sources_and_coverage_once_then_runs_in_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "calc.py"
            source.write_text("value = 1\n")
            reports = {name: {"version": 1, "tool": name, "status": status} for name, status in
                       (("dryer", "failed"), ("crapper", "passed"), ("mutator", "passed"))}
            calls = []
            with patch.object(quality, "load_tools"), \
                 patch.object(quality, "_source_files", return_value=[source.resolve()]) as sources, \
                 patch.object(quality, "_fresh_coverage", return_value=object()) as coverage, \
                 patch.object(quality, "_dryer", side_effect=lambda *args: calls.append("dryer") or reports["dryer"]), \
                 patch.object(quality, "_crapper", side_effect=lambda *args: calls.append("crapper") or reports["crapper"]), \
                 patch.object(quality, "_mutator", side_effect=lambda *args: calls.append("mutator") or reports["mutator"]):
                result = quality.analyze_suite(root, ["calc.py"], [["coverage"]], ["coverage/lcov.info"],
                                               ["tests"], 30, 2, {})
            sources.assert_called_once()
            coverage.assert_called_once()
            self.assertEqual(calls, ["dryer", "crapper", "mutator"])
            self.assertEqual(result["reports"], reports)
            self.assertEqual(result["status"], "failed")

    def test_suite_stops_when_source_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "calc.py"
            source.write_text("value = 1\n")
            calls = []

            def dryer(*_args):
                calls.append("dryer")
                source.write_text("value = 2\n")
                return {"version": 1, "tool": "dryer", "status": "passed"}

            with patch.object(quality, "load_tools"), \
                 patch.object(quality, "_source_files", return_value=[source.resolve()]), \
                 patch.object(quality, "_fresh_coverage", return_value=object()), \
                 patch.object(quality, "_dryer", side_effect=dryer), \
                 patch.object(quality, "_crapper", side_effect=lambda *_: calls.append("crapper")), \
                 patch.object(quality, "_mutator", side_effect=lambda *_: calls.append("mutator")):
                result = quality.analyze_suite(root, ["calc.py"], [["coverage"]], ["coverage/lcov.info"],
                                               ["tests"], 30, 2, {})
            self.assertEqual(calls, ["dryer"])
            self.assertEqual(result["status"], "error")

    def test_suite_stops_when_coverage_changes_a_selected_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "calc.py"
            source.write_text("value = 1\n")
            calls = []

            def coverage(*_args):
                source.write_text("value = 2\n")
                return object()

            with patch.object(quality, "load_tools"), \
                 patch.object(quality, "_source_files", return_value=[source.resolve()]), \
                 patch.object(quality, "_fresh_coverage", side_effect=coverage), \
                 patch.object(quality, "_dryer", side_effect=lambda *_: calls.append("dryer")):
                result = quality.analyze_suite(root, ["calc.py"], [["coverage"]], ["coverage/lcov.info"],
                                               ["tests"], 30, 2, {})
            self.assertEqual(calls, [])
            self.assertEqual(result["status"], "error")

    def test_suite_stops_when_coverage_changes_an_unselected_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            selected = root / "calc.py"
            other = root / "helper.py"
            selected.write_text("value = 1\n")
            other.write_text("value = 2\n")
            calls = []

            def coverage(*_args):
                other.write_text("value = 3\n")
                return object()

            with patch.object(quality, "load_tools"), \
                 patch.object(quality, "_source_files", return_value=[selected.resolve()]), \
                 patch.object(quality, "_fresh_coverage", side_effect=coverage), \
                 patch.object(quality, "_dryer", side_effect=lambda *_: calls.append("dryer")):
                result = quality.analyze_suite(root, ["calc.py"], [["coverage"]], ["coverage/lcov.info"],
                                               ["tests"], 30, 2, {})
            self.assertEqual(calls, [])
            self.assertEqual(result["status"], "error")

    def test_suite_stops_after_an_analyzer_exception(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "calc.py"
            source.write_text("value = 1\n")
            calls = []
            with patch.object(quality, "load_tools"), \
                 patch.object(quality, "_source_files", return_value=[source.resolve()]), \
                 patch.object(quality, "_fresh_coverage", return_value=object()), \
                 patch.object(quality, "_dryer", side_effect=RuntimeError("dryer failed")), \
                 patch.object(quality, "_crapper", side_effect=lambda *_: calls.append("crapper")):
                result = quality.analyze_suite(root, ["calc.py"], [["coverage"]], ["coverage/lcov.info"],
                                               ["tests"], 30, 2, {})
            self.assertEqual(calls, [])
            self.assertEqual(result["status"], "error")

    def test_cli_adds_opt_in_quality_suite_command_without_tool_argument(self):
        args = build_parser().parse_args(["quality-suite", "--paths", "src", "--coverage-json", "[[\"cov\"]]"])
        self.assertEqual(args.command, "quality-suite")
        self.assertFalse(hasattr(args, "tool"))
        expected = {"version": 1, "tool": "quality-suite", "status": "passed", "reports": {}}
        with patch.object(quality, "analyze_suite", return_value=expected) as analyze_suite:
            self.assertEqual(execute(args), expected)
        analyze_suite.assert_called_once_with(".", ["src"], [["cov"]], ["coverage/lcov.info"], None,
                                              300, 2, {})

    def test_worker_rejects_malformed_suite_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "stdout.log").write_text(json.dumps({"version": 1, "tool": "quality-suite",
                                                               "status": "passed", "reports": {}}))
            job = {"directory": str(directory), "check": {"kind": "quality-suite"},
                   "status": "passed", "exit_code": 0}
            _quality_result(job)
            self.assertEqual(job["status"], "error")

    def test_worker_checks_suite_status_against_each_analyzer(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            reports = {
                "dryer": {"version": 1, "tool": "dryer", "status": "passed", "entries_count": 1,
                          "warnings": [], "candidates": []},
                "crapper": {"version": 1, "tool": "crapper", "status": "unsupported", "entries": []},
                "mutator": {"version": 1, "tool": "mutator", "status": "unsupported", "outcomes": []},
            }
            (directory / "stdout.log").write_text(json.dumps({"version": 1, "tool": "quality-suite",
                                                               "status": "unsupported", "reports": reports}))
            job = {"directory": str(directory), "check": {"kind": "quality-suite"},
                   "status": "passed", "exit_code": 0}
            _quality_result(job)
            self.assertEqual(job["status"], "unsupported")
            reports["mutator"] = {"version": 1, "tool": "mutator", "status": "passed",
                                  "outcomes": [{"status": "survived"}]}
            (directory / "stdout.log").write_text(json.dumps({"version": 1, "tool": "quality-suite",
                                                               "status": "passed", "reports": reports}))
            job = {"directory": str(directory), "check": {"kind": "quality-suite"},
                   "status": "passed", "exit_code": 0}
            _quality_result(job)
            self.assertEqual(job["status"], "error")


if __name__ == "__main__":
    unittest.main()
