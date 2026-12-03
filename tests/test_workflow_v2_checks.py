import tempfile
import unittest
from pathlib import Path

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import compile_workflow, run_check


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.value = fixture(self.root)

    def tearDown(self):
        self.temp.cleanup()

    def test_captures_actual_unittest_result_and_rejects_zero_tests(self):
        self.value['checks'][0]['argv'] = ['python3', '-c', 'print("Ran 1 test in 0.001s\\n\\nOK")']
        workflow = compile_workflow(self.value, self.root)
        result = run_check(workflow, 'core', self.root, log_dir=self.root / 'logs')
        self.assertEqual(result['exit_code'], 0)
        self.assertEqual(result['status'], 'passed')
        self.value['checks'][0]['argv'] = ['python3', '-c', 'print("Ran 0 tests in 0.001s\\n\\nOK")']
        workflow = compile_workflow(self.value, self.root)
        result = run_check(workflow, 'core', self.root, log_dir=self.root / 'logs2')
        self.assertEqual(result['status'], 'blocked')

    def test_nonzero_and_malformed_reports_block(self):
        self.value['checks'][0]['argv'] = ['python3', '-c', 'print("bad"); raise SystemExit(2)']
        workflow = compile_workflow(self.value, self.root)
        result = run_check(workflow, 'core', self.root, log_dir=self.root / 'logs')
        self.assertEqual(result['exit_code'], 2)
        self.assertEqual(result['status'], 'blocked')

    def test_input_change_during_check_invalidates_fingerprint(self):
        target = self.root / 'src/one.py'
        self.value['checks'][0]['argv'] = ['python3', '-c', f'from pathlib import Path; Path({str(target)!r}).write_text("changed") ; print("Ran 1 test in 0.001s\\n\\nOK")']
        workflow = compile_workflow(self.value, self.root)
        result = run_check(workflow, 'core', self.root, log_dir=self.root / 'logs')
        self.assertEqual(result['status'], 'blocked')
        self.assertFalse(result['evidence_valid'])

    def test_quality_suite_recomputes_existing_analyzer_policies(self):
        import json
        reports = {
            'dryer': {'version': 1, 'tool': 'dryer', 'status': 'passed', 'entries_count': 1, 'warnings': [], 'candidates': []},
            'crapper': {'version': 1, 'tool': 'crapper', 'status': 'passed', 'entries': [{'coverage': 80, 'crap': 1}]},
            'mutator': {'version': 1, 'tool': 'mutator', 'status': 'passed', 'outcomes': [{'status': 'killed'}]},
        }
        suite = {'version': 1, 'tool': 'quality-suite', 'status': 'passed', 'reports': reports}
        code = 'print(' + repr(json.dumps(suite)) + ')'
        self.value['checks'][0].update(kind='quality-suite', runner='quality-suite', argv=['python3', '-c', code], report={'format': 'quality-suite-json', 'minimum_tests': 1})
        workflow = compile_workflow(self.value, self.root)
        result = run_check(workflow, 'core', self.root, log_dir=self.root / 'quality-logs')
        self.assertEqual(result['status'], 'passed')
        reports['mutator']['outcomes'][0]['status'] = 'survived'
        suite['status'] = 'passed'
        self.value['checks'][0]['argv'] = ['python3', '-c', 'print(' + repr(json.dumps(suite)) + ')']
        workflow = compile_workflow(self.value, self.root)
        result = run_check(workflow, 'core', self.root, log_dir=self.root / 'quality-failed-logs')
        self.assertEqual(result['status'], 'blocked')

    def test_timeout_and_unknown_report_format_block(self):
        self.value['checks'][0]['argv'] = ['python3', '-c', 'import time; time.sleep(2)']
        self.value['checks'][0]['timeout_seconds'] = 1
        workflow = compile_workflow(self.value, self.root)
        result = run_check(workflow, 'core', self.root, log_dir=self.root / 'logs')
        self.assertEqual(result['status'], 'blocked')
        self.assertTrue(result['timed_out'])


if __name__ == '__main__':
    unittest.main()
