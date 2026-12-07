"""Native check counts must agree with the actual assertion results."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import compile_workflow, run_check
from ub_execute.workflow_v2.checks import _parse_report
from ub_execute.workflow_v2.contracts import WorkflowError


class VitestReportTests(unittest.TestCase):
    def setUp(self):
        self.report = {'success': True, 'numTotalTests': 1, 'numPassedTests': 1,
                       'numFailedTests': 0, 'numPendingTests': 0,
                       'testResults': [{'status': 'passed', 'assertionResults': [
                           {'status': 'passed', 'fullName': 'suite actual behavior', 'failureMessages': []}]}]}
        self.check = {'kind': 'command', 'report': {'format': 'vitest-json', 'minimum_tests': 1}}

    def test_actual_assertions_and_counts_must_all_pass(self):
        self.assertTrue(_parse_report(self.check, json.dumps(self.report), 0)[0])
        variants = []
        for field, value in [('success', False), ('numTotalTests', 0), ('numPassedTests', 2),
                             ('numFailedTests', 1), ('numPendingTests', 1), ('numTotalTests', True),
                             ('numTodoTests', 1), ('numRuntimeErrorTestSuites', 1), ('testResults', [])]:
            variants.append({**self.report, field: value})
        for status in ['failed', 'pending', 'skipped', 'todo']:
            bad = copy.deepcopy(self.report)
            bad['testResults'][0]['assertionResults'][0]['status'] = status
            variants.append(bad)
        for report in variants:
            with self.subTest(report=report):
                self.assertFalse(_parse_report(self.check, json.dumps(report), 0)[0])
        self.assertFalse(_parse_report(self.check, json.dumps(self.report), 1)[0])
        self.assertFalse(_parse_report(self.check, '{"success":true,"success":false}', 0)[0])

    def test_command_check_compiles_without_fake_unittest_or_safeguards(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            value = fixture(root)
            check = value['checks'][0]
            check.update(kind='command', runner='command', report=self.check['report'],
                         argv=['python3', '-c', 'print(' + repr(json.dumps(self.report)) + ')'])
            workflow = compile_workflow(value, root)
            evidence = run_check(workflow, 'core', root)
            self.assertEqual(evidence['status'], 'passed')
            self.assertEqual(evidence['report']['tests'], 1)
            check['report']['minimum_tests'] = 0
            with self.assertRaises(WorkflowError):
                compile_workflow(value, root)


if __name__ == '__main__':
    unittest.main()
