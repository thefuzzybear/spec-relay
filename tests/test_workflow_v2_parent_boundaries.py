"""Bounded invalid JSON type checks for parent-facing boundaries."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from ub_execute.workflow_v2.contracts import WorkflowError
from ub_execute.workflow_v2.execution_package import _validate_policy, validate_execution_package
from ub_execute.workflow_v2.final_acceptance import _final_contract, _review_reports
from ub_execute.workflow_v2.parent_api import package_compile, parent_action


def _acceptance_contract(*, kind='command', report_format='exit-zero', command=None, check_id='check'):
    check = {'id': check_id, 'kind': kind, 'argv': ['true'] if command is None else command,
             'cwd': '.', 'environment': {}, 'timeout_seconds': 1,
             'report': {'format': report_format, 'minimum_tests': 0},
             'writable_paths': [], 'read_paths': []}
    return {'schema': 'bog-forge-final-acceptance-v1', 'version': 1, 'checks': [check],
            'review_roles': sorted(['intent_requirements', 'components_workflows', 'data_evidence',
                                    'security_governance', 'implementation_resilience']),
            'terra_role': 'final_challenge', 'walkthrough_required': True}


class ParentBoundaryTests(unittest.TestCase):
    def test_package_compilation_options_reject_json_type_matrix(self):
        for value in (None, True, 7, 'bad', [], {'unknown': 1}):
            with self.subTest(value=value), self.assertRaises(WorkflowError):
                package_compile('/unused/package', '/unused/repo', value)

    def test_execution_package_rejects_non_object_json_values(self):
        for value in (None, False, 7, 'bad', [], {'unknown': 1}):
            with self.subTest(value=value), self.assertRaises(WorkflowError):
                validate_execution_package(value)

    def test_policy_budget_rejects_wrong_json_types_and_bool_as_integer(self):
        for budget in (None, False, 7, 'bad', [], {'max_attempts': True, 'max_calls': 2},
                       {'max_attempts': 2, 'max_calls': []}):
            with self.subTest(budget=budget):
                _, errors = _validate_policy({'schema': 'bog-forge-execution-policy', 'version': 1,
                                              'budgets': {'T01': budget}}, ['T01'])
                self.assertTrue(errors)

    def test_final_check_kind_report_id_and_command_fields_return_blocker(self):
        for field, value in (('kind', []), ('kind', {}), ('report.format', []), ('report.format', {}),
                             ('id', []), ('id', {}), ('argv', [None]), ('argv', [False])):
            contract = _acceptance_contract()
            if field.startswith('report.'):
                contract['checks'][0]['report']['format'] = value
            else:
                contract['checks'][0][field] = value
            with self.subTest(field=field, value=value):
                parsed, blocker = _final_contract({'final_acceptance': contract})
                self.assertIsNone(parsed)
                self.assertIsInstance(blocker, dict)
                self.assertIn('code', blocker)

    def test_review_role_type_matrix_returns_workflow_error(self):
        for role in (None, True, 7, [], {}, 'unsupported'):
            reports = [{'model_family': 'luna', 'role': role}] + [{}] * 5
            with self.subTest(role=role), self.assertRaises(WorkflowError):
                _review_reports(reports, snapshot={}, checks_sha256='x', walkthrough_sha256='y',
                                walkthrough_criteria={}, owners=set())

    def test_parent_action_malformed_json_and_cli_invalid_options_exit_two(self):
        with self.assertRaises(WorkflowError):
            parent_action('/unused/state', 'claim', [])
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            options = Path(temporary) / 'options.json'
            options.write_text('[]', encoding='utf-8')
            result = subprocess.run([sys.executable, '-m', 'ub_execute.workflow_v2', 'package-compile',
                                     '--package-dir', temporary, '--repo-root', temporary,
                                     '--options', str(options)], cwd=project,
                                    env=dict(os.environ, PYTHONPATH=str(project / 'src'), PYTHONDONTWRITEBYTECODE='1'),
                                    capture_output=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b'')
            self.assertIn(b'unknown fields', result.stderr)


if __name__ == '__main__':
    unittest.main()
