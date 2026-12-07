import tempfile
import unittest
from pathlib import Path

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import WorkflowError, candidate_fingerprint, compile_workflow, run_check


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

    def test_candidate_binds_quality_policy_dependency(self):
        from unittest.mock import patch
        from ub_execute.workflow_v2.checks import candidate_fingerprint
        dependency = self.root / 'quality-policy.py'
        dependency.write_text('policy = 1\n')
        workflow = compile_workflow(self.value, self.root)
        from ub_execute.workflow_v2.checks import _fingerprints
        check = workflow['input']['checks'][0]
        with patch('ub_execute.workflow_v2.checks._quality_policy_path', return_value=dependency):
            first = candidate_fingerprint(workflow, self.root)
            before = _fingerprints(workflow, check, self.root)
            dependency.write_text('policy = 2\n')
            after = _fingerprints(workflow, check, self.root)
            second = candidate_fingerprint(workflow, self.root)
        self.assertNotEqual(first, second)
        self.assertNotEqual(before, after)

    def test_declared_path_selects_and_binds_the_executed_binary(self):
        binary_dir = self.root / 'bin'
        binary_dir.mkdir()
        executable = binary_dir / 'python3'
        script = "#!/bin/sh\nprintf 'Ran 1 test in 0.001s\\n\\nOK\\n'\n"
        executable.write_text(script)
        executable.chmod(0o700)
        self.value['checks'][0]['argv'] = ['python3', '-c', 'ignored']
        self.value['checks'][0]['environment']['PATH'] = str(binary_dir)
        workflow = compile_workflow(self.value, self.root)
        from ub_execute.workflow_v2.checks import candidate_fingerprint
        first = candidate_fingerprint(workflow, self.root)
        result = run_check(workflow, 'core', self.root, log_dir=self.root / 'path-logs')
        self.assertEqual(result['status'], 'passed')
        executable.write_text(script + '# changed\\n')
        executable.chmod(0o700)
        self.assertNotEqual(first, candidate_fingerprint(workflow, self.root))

    def test_raw_logs_use_private_immutable_content_addressed_paths(self):
        from ub_execute.workflow_v2.contracts import digest_json, sha256
        self.value['checks'][0]['argv'] = ['python3', '-c', 'print("Ran 1 test in 0.001s\\n\\nOK")']
        workflow = compile_workflow(self.value, self.root)
        directory = self.root / 'private-logs'
        first = run_check(workflow, 'core', self.root, log_dir=directory)
        log_path = Path(first['raw_log']['path'])
        original = log_path.read_bytes()
        self.assertEqual(log_path.name, f"{digest_json({'candidate': first['candidate_hash'], 'check': 'core', 'log': sha256(original)})}.log")
        self.assertEqual(log_path.stat().st_mode & 0o777, 0o400)
        repeated = run_check(workflow, 'core', self.root, log_dir=directory)
        self.assertEqual(repeated['raw_log']['path'], first['raw_log']['path'])
        self.assertEqual(log_path.read_bytes(), original)
        log_path.chmod(0o600)
        with self.assertRaises(WorkflowError):
            run_check(workflow, 'core', self.root, log_dir=directory)
        self.assertEqual(log_path.read_bytes(), original)

    def test_preexisting_log_symlink_is_rejected_without_reading_target(self):
        from ub_execute.workflow_v2.contracts import digest_json, sha256
        self.value['checks'][0]['argv'] = ['python3', '-c', 'print("Ran 1 test in 0.001s\\n\\nOK")']
        workflow = compile_workflow(self.value, self.root)
        candidate = candidate_fingerprint(workflow, self.root)
        raw = b'Ran 1 test in 0.001s\n\nOK\n'
        directory = self.root / 'symlink-logs'
        directory.mkdir(mode=0o700)
        name = digest_json({'candidate': candidate, 'check': 'core', 'log': sha256(raw)}) + '.log'
        target = self.root / 'private-target'
        target.write_bytes(b'do not change')
        (directory / name).symlink_to(target)
        with self.assertRaises(WorkflowError):
            run_check(workflow, 'core', self.root, log_dir=directory)
        self.assertEqual(target.read_bytes(), b'do not change')

    def test_launch_preserves_virtualenv_symlink_identity(self):
        venv_python = Path('/Users/fuzzybear/backkr-coding/ub-execute/.venv/bin/python')
        self.assertTrue(venv_python.is_symlink())
        expected_prefix = str(venv_python.parents[1].resolve())
        code = f'import sys; assert sys.prefix == {expected_prefix!r}; print("Ran 1 test in 0.001s\\n\\nOK")'
        self.value['checks'][0]['argv'] = [str(venv_python), '-c', code]
        workflow = compile_workflow(self.value, self.root)
        from ub_execute.workflow_v2.checks import _resolve_executable
        invocation, target, environment = _resolve_executable(workflow['input']['checks'][0], self.root)
        self.assertEqual(environment['PATH'].split(':')[0], str(venv_python.parent))
        self.assertEqual(invocation, venv_python)
        self.assertEqual(target, venv_python.resolve())
        result = run_check(workflow, 'core', self.root, log_dir=self.root / 'venv-logs')
        self.assertEqual(result['status'], 'passed')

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
