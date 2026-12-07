"""Run the exact TypeScript standards commands from a private manifest."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

from ub_execute.workflow_v2.contracts import WorkflowError, canonical_bytes, sha256
from ub_execute.workflow_v2.repository_check import run_repository_check


class RepositoryCheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.source = self.root / 'src/example.ts'
        self.source.parent.mkdir()
        self.source.write_text('export const value: number = 1;\n', encoding='utf-8')
        self.manifest_path = '.state/ts-check/manifest.json'
        self.manifest_file = self.root / self.manifest_path
        self.manifest_file.parent.mkdir(parents=True)
        self.manifest = {
            'schema': 'workflow-v2-repository-check', 'version': 1,
            'paths': ['src/example.ts'],
            'commands': [
                {'role': 'lint', 'argv': [sys.executable, '-c', "print('lint ran')"],
                 'environment': {}, 'timeout_seconds': 10},
                {'role': 'typecheck', 'argv': [sys.executable, '-c', "print('typecheck ran')"],
                 'environment': {}, 'timeout_seconds': 10},
            ],
        }
        self.write_manifest()

    def write_manifest(self):
        self.manifest_file.write_bytes(canonical_bytes(self.manifest))

    def test_runs_exact_commands_and_writes_private_receipt(self):
        result = run_repository_check(self.root, self.manifest_path)
        self.assertTrue(result['passed'], result)
        receipt = result['receipt']
        self.assertEqual(receipt['native_exit_code'], 0)
        self.assertEqual(receipt['source_fingerprint_before'], receipt['source_fingerprint_after'])
        report = self.root / receipt['report_path']
        self.assertEqual(report.stat().st_mode & 0o777, 0o600)
        self.assertEqual(report.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(sha256(report.read_bytes()), receipt['report_sha256'])
        payload = json.loads(report.read_text(encoding='utf-8'))
        self.assertEqual(payload['schema'], 'workflow-v2-repository-check-report')
        self.assertEqual([row['role'] for row in payload['commands']], ['lint', 'typecheck'])
        self.assertIn('lint ran', payload['commands'][0]['output'])
        self.assertIn('typecheck ran', payload['commands'][1]['output'])

    def test_modern_standards_receipt_keeps_manifest_and_command_checks(self):
        from unittest import mock
        from ub_execute.workflow_v2.standards import _native_check_receipt
        result = run_repository_check(self.root, self.manifest_path)
        receipt = result['receipt']
        report = self.root / receipt['report_path']
        original = report.read_bytes()
        log = self.root / 'receipt.log'
        evidence = {'check_id': 'core', 'status': 'passed', 'raw_log': {'path': str(log)}}
        workflow = {'input': {'checks': [{'id': 'core', 'kind': 'command', 'runner': 'command',
                                         'report': {'format': 'exit-zero', 'minimum_tests': 0}}]}}
        binding = {'check_id': 'core', 'fingerprint_paths': self.manifest['paths'],
                   'adapter_files': [{'path': self.manifest_path, 'sha256': sha256(self.manifest_file.read_bytes())}]}
        def verify(payload):
            report.write_bytes(canonical_bytes(payload))
            log.write_text(json.dumps(dict(receipt, report_sha256=sha256(report.read_bytes()))) + '\n')
            return _native_check_receipt(workflow, evidence, binding, self.root, 'candidate')
        with mock.patch('ub_execute.workflow_v2.state._check_evidence', return_value=True):
            payload = json.loads(original)
            self.assertTrue(verify(payload))
            for field, invalid in [('manifest_sha256', '0' * 64), ('paths', ['wrong.ts']), ('passed', False)]:
                with self.subTest(field=field):
                    self.assertFalse(verify(dict(payload, **{field: invalid})))
            for field, invalid in [('exit_code', 7), ('timed_out', True), ('output_truncated', True), ('output_sha256', '0' * 64)]:
                with self.subTest(command_field=field):
                    changed = json.loads(original)
                    changed['commands'][0][field] = invalid
                    self.assertFalse(verify(changed))
            report.write_text('not a modern report')
            log.write_text(json.dumps(dict(receipt, report_sha256=sha256(report.read_bytes()))) + '\n')
            self.assertFalse(_native_check_receipt(workflow, evidence, binding, self.root, 'candidate'))
            binding['adapter_files'] = []
            self.assertFalse(verify(payload))

    def test_nonzero_command_returns_failed_receipt(self):
        self.manifest['commands'][0]['argv'] = [sys.executable, '-c', 'raise SystemExit(7)']
        self.write_manifest()
        result = run_repository_check(self.root, self.manifest_path)
        self.assertFalse(result['passed'])
        self.assertEqual(result['receipt']['native_exit_code'], 7)

    def test_missing_runner_returns_setup_failure_receipt(self):
        self.manifest['commands'][0]['argv'] = ['definitely-missing-ts-lint-command']
        self.write_manifest()
        result = run_repository_check(self.root, self.manifest_path)
        self.assertFalse(result['passed'])
        self.assertEqual(result['receipt']['native_exit_code'], 127)
        report = json.loads((self.root / result['receipt']['report_path']).read_text())
        self.assertIn('Could not start command', report['commands'][0]['output'])

    def test_timeout_returns_failed_receipt(self):
        self.manifest['commands'][0]['argv'] = [sys.executable, '-c', 'import time; time.sleep(3)']
        self.manifest['commands'][0]['timeout_seconds'] = 1
        self.write_manifest()
        result = run_repository_check(self.root, self.manifest_path)
        self.assertFalse(result['passed'])
        report = json.loads((self.root / result['receipt']['report_path']).read_text())
        self.assertTrue(report['commands'][0]['timed_out'])
        self.assertEqual(result['receipt']['native_exit_code'], 124)

    def test_source_mutation_during_command_fails_receipt(self):
        self.manifest['commands'][0]['argv'] = [
            sys.executable, '-c',
            "from pathlib import Path; Path('src/example.ts').write_text('changed')",
        ]
        self.write_manifest()
        result = run_repository_check(self.root, self.manifest_path)
        self.assertFalse(result['passed'])
        receipt = result['receipt']
        self.assertNotEqual(receipt['source_fingerprint_before'], receipt['source_fingerprint_after'])
        self.assertEqual(receipt['native_exit_code'], 0)

    def test_manifest_rejects_unknown_fields_and_invalid_paths(self):
        self.manifest['extra'] = True
        self.write_manifest()
        with self.assertRaises(WorkflowError):
            run_repository_check(self.root, self.manifest_path)
        self.manifest.pop('extra')
        self.manifest['paths'] = ['../outside.ts']
        self.write_manifest()
        with self.assertRaises(WorkflowError):
            run_repository_check(self.root, self.manifest_path)

    def test_manifest_rejects_secrets_and_invalid_budgets(self):
        self.manifest['commands'][0]['environment'] = {'API_TOKEN': 'not-for-tests'}
        self.write_manifest()
        with self.assertRaises(WorkflowError):
            run_repository_check(self.root, self.manifest_path)
        self.manifest['commands'][0]['environment'] = {}
        self.manifest['commands'][0]['timeout_seconds'] = True
        self.write_manifest()
        with self.assertRaises(WorkflowError):
            run_repository_check(self.root, self.manifest_path)

    def test_manifest_rejects_total_budget_over_300_seconds(self):
        self.manifest['commands'][0]['timeout_seconds'] = 200
        self.manifest['commands'][1]['timeout_seconds'] = 101
        self.write_manifest()
        with self.assertRaises(WorkflowError):
            run_repository_check(self.root, self.manifest_path)

    def test_source_symlink_is_rejected(self):
        outside = self.root.parent / 'outside.ts'
        outside.write_text('export const outside = true;\n')
        self.source.unlink()
        self.source.symlink_to(outside)
        with self.assertRaises(WorkflowError):
            run_repository_check(self.root, self.manifest_path)

    def test_captured_output_is_bounded(self):
        self.manifest['commands'][0]['argv'] = [sys.executable, '-c', "print('x' * 200000)"]
        self.write_manifest()
        result = run_repository_check(self.root, self.manifest_path)
        report = json.loads((self.root / result['receipt']['report_path']).read_text())
        self.assertTrue(report['commands'][0]['output_truncated'])
        self.assertLessEqual(len(report['commands'][0]['output'].encode()), 65536)


if __name__ == '__main__':
    unittest.main()
