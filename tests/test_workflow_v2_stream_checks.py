"""Separate check streams must preserve strict reports and replayable evidence."""
import copy
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import (candidate_fingerprint, compile_workflow, record_transition,
                                   run_check_streams, workflow_status)
from ub_execute.workflow_v2.state import _check_evidence


class StreamCheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'repo'
        self.root.mkdir()
        value = fixture(self.root)
        self.report = {'success': True, 'numTotalTests': 1, 'numPassedTests': 1,
                       'numFailedTests': 0, 'numPendingTests': 0,
                       'testResults': [{'status': 'passed', 'assertionResults': [
                           {'status': 'passed', 'fullName': 'suite actual behavior', 'failureMessages': []}]}]}
        check = value['checks'][0]
        check.update(kind='command', runner='command', report={'format': 'vitest-json', 'minimum_tests': 1})
        check['argv'] = ['python3', '-c', 'import json,sys; print(json.dumps(' + repr(self.report) + ')); print("diagnostic", file=sys.stderr)']
        self.value = value
        self.workflow = compile_workflow(value, self.root)

    def test_stderr_diagnostics_do_not_change_strict_stdout_report(self):
        evidence = run_check_streams(self.workflow, 'core', self.root)
        self.assertEqual(evidence['version'], 2)
        self.assertEqual(evidence['status'], 'passed')
        self.assertEqual(evidence['report']['tests'], 1)
        self.assertIn(b'diagnostic', Path(evidence['raw_logs']['stderr']['path']).read_bytes())
        self.assertTrue(_check_evidence(self.workflow, evidence, self.root, candidate_fingerprint(self.workflow, self.root)))

    def test_invalid_stdout_and_nonzero_exit_stay_blocked(self):
        commands = [
            ['python3', '-c', 'pass'],
            ['python3', '-c', 'print("prefix " + ' + repr(json.dumps(self.report)) + ')'],
            ['python3', '-c', 'print(' + repr('{"success":true,"success":false}') + ')'],
            ['python3', '-c', 'print(' + repr(json.dumps({**self.report, 'numTotalTests': 0, 'numPassedTests': 0})) + ')'],
            ['python3', '-c', 'print(' + repr(json.dumps({**self.report, 'testResults': []})) + ')'],
            ['python3', '-c', 'print(' + repr(json.dumps({**self.report, 'testResults': [{'status': 'passed', 'assertionResults': [{'status': 'skipped', 'fullName': 'skip'}]}]})) + ')'],
            ['python3', '-c', 'print(' + repr(json.dumps({**self.report, 'testResults': [{'status': 'passed', 'assertionResults': [{'status': 'passed', 'fullName': 'same'}, {'status': 'passed', 'fullName': 'same'}]}]})) + ')'],
            ['python3', '-c', 'print(' + repr(json.dumps(self.report)) + '); raise SystemExit(3)'],
        ]
        for index, argv in enumerate(commands):
            with self.subTest(index=index):
                value = copy.deepcopy(self.value)
                value['checks'][0]['argv'] = argv
                self.workflow = compile_workflow(value, self.root)
                evidence = run_check_streams(self.workflow, 'core', self.root, self.root / f'logs-{index}')
                self.assertEqual(evidence['status'], 'blocked')
                self.assertTrue(_check_evidence(self.workflow, evidence, self.root, candidate_fingerprint(self.workflow, self.root)))

    def test_either_truncated_stream_blocks_and_replays(self):
        for stream in ('stdout', 'stderr'):
            code = 'import json,sys; print(json.dumps(' + repr(self.report) + ')); print("x"*70000, file=sys.' + stream + ')'
            value = copy.deepcopy(self.value)
            value['checks'][0]['argv'] = ['python3', '-c', code]
            self.workflow = compile_workflow(value, self.root)
            evidence = run_check_streams(self.workflow, 'core', self.root, self.root / f'truncate-{stream}')
            self.assertEqual(evidence['status'], 'blocked')
            self.assertTrue(evidence['stream_truncated'][stream])
            self.assertEqual(evidence['report'], {'reason': 'stream_truncated'})
            self.assertTrue(_check_evidence(self.workflow, evidence, self.root, candidate_fingerprint(self.workflow, self.root)))

    def test_timeout_and_log_tamper_block_replay(self):
        value = copy.deepcopy(self.value)
        check = value['checks'][0]
        check['timeout_seconds'] = 1
        check['argv'] = ['python3', '-c', 'import time; time.sleep(3)']
        self.workflow = compile_workflow(value, self.root)
        timed = run_check_streams(self.workflow, 'core', self.root, self.root / 'timeout')
        self.assertTrue(timed['timed_out'])
        self.assertEqual(timed['status'], 'blocked')
        self.assertTrue(_check_evidence(self.workflow, timed, self.root, candidate_fingerprint(self.workflow, self.root)))
        value['checks'][0]['argv'] = ['python3', '-c', 'import sys,time; sys.stderr.write("x"*70000); sys.stderr.flush(); time.sleep(3)']
        self.workflow = compile_workflow(value, self.root)
        timed_and_truncated = run_check_streams(self.workflow, 'core', self.root, self.root / 'timeout-truncated')
        self.assertTrue(timed_and_truncated['timed_out'])
        self.assertTrue(timed_and_truncated['stream_truncated']['stderr'])
        self.assertEqual(timed_and_truncated['report'], {'reason': 'timeout'})
        self.assertTrue(_check_evidence(self.workflow, timed_and_truncated, self.root,
                                        candidate_fingerprint(self.workflow, self.root)))
        value = copy.deepcopy(self.value)
        value['checks'][0]['argv'] = ['python3', '-c', 'print(' + repr(json.dumps(self.report)) + ')']
        self.workflow = compile_workflow(value, self.root)
        evidence = run_check_streams(self.workflow, 'core', self.root, self.root / 'tamper')
        log_path = Path(evidence['raw_logs']['stderr']['path'])
        log_path.chmod(0o600)
        log_path.write_bytes(b'tampered')
        self.assertFalse(_check_evidence(self.workflow, evidence, self.root, candidate_fingerprint(self.workflow, self.root)))

    def test_blocked_v2_transition_routes_repair_with_both_stream_refs(self):
        value = copy.deepcopy(self.value)
        value['checks'][0]['argv'] = ['python3', '-c', 'print("malformed report")']
        workflow = compile_workflow(value, self.root)
        state = self.root / '.state/blocked-streams.jsonl'
        candidate = candidate_fingerprint(workflow, self.root)
        record_transition(workflow, state, None, 'candidate',
                          {'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'owner'})
        evidence = run_check_streams(workflow, 'core', self.root)
        result = record_transition(workflow, state, workflow_status(workflow, state)['head'], 'blocked-check',
                                   {'type': 'check', 'evidence': evidence})
        status = workflow_status(workflow, state)
        self.assertEqual(result['sequence'], 2)
        self.assertFalse(status['required_gates']['required_checks_pass'])
        repair = next(item for item in status['repair_findings'] if item.get('id') == 'core')
        self.assertEqual(repair['evidence_ref'], evidence['raw_logs'])

    def test_frozen_replay_resolves_both_physical_stream_paths(self):
        evidence = run_check_streams(self.workflow, 'core', self.root, self.root / 'frozen-logs')
        frozen_root = self.root / 'snapshot'
        frozen_root.mkdir()
        for name in ('src', 'tests', '.specs', 'context.md'):
            source = self.root / name
            if source.is_dir():
                shutil.copytree(source, frozen_root / name)
            elif source.is_file():
                shutil.copy2(source, frozen_root / name)
        for item in evidence['raw_logs'].values():
            source = Path(item['path'])
            target = frozen_root / source.relative_to(self.root.resolve())
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
            target.chmod(0o400)
        frozen = copy.deepcopy(self.workflow)
        frozen['frozen_source'] = {'schema': 'test'}
        self.assertTrue(_check_evidence(frozen, evidence, frozen_root, candidate_fingerprint(self.workflow, self.root)))
        evidence['raw_logs']['stderr']['path'] = str(self.root / 'outside.log')
        evidence['evidence_hash'] = __import__('ub_execute.workflow_v2.contracts', fromlist=['digest_json']).digest_json({k: v for k, v in evidence.items() if k != 'evidence_hash'})
        self.assertFalse(_check_evidence(frozen, evidence, frozen_root, candidate_fingerprint(self.workflow, self.root)))


if __name__ == '__main__':
    unittest.main()
