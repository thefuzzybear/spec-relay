import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract
from ub_execute.runtime import Runtime
from ub_execute.tools import call as call_tool, catalog
from ub_execute.workflow_v2 import (candidate_fingerprint, compile_workflow, record_transition,
                                    build_task_packet, run_check, run_python_proof, workflow_status)
from ub_execute.workflow_v2.contracts import canonical_bytes
from ub_execute.workflow_v2.standards import check_standards


REPO = Path(__file__).resolve().parents[1]


class SafeguardsIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.value = add_proof_contract(fixture(self.root), self.root)

    def tearDown(self):
        self.temp.cleanup()

    def test_fresh_proof_retry_keeps_history_and_replaces_the_previous_phase(self):
        workflow = compile_workflow(self.value, self.root)
        state = self.root / '.state/proof-retry.jsonl'
        head = None

        def record(key, event):
            nonlocal head
            head = record_transition(workflow, state, head, key, event)['head']

        candidate = candidate_fingerprint(workflow, self.root)
        record('baseline', {'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'owner'})
        record('red', {'type': 'proof_evidence', 'evidence': run_python_proof(workflow, 'proof-double', 'red', self.root)})
        record('repair', {'type': 'repair', 'candidate_hash': candidate, 'owner_agent_id': 'owner', 'finding_ids': ['wrong-result']})
        (self.root / 'src/one.py').write_text('def double(value):\n    return value * 2\n')
        record('implementation', {'type': 'candidate', 'candidate_hash': candidate_fingerprint(workflow, self.root), 'owner_agent_id': 'owner'})
        for phase in ('green', 'known-good', 'known-bad'):
            record(phase, {'type': 'proof_evidence', 'evidence': run_python_proof(workflow, 'proof-double', phase, self.root)})
        self.assertTrue(workflow_status(workflow, state)['required_gates']['proofs_pass'])
        before = state.read_bytes()
        record('fresh-green', {'type': 'proof_evidence', 'evidence': run_python_proof(workflow, 'proof-double', 'green', self.root)})
        self.assertTrue(state.read_bytes().startswith(before))
        self.assertTrue(workflow_status(workflow, state)['required_gates']['proofs_pass'])

    def test_mcp_catalog_keeps_all_original_entries_and_appends_only_new_tools(self):
        legacy_path = Path(__file__).parent / 'fixtures/workflow_v2_legacy_catalog.json'
        legacy = json.loads(legacy_path.read_text(encoding='utf-8'))
        current = catalog()
        self.assertEqual(current[:len(legacy)], legacy)
        self.assertEqual([tool['name'] for tool in current[len(legacy):]], [
            'workflow_v2_proof_run', 'workflow_v2_proof_check', 'workflow_v2_progress_check',
            'workflow_v2_standards_check', 'workflow_v2_context',
            'workflow_v2_code_index', 'workflow_v2_search_code', 'workflow_v2_get_code_chunk',
            'workflow_v2_prepare', 'workflow_v2_adopt', 'workflow_v2_native_proof_run',
            'workflow_v2_package_compile', 'workflow_v2_parent_status', 'workflow_v2_parent_action',
            'workflow_v2_frozen_status', 'workflow_v2_read_source_span',
            'workflow_v2_native_proof_bound', 'workflow_v2_recovery_authorize',
            'workflow_v2_run_check_streams', 'task_cleanup_enable', 'task_cleanup_status', 'task_cleanup_sweep',
            'workflow_v2_context_prepare', 'workflow_v2_bounded_call', 'workflow_v2_artifact_read',
            'workflow_v2_usage_record', 'workflow_v2_usage_report',
            'workflow_v2_native_amendment_prepare', 'workflow_v2_native_amendment_adopt',
        ])

    def test_mcp_context_endpoint_returns_compiled_packet_and_status(self):
        runtime = Runtime(str(self.root / '.state/mcp.sqlite'))
        result = call_tool(runtime, 'workflow_v2_context', {
            'workflow_input': self.value, 'repository_root': str(self.root), 'task_id': 'A',
            'state_path': str(self.root / '.state/workflow.jsonl'),
        })
        self.assertEqual(result['compiled_workflow']['workflow_id'], 'demo')
        self.assertEqual(result['task_packet']['task']['id'], 'A')
        self.assertIn('required_gates', result['status'])
        self.assertIn('proofs_pass', result['status']['required_gates'])

    def test_optional_profile_absence_preserves_existing_status_gate_shape(self):
        value = fixture(self.root)
        workflow = compile_workflow(value, self.root)
        status = workflow_status(workflow, self.root / '.state/empty.jsonl')
        packet = build_task_packet(workflow, 'A', candidate_fingerprint(workflow, self.root))
        self.assertEqual(set(status['required_gates']), {
            'candidate_current', 'required_checks_pass', 'five_luna_reviews_pass', 'terra_review_pass', 'walkthrough_pass',
        })
        self.assertNotIn('safeguards', status['evidence_freshness'])
        self.assertNotIn('safeguards', packet)

    def test_opt_in_task_packet_delivers_proof_and_standards_contract_before_work(self):
        workflow = compile_workflow(self.value, self.root)
        packet = build_task_packet(workflow, 'A', candidate_fingerprint(workflow, self.root))
        section = packet['safeguards']
        self.assertEqual(section['profile_revision'], self.value['safeguards_profile']['profile_revision'])
        self.assertEqual([item['requirement_id'] for item in section['proof_contracts']], ['R1'])
        self.assertEqual(section['progress_policy']['maximum_candidate_cycles'], 5)
        self.assertEqual(section['required_action'], 'Run and record proof, progress, and standards checks before review.')

    def test_opt_in_profile_adds_proof_standards_and_progress_gates(self):
        workflow = compile_workflow(self.value, self.root)
        state = self.root / '.state/workflow.jsonl'
        candidate = candidate_fingerprint(workflow, self.root)
        head = record_transition(workflow, state, None, 'candidate-1',
                                 {'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'owner'})['head']
        red = run_python_proof(workflow, 'proof-double', 'red', self.root)
        head = record_transition(workflow, state, head, 'proof-red', {'type': 'proof_evidence', 'evidence': red})['head']
        check = run_check(workflow, 'core', self.root)
        head = record_transition(workflow, state, head, 'check-1', {'type': 'check', 'evidence': check})['head']
        standards = check_standards(workflow, 'A', self.root, [check])
        head = record_transition(workflow, state, head, 'standards-1', {'type': 'standards_evidence', 'report': standards})['head']
        common = {'input_fingerprint': 'input-v1', 'runner_id': 'core', 'environment_fingerprint': 'env-v1',
                  'classification': 'implementation', 'test_id': 'T1', 'finding_ids': ['F1']}
        for index in (1, 2):
            outcome = dict(common, candidate_hash=candidate, strategy_fingerprint=f'strategy-{index}', evidence_sha256=f'evidence-{index}')
            head = record_transition(workflow, state, head, f'outcome-{index}',
                                     {'type': 'progress_outcome', 'candidate_hash': candidate, 'outcome': outcome})['head']
        status = workflow_status(workflow, state)
        self.assertEqual({key for key in status['required_gates'] if key.endswith('_pass') or key in {'candidate_current', 'progress_clear'}}, {
            'candidate_current', 'required_checks_pass', 'five_luna_reviews_pass', 'terra_review_pass',
            'walkthrough_pass', 'proofs_pass', 'standards_pass', 'progress_clear',
        })
        self.assertFalse(status['required_gates']['proofs_pass'])
        self.assertFalse(status['required_gates']['standards_pass'])
        self.assertFalse(status['required_gates']['progress_clear'])
        self.assertTrue(any('Two unchanged behavioral failures' in item for item in status['blockers']))

    def test_cli_exposes_and_runs_new_proof_and_guard_commands(self):
        workflow = compile_workflow(self.value, self.root)
        workflow_path = self.root / 'compiled.json'
        workflow_path.write_bytes(canonical_bytes(workflow))
        history_path = self.root / 'history.json'
        history_path.write_bytes(b'[]')
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONPATH=str(REPO / 'src') + os.pathsep + str(REPO / 'tests'))
        help_result = subprocess.run([sys.executable, '-m', 'ub_execute.workflow_v2', '--help'], cwd=REPO, env=env,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(help_result.returncode, 0, help_result.stderr.decode())
        for name in (b'proof-run', b'proof-check', b'progress-check', b'standards-check'):
            self.assertIn(name, help_result.stdout)
        progress = subprocess.run([sys.executable, '-m', 'ub_execute.workflow_v2', 'progress-check',
                                   '--workflow', str(workflow_path), '--history', str(history_path),
                                   '--candidate-cycles', '0', '--repo-root', str(self.root)], cwd=REPO, env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(progress.returncode, 0, progress.stderr.decode())
        self.assertTrue(json.loads(progress.stdout)['clear'])

    def test_cli_runs_and_checks_a_complete_red_green_calibration_set(self):
        workflow = compile_workflow(self.value, self.root)
        workflow_path = self.root / 'compiled.json'
        workflow_path.write_bytes(canonical_bytes(workflow))
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONPATH=str(REPO / 'src') + os.pathsep + str(REPO / 'tests'))
        evidence = []
        def run_phase(phase):
            result = subprocess.run([sys.executable, '-m', 'ub_execute.workflow_v2', 'proof-run',
                                     '--workflow', str(workflow_path), '--contract-id', 'proof-double',
                                     '--phase', phase, '--repo-root', str(self.root)], cwd=REPO, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            evidence.append(json.loads(result.stdout))
        run_phase('red')
        (self.root / 'src/one.py').write_text('def double(value):\n    return value * 2\n', encoding='utf-8')
        for phase in ('green', 'known-good', 'known-bad'):
            run_phase(phase)
        evidence_path = self.root / 'proofs.json'
        evidence_path.write_bytes(canonical_bytes(evidence))
        result = subprocess.run([sys.executable, '-m', 'ub_execute.workflow_v2', 'proof-check',
                                 '--workflow', str(workflow_path), '--evidence', str(evidence_path),
                                 '--repo-root', str(self.root)], cwd=REPO, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertTrue(json.loads(result.stdout)['valid'])


if __name__ == '__main__':
    unittest.main()
