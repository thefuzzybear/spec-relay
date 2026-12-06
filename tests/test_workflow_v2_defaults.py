import tempfile
import unittest
from pathlib import Path

from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract, sha
from ub_execute.workflow_v2 import candidate_fingerprint, compile_workflow, record_transition, workflow_status
from ub_execute.workflow_v2.contracts import canonical_bytes, digest_json
from ub_execute.workflow_v2.defaults import ARTIFACT_SCHEMA, _reference, adopt_workflow, effective_state_workflow, prepare_workflow
from ub_execute.workflow_v2.state import _read


class WorkflowDefaultsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.value = add_proof_contract(fixture(self.root), self.root)
        self.profile = self.value.pop('safeguards_profile')
        self.workflow = compile_workflow(self.value, self.root)
        self.state = self.root / '.state' / 'run.jsonl'
        self.candidate = candidate_fingerprint(self.workflow, self.root)
        record_transition(self.workflow, self.state, None, 'candidate-1', {
            'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': 'owner-1'})

    def tearDown(self):
        self.temp.cleanup()

    def _proposal(self):
        # Bind both supporting artifacts to already fingerprinted task inputs.
        test_path = self.root / 'tests/test_one.py'
        source_hash = sha(test_path.read_bytes())
        profile = self.profile
        contract = profile['proof_contracts'][0]
        contract['fixture'] = {'path': 'tests/test_one.py', 'sha256': source_hash, 'independent_source': 'approved test fixture'}
        contract['oracle'] = {'path': 'tests/test_one.py', 'sha256': source_hash, 'independent_source': 'approved independent oracle'}
        profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
        receipt = {'semantic_state': 'unqualified', 'dense_used': True, 'profile_sha256': 'a' * 64,
                   'generation_sha256': 'b' * 64, 'query_sha256': 'c' * 64, 'result_ids': ['chunk-1'],
                   'scoped_paths': ['src/one.py']}
        artifact = {'schema': ARTIFACT_SCHEMA, 'version': 1, 'base_workflow_hash': self.workflow['workflow_hash'],
                    'task_id': 'A', 'safeguards_profile': profile, 'retrieval_receipt': receipt}
        raw = canonical_bytes(artifact)
        digest = sha(raw)
        target = self.root / '.state/workflow-v2-defaults' / f'{digest}.json'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(0o600)
        return {'path': target.relative_to(self.root).as_posix(), 'sha256': digest}

    def test_adoption_appends_same_journal_and_preserves_base_identity(self):
        ref = self._proposal()
        old_bytes = self.state.read_bytes()
        head = workflow_status(self.workflow, self.state)['head']
        result = adopt_workflow(self.value, self.root, 'A', self.state, proposal_ref=ref,
                                expected_head=head, idempotency_key='adopt-1', owner_agent_id='owner-1')
        rows = _read(self.state, self.workflow['workflow_hash'])
        self.assertEqual(len(rows), 2)
        self.assertEqual(self.state.read_bytes().splitlines()[0] + b'\n', old_bytes)
        self.assertEqual(rows[-1]['event']['type'], 'adopt_defaults')
        self.assertEqual(rows[-1]['workflow_hash'], self.workflow['workflow_hash'])
        self.assertEqual(result['sequence'], 2)
        effective = effective_state_workflow(self.workflow, rows, self.root)
        self.assertEqual(effective['input']['safeguards_profile']['profile_id'], 'test-profile')
        status = workflow_status(self.workflow, self.state)
        self.assertEqual(status['owner_agent_id'], 'owner-1')
        self.assertFalse(status['required_gates']['proofs_pass'])
        self.assertFalse(status['required_gates']['standards_pass'])

    def test_non_owner_and_stale_head_cannot_adopt(self):
        ref = self._proposal()
        head = workflow_status(self.workflow, self.state)['head']
        with self.assertRaises(Exception):
            adopt_workflow(self.value, self.root, 'A', self.state, proposal_ref=ref,
                           expected_head=head, idempotency_key='wrong-owner', owner_agent_id='owner-2')
        with self.assertRaises(Exception):
            adopt_workflow(self.value, self.root, 'A', self.state, proposal_ref=ref,
                           expected_head='0' * 64, idempotency_key='stale-head', owner_agent_id='owner-1')

    def test_tampered_content_addressed_overlay_fails_status(self):
        ref = self._proposal()
        target = self.root / ref['path']
        target.write_bytes(target.read_bytes() + b' ')
        with self.assertRaises(Exception):
            _reference(self.root, ref)

    def test_unadopted_workflow_keeps_legacy_status_shape_and_gates(self):
        status = workflow_status(self.workflow, self.state)
        self.assertNotIn('retrieval_pass', status['required_gates'])
        self.assertNotIn('safeguards', status['evidence_freshness'])

    def test_new_run_can_adopt_before_first_candidate_and_binds_first_owner(self):
        empty_state = self.root / '.state' / 'new-run.jsonl'
        ref = self._proposal()
        adopt_workflow(self.value, str(self.root), 'A', str(empty_state), proposal_ref=ref,
                       expected_head=None, idempotency_key='adopt-before-candidate', owner_agent_id='new-owner')
        status = workflow_status(self.workflow, empty_state)
        self.assertEqual(status['owner_agent_id'], 'new-owner')
        self.assertIsNone(status['recorded_candidate'])
        effective = effective_state_workflow(self.workflow, _read(empty_state, self.workflow['workflow_hash']), self.root)
        candidate = candidate_fingerprint(effective, self.root)
        record_transition(self.workflow, empty_state, status['head'], 'first-candidate',
                          {'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'new-owner'})
        self.assertEqual(workflow_status(self.workflow, empty_state)['owner_agent_id'], 'new-owner')

    def test_setup_reports_missing_defaults_as_blockers(self):
        result = prepare_workflow(self.value, str(self.root), 'A', str(self.state), profile_path=None)
        self.assertEqual(result['status'], 'blocked')
        self.assertIsNone(result['proposal_ref'])
        blocker_ids = {item['id'] for item in result['blocking_needs']}
        self.assertIn('safeguards_profile', blocker_ids)
        self.assertIn('embedding_profile', blocker_ids)

    def test_context_refresh_keeps_profile_and_does_not_create_a_candidate_or_repair(self):
        ref = self._proposal()
        head = workflow_status(self.workflow, self.state)['head']
        adopt_workflow(self.value, str(self.root), 'A', str(self.state), proposal_ref=ref,
                       expected_head=head, idempotency_key='adopt-1', owner_agent_id='owner-1')
        rows_before = _read(self.state, self.workflow['workflow_hash'])
        overlay = _reference(self.root, ref)
        overlay['retrieval_receipt']['generation_sha256'] = 'd' * 64
        overlay['retrieval_receipt']['result_ids'] = ['chunk-next']
        raw = canonical_bytes(overlay)
        digest = sha(raw)
        target = self.root / '.state/workflow-v2-defaults' / f'{digest}.json'
        target.write_bytes(raw)
        target.chmod(0o600)
        status = workflow_status(self.workflow, self.state)
        refreshed = adopt_workflow(self.value, str(self.root), 'A', str(self.state),
                                   proposal_ref={'path': target.relative_to(self.root).as_posix(), 'sha256': digest},
                                   expected_head=status['head'], idempotency_key='refresh-1', owner_agent_id='owner-1')
        rows_after = _read(self.state, self.workflow['workflow_hash'])
        self.assertEqual(refreshed['event']['type'], 'refresh_context')
        self.assertEqual(sum(row['event'].get('type') == 'candidate' for row in rows_before),
                         sum(row['event'].get('type') == 'candidate' for row in rows_after))
        self.assertEqual(sum(row['event'].get('type') == 'repair' for row in rows_before),
                         sum(row['event'].get('type') == 'repair' for row in rows_after))
        effective = effective_state_workflow(self.workflow, rows_after, self.root)
        self.assertEqual(effective['input']['safeguards_profile'], self.profile)



if __name__ == '__main__':
    unittest.main()
