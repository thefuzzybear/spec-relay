import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import (WorkflowError, authorize_recovery, canonical_bytes,
                                    candidate_fingerprint, compile_workflow, record_transition,
                                    sha256, workflow_status)
from ub_execute.workflow_v2.state import _load_recovery_ref


class BoundedRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        value = fixture(self.root)
        for task in value['tasks']:
            task['retry_limit'] = 2
        self.workflow = compile_workflow(value, self.root)
        self.state = self.root / 'state.jsonl'
        self.candidate = candidate_fingerprint(self.workflow, self.root)
        self.add_transition({'type': 'candidate', 'candidate_hash': self.candidate,
                             'owner_agent_id': 'owner'}, 'candidate-1')

    def tearDown(self):
        self.temp.cleanup()

    def add_transition(self, event, key):
        return record_transition(self.workflow, self.state, workflow_status(self.workflow, self.state)['head'], key, event)

    def save(self, area, value):
        raw = canonical_bytes(value)
        digest = sha256(raw)
        directory = self.root / '.state' / area
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = directory / f'{digest}.json'
        path.write_bytes(raw)
        path.chmod(0o600)
        return {'path': path.relative_to(self.root).as_posix(), 'sha256': digest}

    def reports(self, candidate, prefix):
        values = []
        for index, role in enumerate(('components_workflows', 'implementation_resilience')):
            values.append(self.save('diagnoses', {'schema': 'workflow-v2-review-report', 'version': 1,
                'candidate_hash': candidate, 'role': role, 'agent_id': f'{prefix}-{index}', 'passed': False,
                'requested_model': 'gpt-6-luna', 'reported_model': None, 'report_source': 'agent',
                'cost': 'unknown', 'finding_ids': [f'{prefix}-F{index}']}))
        return values

    def test_version_two_adds_only_one_repair_and_replays_exactly(self):
        for index in range(min(task['retry_limit'] for task in self.workflow['input']['tasks'])):
            self.add_transition({'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': [f'base-{index}'],
                                 'candidate_hash': self.candidate}, f'base-{index}')
        policy = self.save('policies', {'schema': 'workflow-v2-user-budget-policy', 'version': 1,
            'implementation_authorization': 'User approved implementation within the bounded budget.',
            'maximum_candidate_cycles': 5, 'source_kind': 'user_conversation',
            'source_text': 'Three initial cycles plus two bounded recovery cycles.'})
        first = self.save('authorizations', {'schema': 'workflow-v2-recovery-authorization', 'version': 1,
            'decision': 'approved', 'authority': 'orchestrator_with_user_preapproved_budget',
            'workflow_hash': self.workflow['workflow_hash'], 'owner_agent_id': 'owner',
            'orchestrator_id': '/root', 'diagnosed_candidate_hash': self.candidate,
            'prior_repair_limit': min(task['retry_limit'] for task in self.workflow['input']['tasks']),
            'approved_repair_limit': min(task['retry_limit'] for task in self.workflow['input']['tasks']) + 1,
            'maximum_candidate_cycles': 5, 'observed_at_unix_ns': 1796343612757886000,
            'policy_ref': policy, 'diagnosis_refs': self.reports(self.candidate, 'first')})
        self.add_transition({'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': ['first-recovery'],
                             'candidate_hash': self.candidate, 'recovery_authorization_ref': first}, 'first-recovery')
        (self.root / 'src' / 'one.py').write_text('runtime-bound candidate update\n')
        current_candidate = candidate_fingerprint(self.workflow, self.root)
        request = {'expected_head': workflow_status(self.workflow, self.state)['head'],
                   'idempotency_key': 'second-recovery', 'owner_agent_id': 'owner',
                   'orchestrator_id': '/root', 'policy_ref': policy,
                   'diagnosis_refs': self.reports(current_candidate, 'second'), 'finding_ids': ['second-recovery']}
        state_before = self.state.read_bytes()
        artifact_dir = self.root / '.state' / 'workflow-v2-defaults'
        artifact_dir.symlink_to(self.root / 'outside', target_is_directory=True)
        with self.assertRaises(WorkflowError):
            authorize_recovery(self.workflow, self.state, **request)
        self.assertEqual(self.state.read_bytes(), state_before)
        artifact_dir.unlink()
        for change in ({'owner_agent_id': 'another-owner'}, {'orchestrator_id': 'owner'},
                       {'policy_ref': {}}, {'finding_ids': []}, {'diagnosis_refs': []}):
            with self.subTest(change=change), self.assertRaises(WorkflowError):
                authorize_recovery(self.workflow, self.state, **dict(request, **change))
            self.assertEqual(self.state.read_bytes(), state_before)
        with patch('ub_execute.workflow_v2.recovery._publish_private_artifact', side_effect=OSError('interrupted')):
            with self.assertRaises(OSError):
                authorize_recovery(self.workflow, self.state, **request)
        self.assertEqual(self.state.read_bytes(), state_before)
        result = authorize_recovery(self.workflow, self.state, **request)
        replay = authorize_recovery(self.workflow, self.state, **request)
        self.assertEqual(result, replay)
        self.assertEqual(result['approved_repair_limit'], 4)
        self.assertEqual(len([line for line in self.state.read_text().splitlines() if '"type":"repair"' in line]), 4)
        auth = _load_recovery_ref(self.root.resolve(), result['authorization_ref'], 'Recovery authorization')
        self.assertEqual(auth['version'], 2)
        self.assertEqual(auth['prior_authorization_ref'], first)
        self.assertEqual(auth['diagnosed_candidate_hash'], current_candidate)
        self.assertEqual(auth['recorded_candidate_hash'], self.candidate)
        next_candidate = candidate_fingerprint(self.workflow, self.root)
        record_transition(self.workflow, self.state, workflow_status(self.workflow, self.state)['head'],
                          'later-candidate', {'type': 'candidate', 'candidate_hash': next_candidate,
                                              'owner_agent_id': 'owner'})
        self.assertEqual(authorize_recovery(self.workflow, self.state, **request), result)
        another_request = dict(request, expected_head=workflow_status(self.workflow, self.state)['head'],
                               idempotency_key='third-recovery-is-forbidden')
        before_rejected_recovery = self.state.read_bytes()
        with self.assertRaises(WorkflowError):
            authorize_recovery(self.workflow, self.state, **another_request)
        self.assertEqual(self.state.read_bytes(), before_rejected_recovery)
        changed = dict(request, finding_ids=['changed'])
        with self.assertRaises(WorkflowError):
            authorize_recovery(self.workflow, self.state, **changed)

    def test_second_recovery_rejects_stale_head_and_bad_prior_count(self):
        with self.assertRaises(WorkflowError):
            authorize_recovery(self.workflow, self.state, expected_head='0' * 64,
                idempotency_key='stale', owner_agent_id='owner', orchestrator_id='/root',
                policy_ref={}, diagnosis_refs=[], finding_ids=['F'])

    def test_version_two_rejects_diagnosis_after_workspace_change(self):
        base_limit = min(task['retry_limit'] for task in self.workflow['input']['tasks'])
        for index in range(base_limit):
            self.add_transition({'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': [f'base-{index}'],
                                 'candidate_hash': self.candidate}, f'stale-base-{index}')
        policy = self.save('policies', {'schema': 'workflow-v2-user-budget-policy', 'version': 1,
            'implementation_authorization': 'User approved implementation within the bounded budget.',
            'maximum_candidate_cycles': 5, 'source_kind': 'user_conversation', 'source_text': 'Two bounded recovery cycles.'})
        first = self.save('authorizations', {'schema': 'workflow-v2-recovery-authorization', 'version': 1,
            'decision': 'approved', 'authority': 'orchestrator_with_user_preapproved_budget',
            'workflow_hash': self.workflow['workflow_hash'], 'owner_agent_id': 'owner', 'orchestrator_id': '/root',
            'diagnosed_candidate_hash': self.candidate, 'prior_repair_limit': base_limit,
            'approved_repair_limit': base_limit + 1, 'maximum_candidate_cycles': 5,
            'observed_at_unix_ns': 1796343612757886000, 'policy_ref': policy,
            'diagnosis_refs': self.reports(self.candidate, 'stale-first')})
        self.add_transition({'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': ['first-recovery'],
                             'candidate_hash': self.candidate, 'recovery_authorization_ref': first}, 'stale-first-recovery')
        stale_diagnoses = self.reports(self.candidate, 'stale-second')
        (self.root / 'src' / 'one.py').write_text('changed after diagnosis\n')
        with self.assertRaises(WorkflowError):
            authorize_recovery(self.workflow, self.state,
                expected_head=workflow_status(self.workflow, self.state)['head'], idempotency_key='stale-diagnosis',
                owner_agent_id='owner', orchestrator_id='/root', policy_ref=policy,
                diagnosis_refs=stale_diagnoses, finding_ids=['F-stale'])

    def test_cli_routes_recovery_request_and_rejects_extra_fields(self):
        from ub_execute.workflow_v2.__main__ import main
        workflow_path = self.root / 'workflow.json'
        request_path = self.root / 'request.json'
        workflow_path.write_bytes(canonical_bytes(self.workflow))
        request = {'expected_head': workflow_status(self.workflow, self.state)['head'],
                   'idempotency_key': 'cli-key', 'owner_agent_id': 'owner', 'orchestrator_id': '/root',
                   'policy_ref': {}, 'diagnosis_refs': [], 'finding_ids': ['F']}
        request_path.write_bytes(canonical_bytes(request))
        with patch('ub_execute.workflow_v2.recovery.authorize_recovery', return_value={'ok': True}) as authorize:
            self.assertEqual(main(['recovery-authorize', '--workflow', str(workflow_path),
                                   '--state', str(self.state), '--request', str(request_path)]), 0)
            self.assertEqual(authorize.call_args.args[0], self.workflow)
        request['extra'] = True
        request_path.write_bytes(canonical_bytes(request))
        with patch('ub_execute.workflow_v2.recovery.authorize_recovery') as authorize:
            self.assertEqual(main(['recovery-authorize', '--workflow', str(workflow_path),
                                   '--state', str(self.state), '--request', str(request_path)]), 2)
            authorize.assert_not_called()


if __name__ == '__main__':
    unittest.main()
