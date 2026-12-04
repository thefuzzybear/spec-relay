import json
import tempfile
import unittest
from pathlib import Path

from ub_execute.workflow_v2.contracts import WorkflowError, digest_json, sha256
from ub_execute.workflow_v2.progress import evaluate_progress, outcome_fingerprint


class ProgressGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.workflow = {
            'input': {
                'safeguards_profile': {'progress': {'repeat_limit': 2, 'maximum_candidate_cycles': 5}},
                'routing': {'luna_review_roles': ['intent_requirements', 'components_workflows']},
                'tests': [{'id': 'T1'}, {'id': 'T2'}],
            },
        }

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def outcome(**overrides):
        value = {
            'input_fingerprint': 'stable-contract', 'candidate_hash': 'candidate-a',
            'runner_id': 'pytest', 'environment_fingerprint': 'python-3.11',
            'classification': 'implementation', 'test_id': 'T1', 'finding_ids': ['F1'],
            'strategy_fingerprint': 'strategy-a', 'evidence_sha256': 'evidence-a',
        }
        value.update(overrides)
        return value

    def event(self, **overrides):
        outcome = self.outcome(**overrides)
        return {'type': 'progress_outcome', 'candidate_hash': outcome['candidate_hash'], 'outcome': outcome}

    def test_comments_candidate_and_strategy_changes_do_not_hide_repeated_behavior(self):
        events = [self.event(), self.event(candidate_hash='candidate-b', strategy_fingerprint='renamed', evidence_sha256='evidence-b')]
        result = evaluate_progress(self.workflow, events, 2, self.root)
        self.assertFalse(result['clear'])
        self.assertIsNotNone(result['repeated_outcome_fingerprint'])
        self.assertIn('diagnosis', result['blockers'][0])

    def test_changed_contract_or_discriminating_failure_does_not_match_repeat(self):
        contract_change = [self.event(), self.event(input_fingerprint='approved-contract-v2')]
        self.assertTrue(evaluate_progress(self.workflow, contract_change, 2, self.root)['clear'])
        different_failure = [self.event(), self.event(finding_ids=['F2'])]
        self.assertTrue(evaluate_progress(self.workflow, different_failure, 2, self.root)['clear'])

    def test_candidate_cycle_ceiling_blocks_without_resetting_history(self):
        events = [self.event()]
        result = evaluate_progress(self.workflow, events, 6, self.root)
        self.assertFalse(result['clear'])
        self.assertEqual(result['candidate_cycles'], 6)
        self.assertIn('limit is exhausted', result['blockers'][0])

    def test_independent_diagnosis_and_changed_strategy_unlock_next_attempt(self):
        outcome = self.outcome()
        fingerprint = outcome_fingerprint(outcome)
        diagnosis = {
            'schema': 'workflow-v2-progress-diagnosis', 'version': 1,
            'outcome_fingerprint': fingerprint, 'candidate_hash': 'candidate-b',
            'agent_id': 'independent-reviewer', 'role': 'intent_requirements',
            'classification': 'implementation', 'finding_ids': ['F1'], 'decision': 'change_strategy',
        }
        path = self.root / '.state/diagnosis.json'
        path.parent.mkdir()
        raw = json.dumps(diagnosis, sort_keys=True, separators=(',', ':')).encode()
        path.write_bytes(raw)
        events = [
            {'type': 'candidate', 'owner_agent_id': 'owner'},
            self.event(),
            self.event(candidate_hash='candidate-b', strategy_fingerprint='strategy-b', evidence_sha256='evidence-b'),
            {'type': 'progress_recovery', 'candidate_hash': 'candidate-b', 'outcome_fingerprint': fingerprint,
             'diagnosis_ref': {'path': '.state/diagnosis.json', 'sha256': sha256(raw)},
             'strategy_fingerprint': 'strategy-b', 'discriminating_test_id': 'T2'},
        ]
        result = evaluate_progress(self.workflow, events, 2, self.root)
        self.assertTrue(result['clear'])
        self.assertTrue(result['recovery_ready'])

    def test_old_recovery_is_consumed_and_cannot_unlock_a_later_repeat(self):
        outcome = self.outcome()
        fingerprint = outcome_fingerprint(outcome)
        diagnosis = {
            'schema': 'workflow-v2-progress-diagnosis', 'version': 1,
            'outcome_fingerprint': fingerprint, 'candidate_hash': 'candidate-b',
            'agent_id': 'independent-reviewer', 'role': 'intent_requirements',
            'classification': 'implementation', 'finding_ids': ['F1'], 'decision': 'change_strategy',
        }
        path = self.root / '.state/diagnosis.json'
        path.parent.mkdir()
        raw = json.dumps(diagnosis, sort_keys=True, separators=(',', ':')).encode()
        path.write_bytes(raw)
        history = [
            {'type': 'candidate', 'owner_agent_id': 'owner'},
            {'type': 'progress_outcome', 'candidate_hash': 'candidate-a', 'outcome': self.outcome()},
            {'type': 'progress_outcome', 'candidate_hash': 'candidate-b',
             'outcome': self.outcome(candidate_hash='candidate-b', evidence_sha256='evidence-b')},
            {'type': 'progress_recovery', 'candidate_hash': 'candidate-b', 'outcome_fingerprint': fingerprint,
             'diagnosis_ref': {'path': '.state/diagnosis.json', 'sha256': sha256(raw)},
             'strategy_fingerprint': 'strategy-b', 'discriminating_test_id': 'T2'},
            {'type': 'candidate', 'owner_agent_id': 'owner'},
            {'type': 'progress_outcome', 'candidate_hash': 'candidate-c',
             'outcome': self.outcome(candidate_hash='candidate-c', strategy_fingerprint='strategy-b', evidence_sha256='evidence-c')},
            {'type': 'candidate', 'owner_agent_id': 'owner'},
            {'type': 'progress_outcome', 'candidate_hash': 'candidate-d',
             'outcome': self.outcome(candidate_hash='candidate-d', strategy_fingerprint='strategy-c', evidence_sha256='evidence-d')},
        ]
        result = evaluate_progress(self.workflow, history, 4, self.root)
        self.assertFalse(result['clear'])
        self.assertFalse(result['recovery_ready'])
        self.assertTrue(result['repeated_outcome_fingerprint'])

    def test_malformed_outcome_is_a_workflow_error(self):
        with self.assertRaises(WorkflowError):
            outcome_fingerprint({'candidate_hash': 'arbitrary'})


if __name__ == '__main__':
    unittest.main()
