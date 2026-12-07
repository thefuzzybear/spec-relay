"""V2 child status bindings for the unexposed parent primitive."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import candidate_fingerprint, compile_workflow, record_transition
from ub_execute.workflow_v2.contracts import WorkflowError, canonical_bytes, sha256
from ub_execute.workflow_v2.parent_status_verifier import CurrentV2StatusVerifier


class CurrentV2StatusVerifierTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.workflow = compile_workflow(fixture(self.root), self.root)
        self.journal = self.root / 'state.jsonl'
        candidate = candidate_fingerprint(self.workflow, self.root)
        record_transition(self.workflow, self.journal, None, 'candidate',
                          {'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'owner'})
        self.candidate = candidate

    def binding(self):
        # The real compiled fixture has no safeguards; it is ineligible for parent acceptance.
        value = deepcopy(self.workflow)
        value['input']['safeguards_profile'] = {'fixture': True}
        return value

    def evidence(self, workflow):
        return {'workflow_hash': workflow['workflow_hash'], 'head': 'head', 'candidate': self.candidate,
                'compiled_sha256': sha256(canonical_bytes(workflow))}

    def test_real_legacy_workflow_cannot_be_accepted(self):
        verifier = CurrentV2StatusVerifier({'child': {'workflow': self.workflow, 'workflow_id': self.workflow['workflow_id'], 'journal': str(self.journal)}})
        self.assertFalse(verifier('A', 'owner', 'child', self.evidence(self.workflow)))

    def test_real_complete_legacy_child_still_lacks_required_adoption_gates(self):
        from test_workflow_v2_state import StateTests
        case = StateTests(methodName='test_requires_five_distinct_luna_reviews_before_terra_and_same_owner_repair')
        case.setUp()
        try:
            case.test_requires_five_distinct_luna_reviews_before_terra_and_same_owner_repair()
            from ub_execute.workflow_v2 import workflow_status
            status = workflow_status(case.workflow, case.state)
            self.assertTrue(status['complete'])
            verifier = CurrentV2StatusVerifier({'legacy': {'workflow': case.workflow, 'workflow_id': case.workflow['workflow_id'], 'journal': str(case.state)}})
            evidence = {'workflow_hash': case.workflow['workflow_hash'], 'head': status['head'],
                        'candidate': status['candidate'], 'compiled_sha256': sha256(canonical_bytes(case.workflow))}
            self.assertFalse(verifier('A', 'owner', 'legacy', evidence))
        finally:
            case.tearDown()

    def test_malformed_host_bindings_fail_closed(self):
        for changes in ({'workflow_id': 'other'}, {'journal': None}, {'journal': 'relative'}, {'journal': '\x00'}):
            binding = {'workflow': self.workflow, 'workflow_id': self.workflow['workflow_id'], 'journal': str(self.journal)}
            binding.update(changes)
            with self.subTest(changes=changes), self.assertRaises(WorkflowError):
                CurrentV2StatusVerifier({'child': binding})
        bad = deepcopy(self.workflow)
        bad['input']['tasks'] = [None]
        with self.assertRaises(WorkflowError):
            CurrentV2StatusVerifier({'child': {'workflow': bad, 'workflow_id': bad['workflow_id'], 'journal': str(self.journal)}})

    def test_real_incomplete_workflow_cannot_be_accepted(self):
        # V2 validates compiled content, so adding a forged profile makes this fail closed.
        workflow = self.binding()
        verifier = CurrentV2StatusVerifier({'child': {'workflow': workflow, 'workflow_id': workflow['workflow_id'], 'journal': str(self.journal)}})
        self.assertFalse(verifier('A', 'owner', 'child', self.evidence(workflow)))

    def test_status_binding_requires_every_fresh_gate_and_exact_identity(self):
        workflow = self.binding()
        verifier = CurrentV2StatusVerifier({'child': {'workflow': workflow, 'workflow_id': workflow['workflow_id'], 'journal': str(self.journal)}})
        evidence = self.evidence(workflow)
        gates = {name: True for name in ('candidate_current', 'required_checks_pass', 'five_luna_reviews_pass',
                 'terra_review_pass', 'walkthrough_pass', 'proofs_pass', 'standards_pass', 'progress_clear', 'retrieval_pass')}
        status = {'schema': 'workflow-v2-status', 'version': 1, 'complete': True, 'blockers': [],
                  'head': 'head', 'workflow_id': workflow['workflow_id'], 'candidate': self.candidate, 'recorded_candidate': self.candidate,
                  'owner_agent_id': 'owner', 'required_gates': gates}
        with patch('ub_execute.workflow_v2.parent_status_verifier.workflow_status', return_value=status):
            self.assertTrue(verifier('A', 'owner', 'child', evidence))
            self.assertFalse(verifier('A', 'owner', 'other', evidence))
            self.assertFalse(verifier('A', 'owner', 'child', {**evidence, 'head': 'stale'}))
            self.assertFalse(verifier('A', 'other', 'child', evidence))
            with patch('ub_execute.workflow_v2.parent_status_verifier.workflow_status', return_value={**status, 'workflow_id': 'other'}):
                self.assertFalse(verifier('A', 'owner', 'child', evidence))
            for name in gates:
                bad = deepcopy(status)
                bad['required_gates'].pop(name)
                with patch('ub_execute.workflow_v2.parent_status_verifier.workflow_status', return_value=bad):
                    self.assertFalse(verifier('A', 'owner', 'child', evidence), name)
        with patch('ub_execute.workflow_v2.parent_status_verifier.workflow_status', side_effect=[status, {**status, 'head': 'changed'}]):
            self.assertFalse(verifier('A', 'owner', 'child', evidence))


if __name__ == '__main__':
    unittest.main()
