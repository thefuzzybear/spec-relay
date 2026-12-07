"""Verify package and policy approval without inventing human consent."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from ub_execute.workflow_v2.approval_envelope import (build_approval_subject,
    verify_approval_envelope, verify_host_authority_receipt)
from ub_execute.workflow_v2.contracts import WorkflowError, digest_json


class ApprovalEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.artifacts = {'spec.json': b'{"requirements":[]}', 'tasks.json': b'{"tasks":[]}',
                          'context.json': b'context', 'context_manifest.json': b'manifest',
                          'traceability_matrix.json': b'trace', 'spec-relay-v2/handoff.json': b'handoff'}
        self.policy = {'max_calls': 7, 'spend_microusd': 50000, 'write_paths': ['src/a.py']}
        self.graph = {'tasks': [{'id': 'A', 'depends_on': [], 'scope': ['src/a.py']}]}
        self.projections = {'A': {'runner': 'unittest', 'oracle_sha256': 'e' * 64}}
        self.baseline = {'repository': '/fixture/project', 'git_sha': 'a' * 40, 'dirty': {}}
        self.subject = build_approval_subject(self.artifacts, self.policy, self.graph, self.projections, self.baseline)
        self.envelope = {'schema': 'bog-forge-approval-envelope', 'version': 1,
                         'decision': 'approved', 'subject_sha256': digest_json(self.subject),
                         'authority_ref': 'receipt:known'}
        self.calls = []

    def verify(self, envelope=None, verifier=None, **changes):
        values = dict(artifacts=self.artifacts, policy=self.policy, graph=self.graph,
                      projections=self.projections, baseline=self.baseline)
        values.update(changes)
        def trusted(ref, subject_digest, envelope_digest):
            self.calls.append((ref, subject_digest, envelope_digest))
            return ref == 'receipt:known' and subject_digest == digest_json(self.subject)
        return verify_approval_envelope(envelope or self.envelope, authority_verifier=verifier or trusted, **values)

    def test_matching_subject_requires_host_authority_and_remains_cooperative(self):
        result = self.verify()
        self.assertEqual(result['status'], 'binding_verified')
        self.assertEqual(result['subject_sha256'], digest_json(self.subject))
        self.assertEqual(len(self.calls), 1)
        self.assertFalse(result['execution_ready'])

    def test_policy_graph_projections_baseline_and_all_artifacts_bind(self):
        for key in ['policy', 'graph', 'projections', 'baseline', 'artifacts']:
            with self.subTest(key=key):
                mutated = deepcopy(getattr(self, key))
                mutated['extra'] = b'changed' if key == 'artifacts' else 'changed'
                with self.assertRaises(WorkflowError):
                    self.verify(**{key: mutated})

    def test_missing_or_untrusted_authority_fails_closed(self):
        with self.assertRaises(WorkflowError):
            self.verify(verifier=lambda *args: False)
        with self.assertRaises(WorkflowError):
            self.verify(verifier=lambda *args: 1)
        for changes in ({'decision': 'pending'}, {'authority_ref': ''}, {'version': True}, {'unexpected': 'x'}):
            with self.subTest(changes=changes), self.assertRaises(WorkflowError):
                self.verify({**self.envelope, **changes})

    def test_missing_required_artifacts_bad_paths_and_shapes_are_rejected(self):
        for bad in ({}, {'spec.json': b'only'}, {**self.artifacts, '../escape': b'x'},
                    {**self.artifacts, 'secret': 'not bytes'}):
            with self.subTest(bad=bad), self.assertRaises(WorkflowError):
                self.verify(artifacts=bad)
        with self.assertRaises(WorkflowError):
            self.verify(policy=[])

    def test_verifier_mutation_is_detected(self):
        def mutate(*args):
            self.policy['max_calls'] = 100
            return True
        with self.assertRaises(WorkflowError):
            self.verify(verifier=mutate)

    def test_verifier_receives_exact_envelope_digest_and_cannot_change_it(self):
        expected = digest_json(self.envelope)
        self.verify()
        self.assertEqual(self.calls[0][2], expected)
        def mutate(*args):
            self.envelope['authority_ref'] = 'receipt:other'
            return True
        with self.assertRaises(WorkflowError):
            self.verify(verifier=mutate)

    def test_subject_is_independent_of_dictionary_order(self):
        reversed_artifacts = dict(reversed(list(self.artifacts.items())))
        reversed_policy = dict(reversed(list(self.policy.items())))
        result = self.verify(artifacts=reversed_artifacts, policy=reversed_policy)
        self.assertEqual(result['subject_sha256'], digest_json(self.subject))

    def test_refusal_of_partial_and_noncanonical_contracts(self):
        with self.assertRaises(WorkflowError):
            self.verify(graph={'tasks': float('nan')})
        with self.assertRaises(WorkflowError):
            self.verify(projections={})
        with self.assertRaises(WorkflowError):
            self.verify(artifacts={**self.artifacts, 'spec-relay-v2/../spec.json': b'x'})

    def test_cyclic_and_overdeep_contracts_fail_as_workflow_errors(self):
        cycle = {}
        cycle['self'] = cycle
        with self.assertRaises(WorkflowError):
            self.verify(policy=cycle)
        deep = {'leaf': 'value'}
        for _ in range(70):
            deep = {'nested': deep}
        with self.assertRaises(WorkflowError):
            self.verify(graph=deep)

    def test_contract_byte_and_node_budgets_are_enforced(self):
        with patch('ub_execute.workflow_v2.approval_envelope._MAX_CONTRACT_BYTES', 100):
            with self.assertRaises(WorkflowError):
                self.verify(policy={'text': 'x' * 101})
        with patch('ub_execute.workflow_v2.approval_envelope._MAX_CONTRACT_NODES', 4):
            with self.assertRaises(WorkflowError):
                self.verify(graph={'items': [1, 2, 3, 4]})

    def test_shared_acyclic_values_are_allowed(self):
        shared = {'key': 'value'}
        subject = build_approval_subject(self.artifacts, {'first': shared, 'second': shared},
                                         self.graph, self.projections, self.baseline)
        self.assertTrue(subject['policy_sha256'])

    def test_host_receipt_binds_all_three_current_digests(self):
        receipt = {'schema': 'bog-forge-host-authority-receipt-v1', 'authority': 'user',
                   'basis': 'current_request', 'source_locator': 'current user request',
                   'approved_package_sha256': 'a' * 64, 'approved_policy_sha256': 'b' * 64,
                   'approved_baseline_sha256': 'c' * 64}
        expected = {'package_sha256': 'a' * 64, 'policy_sha256': 'b' * 64,
                    'baseline_sha256': 'c' * 64}
        self.assertTrue(verify_host_authority_receipt(receipt, **expected))
        for field in ('approved_package_sha256', 'approved_policy_sha256', 'approved_baseline_sha256'):
            altered = dict(receipt, **{field: '0' * 64})
            self.assertFalse(verify_host_authority_receipt(altered, **expected))
        self.assertFalse(verify_host_authority_receipt({**receipt, 'authority': None}, **expected))
        self.assertFalse(verify_host_authority_receipt({**receipt, 'extra': True}, **expected))


if __name__ == '__main__':
    unittest.main()
