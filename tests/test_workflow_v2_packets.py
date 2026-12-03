import tempfile
import unittest
from pathlib import Path

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import WorkflowError, build_repair_packet, build_task_packet, candidate_fingerprint, compile_workflow, record_transition


class PacketTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.workflow = compile_workflow(fixture(self.root), self.root)
        self.state = self.root / 'state.jsonl'
        self.candidate = candidate_fingerprint(self.workflow, self.root)
        record_transition(self.workflow, self.state, None, 'candidate', {'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': 'owner-1'})

    def tearDown(self):
        self.temp.cleanup()

    def test_task_packet_is_deterministic_and_keeps_mandatory_context(self):
        candidate = candidate_fingerprint(self.workflow, self.root)
        first = build_task_packet(self.workflow, 'A', candidate)
        second = build_task_packet(self.workflow, 'A', candidate)
        self.assertEqual(first['packet_hash'], second['packet_hash'])
        self.assertEqual(first['context'][0]['content'], 'mandatory context\n')
        self.assertEqual(first['scope'], ['src/one.py', 'tests/test_one.py'])
        self.assertTrue(first['checks'])

    def test_stale_evidence_is_a_blocker(self):
        packet = build_task_packet(self.workflow, 'A', candidate_fingerprint(self.workflow, self.root), evidence=[{'status': 'passed', 'candidate_hash': 'old'}])
        self.assertTrue(packet['blockers'])

    def test_repair_packet_rejects_empty_findings_for_a_valid_owner(self):
        with self.assertRaises(WorkflowError):
            build_repair_packet(self.workflow, 'A', self.candidate, self.state, [])

    def test_repair_packet_requires_requirement_and_test_links_per_finding(self):
        finding = {'id': 'F1', 'severity': 'high', 'summary': 'Fix it.', 'reproducer': 'Run the test.',
                   'expected_behavior': 'The test passes.', 'requirement_ids': [], 'test_ids': ['T1'],
                   'evidence_ref': 'private://report/1', 'prior_failed_approaches': [], 'decision_refs': []}
        with self.assertRaises(WorkflowError):
            build_repair_packet(self.workflow, 'A', self.candidate, self.state, [finding])
        finding['requirement_ids'] = ['R1']
        finding['test_ids'] = []
        with self.assertRaises(WorkflowError):
            build_repair_packet(self.workflow, 'A', self.candidate, self.state, [finding])

    def test_repair_packet_routes_same_owner_and_references_findings(self):
        packet = build_repair_packet(self.workflow, 'A', self.candidate, self.state, [
            {'id': 'F1', 'severity': 'high', 'summary': 'Fix behavior.', 'reproducer': 'Run test.', 'expected_behavior': 'Pass.', 'requirement_ids': ['R1'], 'test_ids': ['T1'], 'evidence_ref': 'private://log/1', 'prior_failed_approaches': [], 'decision_refs': []}
        ])
        self.assertEqual(packet['owner_agent_id'], 'owner-1')
        self.assertEqual(packet['findings'][0]['id'], 'F1')
        self.assertEqual(packet['findings'][0]['evidence_ref'], 'private://log/1')
        with self.assertRaises(WorkflowError):
            build_repair_packet(self.workflow, 'A', self.candidate, self.root / 'empty-state.jsonl', [])


if __name__ == '__main__':
    unittest.main()
