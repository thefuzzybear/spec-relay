import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import (WorkflowError, candidate_fingerprint, canonical_bytes,
                                   compile_workflow, record_transition, run_check, workflow_status)
from ub_execute.workflow_v2.checks import _candidate_payload
from ub_execute.workflow_v2.contracts import sha256


class RuntimeRebindTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        value = fixture(self.root)
        value['checks'][0]['argv'] = ['python3', '-c', 'print("Ran 1 test in 0.001s\\n\\nOK")']
        self.workflow = compile_workflow(value, self.root)
        self.state = self.root / 'journal.jsonl'
        self.runtime = {'workflow_v2': 'a' * 64, 'quality_policy': 'b' * 64}
        self.patch = patch('ub_execute.workflow_v2.checks._runtime_digest', side_effect=lambda root: dict(self.runtime))
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.addCleanup(self.temp.cleanup)
        self.previous = candidate_fingerprint(self.workflow, self.root)
        record_transition(self.workflow, self.state, None, 'candidate',
                          {'type': 'candidate', 'candidate_hash': self.previous, 'owner_agent_id': 'owner'})
        evidence = run_check(self.workflow, 'core', self.root, self.root / 'logs')
        self.append({'type': 'check', 'evidence': evidence}, 'old-check')
        self.old_runtime = dict(self.runtime)
        self.runtime['workflow_v2'] = 'c' * 64

    def append(self, event, key):
        return record_transition(self.workflow, self.state, workflow_status(self.workflow, self.state)['head'], key, event)

    def event(self, *, reviewer='independent'):
        current = _candidate_payload(self.workflow, self.root)
        event = {'type': 'runtime_rebind', 'version': 1, 'owner_agent_id': 'owner',
                 'previous_candidate_hash': self.previous,
                 'candidate_hash': candidate_fingerprint(self.workflow, self.root),
                 'previous_runtime': self.old_runtime, 'current_runtime': current['runtime']}
        report = {key: value for key, value in event.items() if key != 'type'}
        report.update(schema='workflow-v2-runtime-rebind-review', approved=True,
                      reviewer_agent_id=reviewer, finding_ids=['checker-streams'])
        path = self.root / 'review.json'
        raw = canonical_bytes(report)
        path.write_bytes(raw)
        path.chmod(0o600)
        return dict(event, review_ref={'path': 'review.json', 'sha256': sha256(raw)})

    def test_rebind_keeps_owner_and_cycles_but_invalidates_old_evidence(self):
        event = self.event()
        ack = self.append(event, 'upgrade')
        status = workflow_status(self.workflow, self.state)
        self.assertTrue(status['evidence_freshness']['candidate_current'])
        self.assertEqual(status['owner_agent_id'], 'owner')
        self.assertFalse(status['required_gates']['required_checks_pass'])
        import json
        rows = [json.loads(line) for line in self.state.read_text().splitlines()]
        self.assertEqual(sum(row['event']['type'] == 'candidate' for row in rows), 1)
        self.assertEqual(sum(row['event']['type'] == 'repair' for row in rows), 0)
        self.assertEqual(record_transition(self.workflow, self.state, None, 'upgrade', event), ack)
        self.append({'type': 'check', 'evidence': run_check(self.workflow, 'core', self.root, self.root / 'fresh')}, 'fresh')
        self.assertTrue(workflow_status(self.workflow, self.state)['required_gates']['required_checks_pass'])
        (self.root / 'src/one.py').write_text('changed\n')
        with self.assertRaises(WorkflowError):
            self.append({'type': 'candidate', 'owner_agent_id': 'owner',
                         'candidate_hash': candidate_fingerprint(self.workflow, self.root)}, 'unapproved-change')

    def test_source_change_cannot_hide_in_runtime_rebind(self):
        (self.root / 'src/one.py').write_text('changed\n')
        before = self.state.read_bytes()
        with self.assertRaises(WorkflowError):
            self.append(self.event(), 'source-change')
        self.assertEqual(self.state.read_bytes(), before)

    def test_bad_preimages_owner_review_and_stale_cas_do_not_append(self):
        event = self.event()
        before = self.state.read_bytes()
        for field, value in [('owner_agent_id', 'other'), ('previous_candidate_hash', 'd' * 64),
                             ('candidate_hash', 'e' * 64), ('previous_runtime', self.runtime),
                             ('current_runtime', self.old_runtime), ('version', True)]:
            with self.subTest(field=field), self.assertRaises(WorkflowError):
                self.append(dict(event, **{field: value}), field)
        with self.assertRaises(WorkflowError):
            self.append(self.event(reviewer='owner'), 'self-review')
        event = self.event()
        (self.root / 'review.json').write_text('{}')
        with self.assertRaises(WorkflowError):
            self.append(event, 'tampered')
        event = self.event()
        with self.assertRaises(WorkflowError):
            record_transition(self.workflow, self.state, 'f' * 64, 'stale', event)
        self.assertEqual(self.state.read_bytes(), before)

    def test_private_review_and_symlink_boundaries_are_enforced(self):
        event = self.event()
        path = self.root / 'review.json'
        path.chmod(0o644)
        with self.assertRaises(WorkflowError):
            self.append(event, 'public')
        path.chmod(0o600)
        target = self.root / 'real-review.json'
        path.rename(target)
        path.symlink_to(target)
        with self.assertRaises(WorkflowError):
            self.append(event, 'symlink')

    def test_review_tamper_or_removal_invalidates_current_status(self):
        event = self.event()
        self.append(event, 'upgrade')
        self.assertTrue(workflow_status(self.workflow, self.state)['evidence_freshness']['candidate_current'])
        path = self.root / 'review.json'
        raw = path.read_bytes()
        path.write_text('{}')
        self.assertFalse(workflow_status(self.workflow, self.state)['evidence_freshness']['candidate_current'])
        path.write_bytes(raw)
        self.assertTrue(workflow_status(self.workflow, self.state)['evidence_freshness']['candidate_current'])
        path.unlink()
        self.assertFalse(workflow_status(self.workflow, self.state)['evidence_freshness']['candidate_current'])

    def test_rebind_resolves_the_original_adopted_workflow(self):
        from test_workflow_v2_defaults import WorkflowDefaultsTests
        from ub_execute.workflow_v2.defaults import effective_state_workflow
        from ub_execute.workflow_v2.state import _read
        helper = WorkflowDefaultsTests()
        helper.setUp()
        self.addCleanup(helper.tearDown)
        reference = helper._proposal()
        helper.state.unlink()  # Build a new temporary workflow with adoption before its first candidate.
        head = None
        helper._adopt_with_valid_readiness(helper.value, helper.root, 'A', helper.state,
            proposal_ref=reference, expected_head=head, idempotency_key='adopt', owner_agent_id='owner-1')
        effective = effective_state_workflow(helper.workflow,
            _read(helper.state, helper.workflow['workflow_hash']), helper.root)
        previous = candidate_fingerprint(effective, helper.root)
        record_transition(helper.workflow, helper.state, workflow_status(helper.workflow, helper.state)['head'], 'effective-candidate',
            {'type': 'candidate', 'owner_agent_id': 'owner-1', 'candidate_hash': previous})
        prior_runtime = dict(self.runtime)
        self.runtime['workflow_v2'] = 'd' * 64
        event = {'type': 'runtime_rebind', 'version': 1, 'owner_agent_id': 'owner-1',
                 'previous_candidate_hash': previous, 'candidate_hash': candidate_fingerprint(effective, helper.root),
                 'previous_runtime': prior_runtime, 'current_runtime': dict(self.runtime)}
        report = {key: value for key, value in event.items() if key != 'type'}
        report.update(schema='workflow-v2-runtime-rebind-review', approved=True,
                      reviewer_agent_id='independent', finding_ids=['checker-upgrade'])
        path = helper.root / 'upgrade.json'
        raw = canonical_bytes(report)
        path.write_bytes(raw)
        path.chmod(0o600)
        event['review_ref'] = {'path': 'upgrade.json', 'sha256': sha256(raw)}
        record_transition(helper.workflow, helper.state, workflow_status(helper.workflow, helper.state)['head'], 'runtime-upgrade', event)
        status = workflow_status(helper.workflow, helper.state)
        self.assertTrue(status['evidence_freshness']['candidate_current'])
        self.assertFalse(status['required_gates']['proofs_pass'])
        self.assertEqual(status['owner_agent_id'], 'owner-1')
