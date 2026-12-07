"""Tests for the transactional parent coordination primitive."""
import concurrent.futures
from pathlib import Path
import tempfile
import threading
import unittest

from ub_execute.workflow_v2.contracts import WorkflowError
from ub_execute.workflow_v2.parent_coordinator import ParentCoordinator, validate_graph


class ParentCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'parent.sqlite3'
        self.tasks = [
            {'id': 'a', 'dependencies': [], 'paths': ['src/shared']},
            {'id': 'b', 'dependencies': ['a'], 'paths': ['src/b.py']},
            {'id': 'c', 'dependencies': [], 'paths': ['src/shared/child.ts']},
            {'id': 'd', 'dependencies': [], 'paths': ['src/other.py']},
        ]
        self.verified = set()
        self.parent = self.open()
        self.addCleanup(self.parent.close)

    def open(self):
        return ParentCoordinator(self.path, self.tasks, verify_completion=lambda task, owner, child, evidence:
                                 (task, owner, child, evidence) in self.verified)

    def test_invalid_graphs_reject_cycles_unknowns_and_unsafe_paths(self):
        for tasks in ([{'id': 'a', 'dependencies': ['missing'], 'paths': ['src/a']}],
                      [{'id': 'a', 'dependencies': ['a'], 'paths': ['src/a']}],
                      [{'id': 'a', 'dependencies': [], 'paths': ['../escape']}],
                      [{'id': 'a', 'dependencies': [], 'paths': ['/absolute']}]):
            with self.subTest(tasks=tasks), self.assertRaises(WorkflowError):
                validate_graph(tasks)

    def test_replay_dependencies_overlap_and_verified_acceptance(self):
        a = self.parent.claim('a', 'owner', 'one')
        self.assertTrue(self.parent.claim('a', 'owner', 'one')['replayed'])
        with self.assertRaises(WorkflowError): self.parent.claim('b', 'other', 'two')
        with self.assertRaises(WorkflowError): self.parent.claim('c', 'other', 'three')
        self.parent.claim('d', 'other', 'four')
        self.parent.dispatch_intent('a', 'owner', a['fence'], 'child-a')
        with self.assertRaises(WorkflowError): self.parent.accept('a', 'owner', a['fence'], 'child-a', 'fake')
        self.verified.add(('a', 'owner', 'child-a', 'verified'))
        with self.assertRaises(WorkflowError): self.parent.accept('a', 'owner', a['fence'] + 1, 'child-a', 'verified')
        self.parent.accept('a', 'owner', a['fence'], 'child-a', 'verified')
        b = self.parent.claim('b', 'other', 'two')
        self.assertGreater(b['fence'], a['fence'])
        self.parent.claim('c', 'other', 'three')

    def test_wrong_child_and_stale_fence_do_not_invoke_verifier(self):
        a = self.parent.claim('a', 'owner', 'one')
        self.parent.dispatch_intent('a', 'owner', a['fence'], 'child-a')
        calls = []
        self.parent.verify_completion = lambda *args: calls.append(args) or True
        with self.assertRaises(WorkflowError):
            self.parent.accept('a', 'owner', a['fence'] + 1, 'child-a', 'verified')
        with self.assertRaises(WorkflowError):
            self.parent.accept('a', 'owner', a['fence'], 'child-other', 'verified')
        self.assertEqual(calls, [])

    def test_claim_rechecks_predecessor_acceptance(self):
        a = self.parent.claim('a', 'owner', 'one')
        self.parent.dispatch_intent('a', 'owner', a['fence'], 'child-a')
        self.verified.add(('a', 'owner', 'child-a', 'verified'))
        self.parent.accept('a', 'owner', a['fence'], 'child-a', 'verified')
        self.verified.clear()
        with self.assertRaisesRegex(WorkflowError, 'current verified'):
            self.parent.claim('b', 'other', 'two')
        self.verified.add(('a', 'owner', 'child-a', 'verified'))
        self.parent.claim('b', 'other', 'two')
        self.verified.clear()
        with self.assertRaisesRegex(WorkflowError, 'current verified'):
            self.parent.claim('b', 'other', 'two')

    def test_uncertain_dispatch_survives_restart_and_keeps_scope(self):
        a = self.parent.claim('a', 'owner', 'one')
        self.parent.dispatch_intent('a', 'owner', a['fence'], 'child-a')
        self.parent.mark_uncertain('a', 'owner', a['fence'])
        reopened = self.open()
        try:
            self.assertEqual(reopened.status()[0]['state'], 'uncertain')
            with self.assertRaises(WorkflowError): reopened.claim('c', 'other', 'other')
            self.verified.add(('a', 'owner', 'child-a', 'verified'))
            with self.assertRaises(WorkflowError): reopened.accept('a', 'owner', a['fence'], 'child-a', 'verified')
        finally:
            reopened.close()

    def test_dispatch_rechecks_predecessor_after_claim(self):
        a = self.parent.claim('a', 'owner', 'one')
        self.parent.dispatch_intent('a', 'owner', a['fence'], 'child-a')
        self.verified.add(('a', 'owner', 'child-a', 'verified'))
        self.parent.accept('a', 'owner', a['fence'], 'child-a', 'verified')
        b = self.parent.claim('b', 'other', 'two')
        self.verified.clear()
        with self.assertRaisesRegex(WorkflowError, 'current verified'):
            self.parent.dispatch_intent('b', 'other', b['fence'], 'child-b')
        self.assertEqual(next(row['state'] for row in self.parent.status() if row['id'] == 'b'), 'claimed')
        self.verified.add(('a', 'owner', 'child-a', 'verified'))
        self.parent.dispatch_intent('b', 'other', b['fence'], 'child-b')

    def test_two_concurrent_claims_cannot_own_overlapping_scope(self):
        barrier = threading.Barrier(2)
        def attempt(task_id):
            parent = self.open()
            try:
                barrier.wait()
                try:
                    parent.claim(task_id, task_id, task_id)
                    return 'claimed'
                except WorkflowError:
                    return 'blocked'
            finally:
                parent.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, ['a', 'c']))
        self.assertCountEqual(results, ['claimed', 'blocked'])

    def test_changed_graph_is_not_reused(self):
        changed = self.tasks + [{'id': 'extra', 'dependencies': [], 'paths': ['new']}]
        with self.assertRaises(WorkflowError):
            ParentCoordinator(self.path, changed, verify_completion=lambda *_: True)

    def test_distinct_claim_key_cannot_be_reused_for_another_task(self):
        self.parent.claim('a', 'owner', 'one')
        with self.assertRaises(WorkflowError): self.parent.claim('d', 'owner', 'one')

    def test_uncertain_completion_reconciles_without_another_dispatch(self):
        a = self.parent.claim('a', 'owner', 'one')
        self.parent.dispatch_intent('a', 'owner', a['fence'], 'child-a')
        self.parent.mark_uncertain('a', 'owner', a['fence'])
        evidence = {'snapshot': 'verified'}
        self.parent.verify_completion = lambda task, owner, child, value: value == evidence
        self.parent.reconcile('a', 'owner', a['fence'], 'completed', evidence)
        self.assertEqual(self.parent.status()[0]['state'], 'accepted')
        count = self.parent.db.execute("SELECT dispatches FROM parent_attempts WHERE task_id='a'").fetchone()[0]
        self.assertEqual(count, 1)

    def test_uncertain_action_cannot_release_scope_without_host_reconciliation(self):
        a = self.parent.claim('a', 'owner', 'one')
        self.parent.dispatch_intent('a', 'owner', a['fence'], 'child-a')
        self.parent.mark_uncertain('a', 'owner', a['fence'])
        with self.assertRaisesRegex(WorkflowError, 'not reconciled'):
            self.parent.reconcile('a', 'owner', a['fence'], 'not_dispatched', {'claimed': True})
        self.assertEqual(self.parent.status()[0]['state'], 'uncertain')
        with self.assertRaises(WorkflowError):
            self.parent.claim('c', 'other', 'overlap')

    def test_recovery_retains_owner_budget_and_historical_claim_keys(self):
        a = self.parent.claim('a', 'owner', 'one')
        self.parent.dispatch_intent('a', 'owner', a['fence'], 'child-a')
        self.parent.mark_uncertain('a', 'owner', a['fence'])
        self.parent.verify_reconciliation = lambda *args: args[-1] == {'reaped': True, 'effects_absent': True}
        self.parent.reconcile('a', 'owner', a['fence'], 'failed_quiescent', {'reaped': True, 'effects_absent': True})
        diagnosis = {'failure_class': 'implementation', 'diagnosis_sha256': 'a' * 64, 'changed_strategy_sha256': 'b' * 64}
        self.parent.retry('a', 'owner', a['fence'], diagnosis)
        with self.assertRaisesRegex(WorkflowError, 'original implementation owner'):
            self.parent.claim('a', 'new-owner', 'two')
        with self.assertRaisesRegex(WorkflowError, 'another operation'):
            self.parent.claim('d', 'owner', 'one')
        newer = self.parent.claim('a', 'owner', 'two')
        self.assertGreater(newer['fence'], a['fence'])
        with self.assertRaisesRegex(WorkflowError, 'stale'):
            self.parent.dispatch_intent('a', 'owner', a['fence'], 'child-a')
        self.assertEqual(self.parent.db.execute("SELECT dispatches FROM parent_attempts WHERE task_id='a'").fetchone()[0], 1)

    def test_exhausted_dispatch_budget_survives_reopen(self):
        tasks = [{'id': 'x', 'dependencies': [], 'paths': ['src/x']}]
        p = ParentCoordinator(self.path.parent / 'budget.sqlite3', tasks, verify_completion=lambda *a: False,
                              verify_reconciliation=lambda *a: True, task_limits={'x': 1}, max_active_tasks=1,
                              execution_binding='c' * 64)
        try:
            claim = p.claim('x', 'owner', 'one')
            p.dispatch_intent('x', 'owner', claim['fence'], 'child-x')
            p.mark_uncertain('x', 'owner', claim['fence'])
            p.reconcile('x', 'owner', claim['fence'], 'failed_quiescent', {})
            with self.assertRaisesRegex(WorkflowError, 'ceiling'):
                p.retry('x', 'owner', claim['fence'], {'failure_class': 'tool', 'diagnosis_sha256': 'a'*64, 'changed_strategy_sha256': 'b'*64})
        finally:
            p.close()
        with self.assertRaisesRegex(WorkflowError, 'policy'):
            ParentCoordinator(self.path.parent / 'budget.sqlite3', tasks, verify_completion=lambda *a: False,
                              task_limits={'x': 2}, max_active_tasks=1, execution_binding='c' * 64)

    def test_graph_completion_does_not_claim_full_spec_acceptance(self):
        self.assertFalse(self.parent.completion()['tasks_complete'])
        self.assertFalse(self.parent.completion()['full_spec_accepted'])

    def test_root_write_scope_is_not_a_valid_path(self):
        with self.assertRaises(WorkflowError):
            validate_graph([{'id': 'a', 'dependencies': [], 'paths': ['.']}])


if __name__ == '__main__':
    unittest.main()
