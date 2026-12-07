import concurrent.futures
from pathlib import Path
import tempfile
import unittest

from ub_execute.workflow_v2.contracts import WorkflowError
from ub_execute.workflow_v2.parent_budget import reserve_assignment


class ParentBudgetTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.database = Path(self.temporary.name) / 'parent.sqlite3'

    def tearDown(self):
        self.temporary.cleanup()

    def reserve(self, call_key, **kwargs):
        return reserve_assignment(self.database, 'T01', call_key, 'implementation',
                                  'agent-1', 'gpt-model', **kwargs)

    def test_reservations_survive_reopen_and_identical_keys_replay(self):
        first = self.reserve('call-1', max_calls=2)
        replay = self.reserve('call-1', max_calls=2)
        self.assertFalse(first['replayed'])
        self.assertTrue(replay['replayed'])
        self.assertEqual(first['reservation'], replay['reservation'])
        self.assertEqual(replay['call_count'], 1)
        self.assertEqual(self.reserve('call-2', max_calls=2)['call_count'], 2)
        with self.assertRaisesRegex(WorkflowError, 'limit is exhausted'):
            self.reserve('call-3', max_calls=2)

    def test_policy_is_immutable_and_call_key_cannot_change_assignment(self):
        self.reserve('call-1', max_calls=2)
        with self.assertRaisesRegex(WorkflowError, 'original approved limits'):
            self.reserve('call-2', max_calls=3)
        with self.assertRaisesRegex(WorkflowError, 'already bound'):
            reserve_assignment(self.database, 'T01', 'call-1', 'review', 'agent-1', 'gpt-model', max_calls=2)

    def test_resource_limits_require_explicit_host_reservations_and_are_enforced(self):
        with self.assertRaisesRegex(WorkflowError, 'tokens must'):
            self.reserve('call-1', max_calls=4, max_tokens=100)
        self.reserve('call-1', max_calls=4, max_tokens=100, reserve_tokens=60)
        with self.assertRaisesRegex(WorkflowError, 'tokens reservation limit'):
            self.reserve('call-2', max_calls=4, max_tokens=100, reserve_tokens=50)
        with self.assertRaisesRegex(WorkflowError, 'requires an approved ceiling'):
            self.reserve('call-3', max_calls=4, reserve_tokens=1)

    def test_concurrent_assignments_never_exceed_the_call_ceiling(self):
        def attempt(index):
            try:
                return self.reserve(f'call-{index}', max_calls=3)
            except WorkflowError:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(attempt, range(12)))
        successes = [item for item in outcomes if item is not None]
        self.assertEqual(len(successes), 3)
        self.assertEqual(sorted(item['call_count'] for item in successes), [1, 2, 3])

    def test_boolean_limits_and_unknown_role_are_rejected(self):
        with self.assertRaises(WorkflowError):
            self.reserve('call-1', max_calls=True)
        with self.assertRaises(WorkflowError):
            reserve_assignment(self.database, 'T01', 'call-1', 'observer', 'agent-1', 'gpt-model')


if __name__ == '__main__':
    unittest.main()
