"""Keep dispatched work locked when no host identity proves quiescence."""
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from ub_execute.workflow_v2.contracts import WorkflowError
from ub_execute.workflow_v2.parent_coordinator import ParentCoordinator
from ub_execute.workflow_v2.parent_run import ParentRun
from ub_execute.workflow_v2.snapshot_execution import (
    capture_snapshot, run_command, validate_receipt,
)


@unittest.skipUnless(Path('/usr/bin/sandbox-exec').is_file(), 'macOS sandbox-exec is unavailable')
class ParentReconciliationTests(unittest.TestCase):
    def test_completed_check_receipt_cannot_quiesce_a_different_live_worker(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            repository = base / 'repo'
            repository.mkdir()
            subprocess.run(['git', '-C', str(repository), 'init', '-q'], check=True)
            subprocess.run(['git', '-C', str(repository), 'config', 'user.name', 'Fixture'], check=True)
            subprocess.run(['git', '-C', str(repository), 'config', 'user.email', 'fixture@example.invalid'], check=True)
            (repository / 'source.py').write_text('value = 1\n', encoding='utf-8')
            subprocess.run(['git', '-C', str(repository), 'add', '.'], check=True)
            subprocess.run(['git', '-C', str(repository), '-c', 'commit.gpgsign=false',
                            'commit', '-qm', 'candidate'], check=True)
            commit = subprocess.check_output(
                ['git', '-C', str(repository), 'rev-parse', 'HEAD'], text=True).strip()
            bindings = {key: 'a' * 64 for key in
                        ('package_sha256', 'approval_sha256', 'policy_sha256', 'evidence_sha256')}
            snapshot = capture_snapshot(str(repository), commit, bindings, str(base / 'snapshots'))

            # This receipt is genuine, sandboxed, and complete, but it belongs
            # to a read-only check, not the dispatched implementation worker.
            check_receipt = run_command(snapshot, ['/usr/bin/true'], require_sandbox=True)
            self.assertTrue(validate_receipt(snapshot, check_receipt))

            worker = subprocess.Popen(
                [sys.executable, '-c', 'import time; time.sleep(30)'],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            parent = ParentRun.__new__(ParentRun)
            parent.children = {'child-a': {
                'task_id': 'a',
                'workflow': {'frozen_source': {'snapshot': snapshot}},
            }}
            database = base / 'parent.sqlite3'
            tasks = [
                {'id': 'a', 'dependencies': [], 'paths': ['src/shared']},
                {'id': 'overlap', 'dependencies': [], 'paths': ['src/shared/child.py']},
            ]
            coordinator = ParentCoordinator(
                database, tasks, verify_completion=lambda *_: False,
                verify_reconciliation=parent._reconcile_effects,
            )
            try:
                claim = coordinator.claim('a', 'owner', 'claim-a')
                coordinator.dispatch_intent('a', 'owner', claim['fence'], 'child-a')
                coordinator.mark_uncertain('a', 'owner', claim['fence'])
                self.assertIsNone(worker.poll())

                evidence = {
                    'effect_policy': 'read_only_snapshot_no_network',
                    'command_receipt': check_receipt,
                }
                for outcome in ('failed_quiescent', 'not_dispatched'):
                    with self.subTest(outcome=outcome), self.assertRaisesRegex(
                            WorkflowError, 'not reconciled'):
                        coordinator.reconcile('a', 'owner', claim['fence'], outcome, evidence)
                    self.assertEqual(coordinator.status()[0]['state'], 'uncertain')
                    with self.assertRaisesRegex(WorkflowError, 'overlapping path'):
                        coordinator.claim('overlap', 'other-owner', 'claim-overlap')

                self.assertIsNone(worker.poll())
            finally:
                coordinator.close()
                worker.terminate()
                try:
                    worker.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.wait(timeout=2)


if __name__ == '__main__':
    unittest.main()
