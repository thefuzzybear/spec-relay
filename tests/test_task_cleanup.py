"""Real accepted tasks must survive removal through final acceptance and restore."""
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import test_execution as execution
from test_execution import git
from ub_execute.runtime import Runtime, WorkflowError
from ub_execute.cleanup import CleanupManager


class TaskCleanupTests(unittest.TestCase):
    def setUp(self):
        self.example = execution.ExecutionTest()
        self.example.setUp()
        self.addCleanup(self.example.doCleanups)
        self.runtime = self.example.runtime

    def accepted(self):
        e = self.example
        run = e.create()
        self.runtime.task_cleanup_enable(run['id'], 'Authorize per-task cleanup and retain the aggregate.')
        attempt = e.claim(run)
        e.implement(run, attempt)
        self.runtime.task_submit(run['id'], attempt['id'], 'Submit the current tested candidate.')
        e.review(run, attempt)
        self.runtime.task_accept(run['id'], attempt['id'], 'Independent review and current checks passed.')
        self.runtime.task_integrate(run['id'], 'add', 'Integrate the accepted candidate.')
        return run, attempt

    def wait_removed(self, run, attempt):
        for _ in range(200):
            result = self.runtime.task_cleanup_status(run['id'])
            if any(r['id'] == attempt['id'] for r in result['removed']) and all(j['status'] not in {'queued','running'} for j in result['jobs']):
                return result
            if any(j['status']=='blocked' for j in result['jobs']):
                self.fail(str(result))
            time.sleep(.03)
        self.fail('The released accepted task was not cleaned up.')

    def test_real_tdd_accept_integrate_cleanup_final_checks_and_restore(self):
        run, attempt = self.accepted()
        tree = Path(attempt['worktree'])
        task_head = git(tree, 'rev-parse', 'HEAD')
        self.assertTrue(tree.is_dir())  # Acceptance cannot substitute for writer release.
        self.runtime.writer_release(run['id'], attempt['id'], 'coordinator', 'The owner, reviewers, checks, and services have stopped.')
        status = self.wait_removed(run, attempt)
        self.assertFalse(tree.exists())
        self.assertTrue(Path(run['worktree']).is_dir())
        self.assertTrue(status['cleanup_complete'])
        self.assertEqual(len(git(self.example.repo,'worktree','list','--porcelain').split('worktree '))-1,2)
        context = self.runtime.task_context(run['id'], 'add', attempt['id'])
        self.assertTrue(context['resource']['removed'])
        # Final validation continues against the aggregate after the child disappears.
        self.runtime = Runtime(self.example.state)
        e = self.example; e.runtime = self.runtime
        with self.assertRaisesRegex(WorkflowError,'archived|cleanup'):
            self.runtime.check_start(run['id'],'test','green','Cannot reuse a removed task.',attempt['id'])
        final = self.runtime.check_start(run['id'],'test','final','Validate the retained aggregate.')
        for _ in range(200):
            state = self.runtime.job_status(final['id'])
            if state['status'] not in {'queued','running'}:break
            time.sleep(.03)
        self.assertEqual(state['status'],'passed',state)
        e.register(run,'final-reviewer','final_review',run['id'])
        self.runtime.run_review_record(run['id'],'final-reviewer',['REQ-1'],[],'Review every requirement on the aggregate.')
        self.assertEqual(self.runtime.run_complete(run['id'],'The aggregate passes every final gate.')['status'],'complete')
        self.assertTrue(Path(run['worktree']).is_dir())
        archive = status['removed'][0]['archive_id']
        destination = self.example.root.resolve()/'restored-task'
        self.runtime.cleanup_restore(archive,str(destination))
        self.assertEqual(git(destination,'rev-parse','HEAD'),task_head)
        self.assertEqual((destination/'calc.py').read_text(),'def add(a, b):\n    return a + b\n')

    def test_dirty_unreleased_and_stale_aggregate_do_not_delete(self):
        run, attempt = self.accepted()
        tree = Path(attempt['worktree'])
        (tree/'calc.py').write_text('valuable uncommitted work\n')
        self.runtime.writer_release(run['id'],attempt['id'],'coordinator','All writers have stopped.')
        self.assertTrue(tree.exists())
        self.assertFalse(self.runtime.task_cleanup_status(run['id'])['cleanup_complete'])
        git(tree,'checkout','--','calc.py')
        git(run['worktree'],'commit','--allow-empty','-qm','Unexpected aggregate revision')
        self.runtime.task_cleanup_sweep(run['id'],'Recheck a blocked task.')
        self.assertTrue(tree.exists())
        self.assertTrue(Path(run['worktree']).exists())

    def test_legacy_calls_keep_their_preceding_catalog_entries(self):
        from ub_execute.tools import catalog
        names = [r['name'] for r in catalog()]
        self.assertEqual(names[-11:],['workflow_v2_run_check_streams','task_cleanup_enable','task_cleanup_status','task_cleanup_sweep',
                                  'workflow_v2_context_prepare','workflow_v2_bounded_call','workflow_v2_artifact_read',
                                  'workflow_v2_usage_record','workflow_v2_usage_report',
                                  'workflow_v2_native_amendment_prepare','workflow_v2_native_amendment_adopt'])
        for value in (None,True,0,[],{}):
            with self.subTest(value=value), self.assertRaises(WorkflowError):
                self.runtime.task_cleanup_enable(value,'Invalid run identity.')

    def test_two_tasks_clean_up_individually_and_leave_one_combined_worktree(self):
        e = self.example
        e.bundle['requirements'].append({'id':'REQ-2','text':'Multiply two integers.'})
        e.bundle['tasks'].append({'id':'multiply','title':'Multiply integers','requirements':['REQ-2'],
            'acceptance':['Multiplying 2 and 3 returns 6.'],'depends_on':['add'],
            'scope':['multiply.py','tests/test_multiply.py'],'test_paths':['tests/test_multiply.py'],'checks':['test']})
        run, first = self.accepted()
        self.runtime.writer_release(run['id'],first['id'],'coordinator','All first-task writers stopped.')
        self.wait_removed(run,first)
        e.register(run,'worker-2','implementation','multiply')
        second = self.runtime.task_claim(run['id'],'multiply','worker-2','Implement the second bounded task.')
        tree = Path(second['worktree'])
        (tree/'multiply.py').write_text('def multiply(a,b):\n    return 0\n')
        (tree/'tests/test_multiply.py').write_text('import unittest\nfrom multiply import multiply\nclass MultiplyTest(unittest.TestCase):\n    def test_multiply(self):\n        self.assertEqual(multiply(2,3),6)\n')
        red = e.check(run,second,'red');self.assertEqual(red['status'],'failed')
        self.runtime.red_confirm(red['id'],'The assertion expected six and received zero.','worker-2')
        (tree/'multiply.py').write_text('def multiply(a,b):\n    return a*b\n')
        self.assertEqual(e.check(run,second,'green')['status'],'passed')
        git(tree,'add','.');git(tree,'commit','-qm','Implement multiplication')
        self.runtime.task_submit(run['id'],second['id'],'Submit the tested second task.')
        e.register(run,'reviewer-2','task_review',second['id'])
        self.runtime.review_record(run['id'],second['id'],'reviewer-2','accept',[],
                                   'The second requirement and behavior test agree.')
        self.runtime.task_accept(run['id'],second['id'],'Independent review and checks pass.')
        self.runtime.task_integrate(run['id'],'multiply','Integrate the second accepted task.')
        self.runtime.writer_release(run['id'],second['id'],'coordinator','All second-task writers stopped.')
        status = self.wait_removed(run,second)
        self.assertTrue(status['cleanup_complete'],status)
        self.assertEqual(len(status['removed']),2)
        aggregate = Path(run['worktree'])
        self.assertIn('return a + b',(aggregate/'calc.py').read_text())
        self.assertIn('return a*b',(aggregate/'multiply.py').read_text())
        self.assertEqual(git(e.repo,'worktree','list','--porcelain').count('worktree '),2)
        self.assertEqual(self.runtime.run_status(run['id'])['status'],'active')

    def test_live_target_command_lock_blocks_then_retries_without_another_candidate(self):
        from ub_execute.processes import held_lock
        run, attempt = self.accepted()
        directory = self.example.root/'held-command';directory.mkdir()
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db,'job',{'id':'job-held','run_id':run['id'],'attempt_id':attempt['id'],
                'worktree':attempt['worktree'],'directory':str(directory),'status':'passed','check_id':'test','phase':'green'})
        with held_lock(directory/'command.lock'):
            self.runtime.writer_release(run['id'],attempt['id'],'coordinator','All native owners released the task.')
            self.assertTrue(Path(attempt['worktree']).exists())
            self.assertFalse(self.runtime.task_cleanup_status(run['id'])['removed'])
        self.runtime.task_cleanup_sweep(run['id'],'Retry after the command lock ended.')
        self.wait_removed(run,attempt)
        with self.runtime.store.read() as db:
            self.assertEqual(len(self.runtime.store.list(db,'attempt',run['id'])),1)

    def test_duplicate_release_and_concurrent_sweeps_preserve_one_archive(self):
        import concurrent.futures
        run, attempt = self.accepted()
        self.runtime.writer_release(run['id'],attempt['id'],'coordinator','All task writers stopped.')
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: Runtime(self.example.state).task_cleanup_sweep(
                run['id'],'Reconcile the same released task.'), range(2)))
        status = self.wait_removed(run,attempt)
        self.assertEqual(len(status['removed']),1)
        self.assertTrue(Path(run['worktree']).exists())
        with self.runtime.store.read() as db:
            archives = self.runtime.store.list(db,'cleanup_archive',run['id'])
        self.assertEqual(len(archives),1)

    def test_changed_aggregate_cannot_report_cleanup_complete(self):
        run, attempt = self.accepted()
        self.runtime.writer_release(run['id'],attempt['id'],'coordinator','All writers stopped.')
        self.wait_removed(run,attempt)
        git(run['worktree'],'commit','--allow-empty','-qm','An unrecorded aggregate change')
        status = self.runtime.task_cleanup_status(run['id'])
        self.assertFalse(status['aggregate_current'])
        self.assertFalse(status['cleanup_complete'])

    def test_v2_cleanup_rejects_malformed_or_symlinked_policy(self):
        from types import SimpleNamespace
        from ub_execute.workflow_v2.task_cleanup import _config
        from ub_execute.workflow_v2.contracts import WorkflowError as V2WorkflowError
        from ub_execute.workflow_v2.parent_run import _publish
        directory = self.example.root.resolve()/'policy-test';directory.mkdir()
        parent = SimpleNamespace(directory=directory,identity='a'*64)
        path = directory/'task-cleanup.json'
        path.symlink_to(directory/'absent.json')
        with self.assertRaises(V2WorkflowError):
            _config(parent)
        path.unlink()  # Remove only this test's temporary link.
        _publish(path,{'version':1,'parent_identity':parent.identity,'aggregate':'/tmp/aggregate',
                       'aggregate_identity':[]})
        with self.assertRaisesRegex(V2WorkflowError,'malformed'):
            _config(parent)
