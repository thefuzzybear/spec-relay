"""Opt-in workflow control contract checks."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from ub_execute.runtime import Runtime
from ub_execute.store import WorkflowError
from ub_execute import tools


class WorkflowControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.runtime = Runtime(self.temp.name)
        self.run = {'id': 'run-a', 'status': 'active', 'bundle': {'checks': {}, 'requirements': []}}
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'run', self.run)

    def call(self, name, **arguments):
        return tools.call(self.runtime, name, {'run_id': 'run-a', **arguments})

    def test_catalog_appends_four_and_preserves_old_definitions(self):
        catalog = tools.catalog()
        self.assertEqual([x['name'] for x in catalog[42:46]],
                         ['workflow_activity', 'workflow_report', 'workflow_status', 'coordination_batch'])
        self.assertGreaterEqual(len(catalog), 46)
        self.assertTrue(catalog[44]['annotations']['readOnlyHint'])
        self.assertTrue(catalog[45]['annotations']['openWorldHint'])

    def test_activity_finish_is_idempotent_and_pause_safe(self):
        activity = self.call('workflow_activity', agent_id='worker', phase='coding', action='start', reason='Code.')
        self.run['status'] = 'paused'
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'run', self.run)
        args = dict(agent_id='worker', phase='coding', action='finish', reason='Done.', activity_id=activity['id'])
        finished = self.call('workflow_activity', **args)
        self.assertEqual(finished, self.call('workflow_activity', **args))
        self.assertGreaterEqual(finished['duration_ms'], 0)
        with self.assertRaises(WorkflowError):
            self.call('workflow_activity', agent_id='worker', phase='coding', action='start', reason='Code.')

    def test_activity_validates_identity_and_does_not_store_reason(self):
        activity = self.call('workflow_activity', agent_id='worker', phase='review', action='start', reason='private secret')
        with self.assertRaises(WorkflowError):
            self.call('workflow_activity', agent_id='other', phase='review', action='finish', reason='Done.', activity_id=activity['id'])
        self.assertNotIn('private secret', json.dumps(activity))

    def test_restart_never_claims_measured_time(self):
        activity = self.call('workflow_activity', agent_id='worker', phase='coding', action='start', reason='Code.')
        with patch('ub_execute.workflow.CLOCK_SESSION', 'restarted'):
            finished = self.call('workflow_activity', agent_id='worker', phase='coding', action='finish', reason='Done.', activity_id=activity['id'])
        self.assertIsNone(finished['duration_ms'])
        self.assertEqual(finished['timing_source'], 'unknown')
        self.assertGreaterEqual(finished['wall_estimate_ms'], 0)

    def test_readonly_status_report_and_paused_advice(self):
        self.run['status'] = 'paused'
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'run', self.run)
        with self.runtime.store.read() as db:
            before = db.execute('SELECT * FROM objects').fetchall()
        status = self.runtime.workflow_status('run-a')
        report = self.runtime.workflow_report('run-a', limit=1)
        self.assertEqual(status['next_action']['kind'], 'none')
        self.assertEqual(report['version'], 1)
        with self.runtime.store.read() as db:
            self.assertEqual(before, db.execute('SELECT * FROM objects').fetchall())

    def test_batch_prevalidates_every_step_without_effects(self):
        operation = {'tool': 'workflow_activity', 'arguments': dict(agent_id='worker', phase='coding', action='start', reason='Code.')}
        for invalid in [{'tool': 'run_control', 'arguments': {}}, {'tool': 'workflow_report', 'arguments': {'run_id': 'other'}},
                        {'tool': 'workflow_report', 'arguments': {'limit': 'bad'}}]:
            with self.assertRaises(WorkflowError):
                self.call('coordination_batch', operations=[operation, invalid], reason='Coordinate.')
        with self.runtime.store.read() as db:
            self.assertEqual(self.runtime.store.list(db, 'workflow_activity', 'run-a'), [])

    def test_batch_real_dispatch_stops_and_keeps_progress(self):
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'attempt', {'id': 'missing', 'run_id': 'run-a', 'status': 'running'})
        operations = [{'tool': 'workflow_activity', 'arguments': dict(agent_id='worker', phase='coding', action='start', reason='Code.')},
                      {'tool': 'task_accept', 'arguments': dict(attempt_id='missing', reason='Accept.')},
                      {'tool': 'workflow_report', 'arguments': {}}]
        with patch('ub_execute.tools.call', wraps=tools.call) as dispatcher:
            result = self.runtime.coordination_batch('run-a', operations, 'Coordinate.')
        self.assertEqual(result['failed_index'], 1)
        self.assertEqual(len(result['completed']), 1)
        self.assertEqual(dispatcher.call_count, 2)
        self.assertEqual(result['error']['category'], 'WorkflowError')
        self.assertIn('snapshot', result)

    def test_report_pairs_before_paging_and_keeps_missing_endpoints(self):
        with self.runtime.store.transaction() as db:
            for action, data in [('task_claimed', {'attempt_id': 'a'}), ('task_claimed', {'attempt_id': 'b'}),
                                 ('task_submitted', {'attempt_id': 'a'})]:
                self.runtime.store.event(db, 'run-a', action, 'Record.', data)
        report = self.runtime.workflow_report('run-a', limit=1)
        self.assertIsNotNone(report['details'][0]['finished_at'])
        second = self.runtime.workflow_report('run-a', after=1, limit=1)
        self.assertTrue(second['details'][0]['endpoint_missing'])

    def test_loops_use_exact_inputs_and_stable_review_keys(self):
        from ub_execute.workflow import loops
        attempts = [{'id': 'a', 'task_id': 'task'}, {'id': 'b', 'task_id': 'task'}]
        reviews = [dict(id=str(i), attempt_id=attempt, candidate_commit=str(i), findings=[{'code': 'bad'}])
                   for i, attempt in enumerate(['a', 'b'])]
        job = dict(id='j1', task_id='task', check_id='tests', phase='green', status='passed',
                   check={'argv': ['test']}, fingerprint='source', test_fingerprint='tests', runner_fingerprint='runner', environment={'generation': 1})
        state = {'attempt': attempts, 'review': reviews, 'job': [job, {**job, 'id': 'j2'}]}
        self.assertEqual(len(loops(state)), 2)
        for key, value in [('fingerprint', 'new'), ('test_fingerprint', 'new'), ('runner_fingerprint', 'new'),
                           ('environment', {'generation': 2}), ('check', {'argv': ['other']}), ('phase', 'quality')]:
            state['job'][1] = {**job, 'id': 'j2', key: value}
            self.assertEqual(len(loops(state)), 1, key)

    def test_job_only_cross_run_and_privileged_batches_fail_before_start(self):
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'job', {'id': 'other-job', 'run_id': 'other'})
        for tool in ['coordination_batch', 'run_control', 'cleanup_apply', 'run_complete', 'job_cancel']:
            with self.assertRaises(WorkflowError):
                self.runtime.coordination_batch('run-a', [{'tool': tool, 'arguments': {}}], 'Coordinate.')
        with self.assertRaises(WorkflowError):
            self.runtime.coordination_batch('run-a', [{'tool': 'job_status', 'arguments': {'job_id': 'other-job'}}], 'Coordinate.')

    def test_batch_snapshot_failure_keeps_progress_and_audit_is_private(self):
        operations = [{'tool': 'workflow_activity', 'arguments': dict(agent_id='worker', phase='coding', action='start', reason='secret reason')}]
        with patch.object(self.runtime, 'workflow_status', side_effect=RuntimeError('secret exception')):
            result = self.runtime.coordination_batch('run-a', operations, 'secret batch')
        self.assertEqual(len(result['completed']), 1)
        self.assertEqual(result['snapshot']['category'], 'RuntimeError')
        with self.runtime.store.read() as db:
            audit = self.runtime.store.list(db, 'coordination_batch', 'run-a')
        self.assertNotIn('secret', json.dumps(audit))

    def test_status_dependencies_and_assignments_prevent_acceptance(self):
        task = dict(id='run-a/t', run_id='run-a', task_id='t', status='submitted', depends_on=['dependency'], attempts=['a'])
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'task', task)
            self.runtime.store.put(db, 'attempt', dict(id='a', run_id='run-a', task_id='t', status='submitted'))
        status = self.runtime.workflow_status('run-a', 't')
        self.assertEqual(status['next_action']['kind'], 'wait')
        self.assertEqual(status['blockers'][0]['code'], 'dependency_pending')

    def test_activity_ownership_and_input_validation(self):
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'attempt', dict(id='other', run_id='elsewhere'))
        for values in [dict(phase='idle'), dict(action='stop'), dict(attempt_id='other'), dict(task_id='unknown')]:
            arguments = dict(agent_id='worker', phase='coding', action='start', reason='Code.')
            arguments.update(values)
            with self.assertRaises(WorkflowError):
                self.call('workflow_activity', **arguments)

    def test_report_overlap_and_measured_job_phases(self):
        with self.runtime.store.transaction() as db:
            for index in range(2):
                self.runtime.store.put(db, 'workflow_activity', dict(id=str(index), run_id='run-a', phase='coding',
                                        started_at=index, finished_at=5, duration_ms=5000, status='finished'))
            self.runtime.store.put(db, 'job', dict(id='j', run_id='run-a', timing={'command': dict(started_at=2, finished_at=3, duration_ms=1000)}))
        report = self.runtime.workflow_report('run-a')
        self.assertTrue(report['details'][1]['overlaps'])
        self.assertEqual(report['details'][2]['source'], 'job_timing')
        self.assertIn('not elapsed time', report['attribution'])

    def test_real_candidate_status_dirty_stale_and_review_gates(self):
        import test_execution as fixtures
        fixture = fixtures.ExecutionTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        run = fixture.create()
        attempt = fixture.claim(run)
        tree = fixture.implement(run, attempt)
        runtime = fixture.runtime
        self.assertEqual(runtime.workflow_status(run['id'])['next_action']['tool'], 'task_submit')
        runtime.task_submit(run['id'], attempt['id'], 'Submit.')
        status = runtime.workflow_status(run['id'])
        self.assertEqual(status['next_action']['tool'], 'agent_requirements')
        fixture.review(run, attempt)
        self.assertEqual(runtime.workflow_status(run['id'])['next_action']['tool'], 'task_accept')
        (tree / 'calc.py').write_text('def add(a, b):\n    return 8\n')
        status = runtime.workflow_status(run['id'])
        codes = {item['code'] for item in status['blockers']}
        self.assertTrue({'worktree_dirty', 'check_evidence_missing', 'resubmission_required'} <= codes)
        result = runtime.coordination_batch(run['id'], [{'tool': 'task_accept', 'arguments': dict(attempt_id=attempt['id'], reason='Accept.')}], 'Coordinate.')
        self.assertEqual(result['failed_index'], 0)

    def test_real_batch_review_and_integrate_gates_remain_authoritative(self):
        import test_execution as fixtures
        fixture = fixtures.ExecutionTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        run = fixture.create()
        attempt = fixture.claim(run)
        fixture.implement(run, attempt)
        runtime = fixture.runtime
        operations = [{'tool': 'task_submit', 'arguments': dict(attempt_id=attempt['id'], reason='Submit.')},
                      {'tool': 'review_record', 'arguments': dict(attempt_id=attempt['id'], reviewer_id='worker-1', decision='accept', findings=[], reason='Review.')}]
        result = runtime.coordination_batch(run['id'], operations, 'Coordinate.')
        self.assertEqual(result['failed_index'], 1)
        self.assertEqual(len(result['completed']), 1)
        result = runtime.coordination_batch(run['id'], [{'tool': 'task_integrate', 'arguments': dict(task_id='add', reason='Integrate.')}], 'Coordinate.')
        self.assertEqual(result['failed_index'], 0)
        fixture.review(run, attempt)
        runtime.task_accept(run['id'], attempt['id'], 'Accept.')
        self.assertEqual(runtime.workflow_status(run['id'])['next_action']['tool'], 'task_integrate')

    def test_original_catalog_snapshot_is_exact(self):
        # Keep a portable frozen compatibility assertion in the source tree.
        import hashlib
        current = json.dumps(tools.catalog()[:42], sort_keys=True).encode()
        self.assertEqual(hashlib.sha256(current).hexdigest(), 'c11bdc397b600cd0cde5ceb329249762a652e69332409de2b19a036d3a3207f1')

    def test_cli_discovers_new_tools(self):
        import subprocess
        import sys
        import os
        environment = {**os.environ, 'PYTHONPATH': str(Path(__file__).resolve().parents[1] / 'src')}
        output = subprocess.check_output([sys.executable, '-m', 'ub_execute', 'tools'], text=True, env=environment)
        names = [item['name'] for item in json.loads(output)['tools']]
        self.assertEqual(names[45], 'coordination_batch')

    def test_historical_terminal_without_start_keeps_unknown_window(self):
        with self.runtime.store.transaction() as db:
            self.runtime.store.event(db, 'run-a', 'task_submitted', 'Submit.', {'attempt_id': 'orphan'})
        details = self.runtime.workflow_report('run-a')['details']
        unknown = [item for item in details if item['phase'] == 'coding']
        self.assertTrue(unknown)
        self.assertIsNone(unknown[0]['started_at'])
        self.assertTrue(unknown[0]['endpoint_missing'])

    def test_batch_rechecks_changed_source_between_public_calls(self):
        import test_execution as fixtures
        fixture = fixtures.ExecutionTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        run = fixture.create()
        attempt = fixture.claim(run)
        tree = fixture.implement(run, attempt)
        runtime = fixture.runtime
        original = tools.call
        def change_after_submit(target, name, arguments):
            result = original(target, name, arguments)
            if name == 'task_submit':
                (tree / 'calc.py').write_text('def add(a, b):\n    return 99\n')
            return result
        operations = [{'tool': 'task_submit', 'arguments': dict(attempt_id=attempt['id'], reason='Submit.')},
                      {'tool': 'task_accept', 'arguments': dict(attempt_id=attempt['id'], reason='Accept.')}]
        with patch('ub_execute.tools.call', side_effect=change_after_submit):
            result = runtime.coordination_batch(run['id'], operations, 'Coordinate.')
        self.assertEqual(result['failed_index'], 1)
        self.assertIn('worktree_dirty', [item['code'] for item in result['snapshot']['blockers']])

    def test_default_status_selects_actionable_task_before_blocked_task(self):
        with self.runtime.store.transaction() as db:
            for name, dependencies in [('a-blocked', ['z']), ('b-ready', [])]:
                self.runtime.store.put(db, 'task', dict(id='run-a/'+name, run_id='run-a', task_id=name, status='pending', depends_on=dependencies, attempts=[]))
        self.assertEqual(self.runtime.workflow_status('run-a')['task']['task_id'], 'b-ready')

    def test_dispatch_estimates_pair_assignment_before_paging(self):
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'agent_assignment', dict(id='assignment', run_id='run-a', role='implementation', agent_id='worker', target_id='t', registered_at=1))
            self.runtime.store.put(db, 'agent_assignment', dict(id='review', run_id='run-a', role='task_review', agent_id='reviewer'))
            self.runtime.store.event(db, 'run-a', 'task_claimed', 'Claim.', dict(agent_id='worker', task_id='t', attempt_id='a'))
        dispatch = [item for item in self.runtime.workflow_report('run-a')['details'] if item['phase'] == 'dispatch']
        self.assertEqual(len(dispatch), 1)
        self.assertIsNotNone(dispatch[0]['finished_at'])
        self.assertIsNone(dispatch[0]['duration_ms'])

    def test_review_matching_basis_handles_unknown_attempts_and_detail(self):
        from ub_execute.workflow import loops
        state = {'attempt': [{'id': 'a', 'task_id': 't'}], 'job': [], 'review': []}
        findings = [{'title': 'Bad Name', 'file': 'Source.py'}, {'detail': 'Exact detail'}, 'not-an-object', {}]
        for index in range(2):
            state['review'].append(dict(id=str(index), attempt_id='a', candidate_commit=str(index), findings=findings))
        state['review'].append(dict(id='orphan', attempt_id='unknown', findings=findings))
        result = loops(state)
        self.assertEqual({item['match_basis'] for item in result}, {'normalized_title_file', 'exact_normalized_detail'})

    def test_status_global_blockers_and_unknown_liveness(self):
        task = dict(id='run-a/t', run_id='run-a', task_id='t', status='pending', depends_on=[], attempts=[])
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'task', task)
            self.runtime.store.put(db, 'job', dict(id='job', run_id='run-a', status='running'))
        result = self.runtime.workflow_status('run-a')
        self.assertEqual(result['active_jobs'][0]['liveness'], 'unknown')
        self.assertEqual(result['next_action']['kind'], 'diagnose')
        self.run.update(schema_staging=True, integrating_task='t')
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'run', self.run)
            self.runtime.store.put(db, 'cleanup_lease', dict(id='lease', run_id='run-a', active=True))
            self.runtime.store.put(db, 'cleanup', dict(id='cleanup', run_id='run-a', status='running'))
        codes = {item['code'] for item in self.runtime.workflow_status('run-a')['blockers']}
        self.assertTrue({'schema_staging_pending', 'integration_reconciliation', 'cleanup_lease_active', 'cleanup_pending'} <= codes)

    def test_native_assignment_gap_prevents_acceptance_advice(self):
        self.run['bundle']['model_policy'] = {'implementation': 'gpt-6-luna'}
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'run', self.run)
            self.runtime.store.put(db, 'task', dict(id='run-a/t', run_id='run-a', task_id='t', status='running', depends_on=[], attempts=['a']))
            self.runtime.store.put(db, 'attempt', dict(id='a', run_id='run-a', task_id='t', status='running', agent_id='worker'))
        result = self.runtime.workflow_status('run-a')
        self.assertIn('native_assignment_gap', [item['code'] for item in result['blockers']])
        self.assertEqual(result['next_action']['kind'], 'diagnose')

    def test_batch_prevalidates_agent_review_target_run(self):
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'attempt', dict(id='foreign', run_id='other', task_id='t'))
        operations = [{'tool': 'workflow_activity', 'arguments': dict(agent_id='worker', phase='coding', action='start', reason='Code.')},
                      {'tool': 'agent_requirements', 'arguments': dict(role='task_review', target_id='foreign')}]
        with self.assertRaises(WorkflowError):
            self.runtime.coordination_batch('run-a', operations, 'Coordinate.')
        with self.runtime.store.read() as db:
            self.assertEqual(self.runtime.store.list(db, 'workflow_activity', 'run-a'), [])

    def test_ready_parent_reports_real_leases_and_blocks_only_conflicting_integration(self):
        import test_execution as fixtures
        fixture = fixtures.ExecutionTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        runtime = fixture.runtime
        workspace = runtime.workspace_attach(str(fixture.repo), {}, 'Attach the fixture.')
        fixture.bundle.update(workspace_mode='attached_parent', workspace_id=workspace['id'])
        run = fixture.create()
        attempt = fixture.claim(run)
        fixture.implement(run, attempt)
        runtime.task_submit(run['id'], attempt['id'], 'Submit.')
        fixture.review(run, attempt)
        runtime.task_accept(run['id'], attempt['id'], 'Accept.')
        manager = runtime._parent_manager()
        resource = 'integration:' + workspace['common_dir'] + ':' + workspace['parent_path']
        lease = manager.leases.acquire([(resource, 'shared')], {'operation': 'live-service', 'credential': 'secret-value'})
        self.addCleanup(manager.leases.release, lease)
        with runtime.store.read() as db:
            before = db.execute('SELECT * FROM objects').fetchall()
        status = runtime.workflow_status(run['id'])
        self.assertNotEqual(status['next_action']['tool'], 'task_integrate')
        self.assertIn('parent_lease_conflict', [item['code'] for item in status['blockers']])
        self.assertEqual(status['parent_leases']['verification'], 'observed')
        self.assertEqual(status['parent_leases']['leases'], [{'kind': 'integration', 'mode': 'shared'}])
        self.assertNotIn('secret-value', json.dumps(status))
        with runtime.store.read() as db:
            self.assertEqual(before, db.execute('SELECT * FROM objects').fetchall())
            self.assertEqual(runtime.store.get(db, 'parent_workspace', workspace['id'])['status'], 'ready')
        self.assertEqual(len(manager.leases.active([resource])), 1)
        with self.assertRaisesRegex(WorkflowError, 'active resource lease'):
            runtime.task_integrate(run['id'], 'add', 'Integrate.')
        manager.leases.release(lease)
        dependency = manager._dependency_resource(workspace)
        reader = manager.leases.acquire([(dependency, 'shared')], {'operation': 'live-check'})
        self.addCleanup(manager.leases.release, reader)
        status = runtime.workflow_status(run['id'])
        self.assertEqual(status['next_action']['tool'], 'task_integrate')
        self.assertEqual(status['parent_leases']['leases'], [{'kind': 'dependencies', 'mode': 'shared'}])
