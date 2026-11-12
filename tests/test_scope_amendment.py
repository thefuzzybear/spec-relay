"""Scope recovery preserves candidates and the existing execution gates."""

import concurrent.futures
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

import test_execution as fixture
from ub_execute import tools
from ub_execute.processes import held_lock
from ub_execute.runtime import Runtime, WorkflowError


class ScopeAmendmentTest(unittest.TestCase):
    setUp = fixture.ExecutionTest.setUp
    create = fixture.ExecutionTest.create
    register = fixture.ExecutionTest.register
    claim = fixture.ExecutionTest.claim
    check = fixture.ExecutionTest.check
    implement = fixture.ExecutionTest.implement
    review = fixture.ExecutionTest.review

    def amend(self, run, paths=None, **overrides):
        arguments = dict(run_id=run['id'], task_id='add', paths=['agreement.py'] if paths is None else paths,
                         expected_scope=['calc.py', 'tests/'], orchestrator_id='coordinator',
                         authorization='User approved the required agreement integration.',
                         reason='The approved addition requires an agreement adapter.')
        return tools.call(self.runtime, 'task_scope_amend', {**arguments, **overrides})

    def task(self, run):
        return self.runtime.task_context(run['id'], 'add')['task']

    def test_blocked_candidate_recovers_in_the_same_attempt(self):
        run = self.create()
        attempt = self.claim(run)
        tree = self.implement(run, attempt)
        (tree / 'agreement.py').write_text('VALUE = 1\n')
        fixture.git(tree, 'add', '.')
        fixture.git(tree, 'commit', '-qm', 'Add the required agreement adapter')
        candidate = fixture.git(tree, 'rev-parse', 'HEAD')
        self.check(run, attempt, 'green')
        with self.assertRaisesRegex(WorkflowError, 'outside its task scope'):
            self.runtime.task_submit(run['id'], attempt['id'], 'Submit the preserved candidate.')
        context = self.runtime.task_context(run['id'], 'add', attempt['id'])
        snapshot = (self.state / 'runs' / run['id'] / 'bundle.json').read_bytes()
        amendment = self.amend(run)
        self.assertEqual(amendment['revision'], 1)
        self.assertEqual(amendment['before_scope'], ['calc.py', 'tests/'])
        self.assertEqual(amendment['after_scope'], ['calc.py', 'tests/', 'agreement.py'])
        self.assertEqual(amendment['attempt_id'], attempt['id'])
        self.assertEqual(fixture.git(tree, 'rev-parse', 'HEAD'), candidate)
        after = self.runtime.task_context(run['id'], 'add', attempt['id'])
        self.assertEqual(after['attempt']['worktree'], context['attempt']['worktree'])
        self.assertEqual(after['task']['attempts'], context['task']['attempts'])
        for key in ['acceptance', 'requirements', 'depends_on', 'checks', 'test_paths', 'generation']:
            self.assertEqual(after['task'][key], context['task'][key])
        self.assertEqual(snapshot, (self.state / 'runs' / run['id'] / 'bundle.json').read_bytes())
        self.assertFalse(self.runtime.task_readiness(run['id'], attempt['id'])['ready'])
        with self.assertRaisesRegex(WorkflowError, 'Current passing evidence'):
            self.runtime.task_submit(run['id'], attempt['id'], 'Reject evidence from the old scope.')
        self.runtime = Runtime(self.state)
        self.assertEqual(self.check(run, attempt, 'green')['scope_revision'], 1)
        self.runtime.task_submit(run['id'], attempt['id'], 'Submit current evidence for the amended scope.')
        with self.assertRaisesRegex(WorkflowError, 'independent review'):
            self.runtime.task_accept(run['id'], attempt['id'], 'Reject acceptance without review.')
        self.review(run, attempt)
        self.runtime.task_accept(run['id'], attempt['id'], 'Accept the current reviewed candidate.')
        self.runtime.task_integrate(run['id'], 'add', 'Integrate through the existing gates.')
        self.assertEqual((Path(run['worktree']) / 'agreement.py').read_text(), 'VALUE = 1\n')
        events = self.runtime.run_events(run['id'])['events']
        self.assertEqual(len([event for event in events if event['action'] == 'task_scope_amended']), 1)

    def test_accepted_candidate_requires_resubmission_and_a_fresh_reviewer(self):
        run = self.create()
        attempt = self.claim(run)
        self.implement(run, attempt)
        self.runtime.task_submit(run['id'], attempt['id'], 'Submit the original candidate.')
        old_review = self.review(run, attempt)
        self.runtime.task_accept(run['id'], attempt['id'], 'Accept the original candidate.')
        self.amend(run)
        with self.assertRaisesRegex(WorkflowError, 'Accept the task'):
            self.runtime.task_integrate(run['id'], 'add', 'Reject integration after the amendment.')
        self.check(run, attempt, 'green')
        self.runtime.task_submit(run['id'], attempt['id'], 'Resubmit the unchanged code under the amended scope.')
        with self.assertRaisesRegex(WorkflowError, 'independent review'):
            self.runtime.task_accept(run['id'], attempt['id'], 'Reject the prior scope review.')
        with self.assertRaisesRegex(WorkflowError, 'stale|fresh'):
            self.runtime.review_record(run['id'], attempt['id'], 'reviewer-1', 'accept', [], 'Reject the old assignment.')
        status = self.runtime.workflow_status(run['id'], 'add')
        self.assertIn('independent_review_missing', [entry['code'] for entry in status['blockers']])
        self.register(run, 'reviewer-2', 'task_review', attempt['id'])
        review = self.runtime.review_record(run['id'], attempt['id'], 'reviewer-2', 'accept', [], 'Review the amended contract.')
        self.assertEqual(review['scope_revision'], 1)
        self.assertNotIn('scope_revision', old_review)
        self.runtime.task_accept(run['id'], attempt['id'], 'Accept the amended contract.')

    def test_pending_task_and_legacy_run_are_supported(self):
        run = self.create()
        with self.runtime.store.transaction() as db:
            saved = self.runtime.store.get(db, 'run', run['id'])
            saved['bundle'].pop('model_policy')
            self.runtime.store.put(db, 'run', saved)
        self.amend(run)
        attempt = self.claim(run)
        self.assertEqual(attempt['scope_revision'], 1)
        self.assertEqual(self.task(run)['status'], 'running')

    def test_invalid_paths_and_authorization_have_no_effects(self):
        run = self.create()
        for paths in [[], ['../escape'], ['/absolute'], ['.git/config'], ['src/'], ['src/*'],
                      ['tests'], ['tests/extra.py'], ['agreement.py', 'agreement.py'], ['a//b'], ['a/./b']]:
            with self.subTest(paths=paths), self.assertRaises(WorkflowError):
                self.amend(run, paths=paths)
        for field in ['authorization', 'reason', 'orchestrator_id']:
            with self.subTest(field=field), self.assertRaises(WorkflowError):
                self.amend(run, **{field: ' '})
        self.assertEqual(self.task(run)['scope'], ['calc.py', 'tests/'])
        with self.runtime.store.read() as db:
            self.assertEqual(self.runtime.store.list(db, 'scope_amendment', run['id']), [])

    def test_directory_and_escaping_symlink_are_rejected(self):
        run = self.create()
        tree = Path(run['worktree'])
        (tree / 'directory').mkdir()
        (tree / 'outside').symlink_to(self.root)
        for path in ['directory', 'outside/escape.py']:
            with self.assertRaises(WorkflowError):
                self.amend(run, [path])

    def add_second_task(self, dependencies=None):
        self.bundle['tasks'].append(dict(id='second', title='Use the adapter', requirements=['REQ-1'],
                                        acceptance=['The adapter retains the sum.'], depends_on=dependencies or [],
                                        scope=['agreement.py'], test_paths=['tests/'], checks=['test']))

    def test_unordered_ownership_conflict_is_rejected(self):
        self.add_second_task()
        run = self.create()
        with self.assertRaisesRegex(WorkflowError, 'ownership|scope conflict'):
            self.amend(run)
        self.assertEqual(self.task(run)['scope'], ['calc.py', 'tests/'])

    def test_dependency_order_allows_serial_ownership_without_unlocking_tasks(self):
        self.add_second_task(['add'])
        run = self.create()
        amendment = self.amend(run)
        self.assertEqual(amendment['ordered_overlaps'], ['second'])
        self.register(run, 'other-worker', 'implementation', 'second')
        with self.assertRaisesRegex(WorkflowError, 'dependency'):
            self.runtime.task_claim(run['id'], 'second', 'other-worker', 'Keep the original dependency gate.')

    def test_concurrent_amendments_reject_stale_scope(self):
        run = self.create()
        def apply(path):
            try:
                return self.amend(run, [path])
            except WorkflowError:
                return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(apply, ['agreement.py', 'bootstrap.py']))
        self.assertEqual(sum(result is not None for result in results), 1)
        with self.runtime.store.read() as db:
            self.assertEqual(len(self.runtime.store.list(db, 'scope_amendment', run['id'])), 1)

    def test_running_checks_and_surviving_cancelled_commands_block_amendment(self):
        run = self.create()
        attempt = self.claim(run)
        directory = self.root / 'job'
        directory.mkdir()
        job = dict(id='job-owned', run_id=run['id'], attempt_id=attempt['id'], worktree=attempt['worktree'],
                   status='running', directory=str(directory))
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'job', job)
        with self.assertRaisesRegex(WorkflowError, 'check'):
            self.amend(run)
        job['status'] = 'cancelled'
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'job', job)
        with held_lock(directory / 'command.lock'), self.assertRaisesRegex(WorkflowError, 'check'):
            self.amend(run)

    def test_pause_integration_and_cleanup_gates_remain_authoritative(self):
        run = self.create()
        for updates in [dict(status='paused'), dict(integrating_task='another'), dict(schema_staging={'pending': True})]:
            with self.subTest(updates=updates):
                with self.runtime.store.transaction() as db:
                    saved = self.runtime.store.get(db, 'run', run['id'])
                    self.runtime.store.put(db, 'run', {**saved, **updates})
                with self.assertRaises(WorkflowError):
                    self.amend(run)
                with self.runtime.store.transaction() as db:
                    self.runtime.store.put(db, 'run', {**saved})
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'cleanup_lease', dict(id='cleanup', run_id=run['id'], active=True))
        with self.assertRaisesRegex(WorkflowError, 'cleanup lease'):
            self.amend(run)

    def test_added_file_scope_does_not_allow_descendants(self):
        run = self.create()
        attempt = self.claim(run)
        tree = self.implement(run, attempt)
        self.amend(run)
        (tree / 'agreement.py').mkdir()
        (tree / 'agreement.py/unapproved.py').write_text('VALUE = 1\n')
        fixture.git(tree, 'add', '.')
        fixture.git(tree, 'commit', '-qm', 'Attempt to exceed the exact file amendment')
        with self.assertRaisesRegex(WorkflowError, 'outside its task scope'):
            self.runtime.task_submit(run['id'], attempt['id'], 'Reject an unapproved descendant.')

    def test_second_amendment_invalidates_first_revision_evidence(self):
        run = self.create()
        attempt = self.claim(run)
        self.implement(run, attempt)
        self.amend(run)
        self.check(run, attempt, 'green')
        self.amend(run, ['bootstrap.py'], expected_scope=['calc.py', 'tests/', 'agreement.py'])
        self.assertEqual(self.task(run)['scope_revision'], 2)
        with self.assertRaisesRegex(WorkflowError, 'Current passing evidence'):
            self.runtime.task_submit(run['id'], attempt['id'], 'Reject the first revision evidence.')
        self.assertEqual(self.check(run, attempt, 'green')['scope_revision'], 2)

    def test_legacy_review_cannot_be_reused_after_amendment(self):
        run = self.create()
        with self.runtime.store.transaction() as db:
            saved = self.runtime.store.get(db, 'run', run['id'])
            saved['bundle'].pop('model_policy')
            self.runtime.store.put(db, 'run', saved)
        attempt = self.claim(run)
        self.implement(run, attempt)
        self.runtime.task_submit(run['id'], attempt['id'], 'Submit the legacy candidate.')
        self.review(run, attempt)
        self.amend(run)
        self.check(run, attempt, 'green')
        self.runtime.task_submit(run['id'], attempt['id'], 'Resubmit the legacy candidate.')
        with self.assertRaisesRegex(WorkflowError, 'independent review'):
            self.runtime.task_accept(run['id'], attempt['id'], 'Reject the legacy prior review.')
        with self.assertRaisesRegex(WorkflowError, 'fresh reviewer'):
            self.review(run, attempt)

    def test_completed_tasks_and_terminal_runs_cannot_be_amended(self):
        run = self.create()
        for status in ['integrated', 'integrating']:
            with self.subTest(task_status=status):
                with self.runtime.store.transaction() as db:
                    task = self.runtime._task(db, run['id'], 'add')
                    self.runtime.store.put(db, 'task', {**task, 'status': status})
                with self.assertRaisesRegex(WorkflowError, 'unfinished task'):
                    self.amend(run)
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'task', {**task, 'status': 'pending'})
        for status in ['complete', 'cancelled', 'needs_attention']:
            with self.subTest(run_status=status):
                with self.runtime.store.transaction() as db:
                    saved = self.runtime.store.get(db, 'run', run['id'])
                    self.runtime.store.put(db, 'run', {**saved, 'status': status})
                with self.assertRaises(WorkflowError):
                    self.amend(run)

    def test_parent_readiness_gate_blocks_amendment(self):
        run = self.create()
        with self.runtime.store.transaction() as db:
            saved = self.runtime.store.get(db, 'run', run['id'])
            self.runtime.store.put(db, 'run', {**saved, 'workspace_id': 'unready-parent'})
            self.runtime.store.put(db, 'parent_workspace', dict(id='unready-parent', status='needs_attention'))
        with self.assertRaisesRegex(WorkflowError, 'parent environment'):
            self.amend(run)

    def test_exact_scope_applies_to_schema_proposals(self):
        run = self.create()
        attempt = self.claim(run)
        tree = Path(attempt['worktree'])
        self.amend(run)
        (tree / 'agreement.py').mkdir()
        (tree / 'agreement.py/schema.sql').write_text('SELECT 1;\n')
        fixture.git(tree, 'add', '.')
        fixture.git(tree, 'commit', '-qm', 'Reject a schema proposal outside the exact file scope')
        with self.assertRaisesRegex(WorkflowError, 'outside the task scope'):
            self.runtime.schema_change_request(attempt['id'], dict(commit=fixture.git(tree, 'rev-parse', 'HEAD')),
                                               'Keep the schema scope gate.')

    def test_catalog_and_cli_append_without_changing_existing_tools(self):
        definitions = tools.catalog()[:47]
        self.assertEqual(definitions[-1]['name'], 'task_scope_amend')
        self.assertEqual(definitions[-1]['inputSchema']['properties']['expected_scope']['items'], {'type': 'string'})
        self.assertEqual(len(definitions), 47)
        # The frozen digest covers every pre-amendment tool definition.
        self.assertEqual(hashlib.sha256(json.dumps(definitions[:46], sort_keys=True).encode()).hexdigest(),
                         'd8020bf3cf53daa89325cd10fc4f83deb6e2fb67a84dc6af95a8dff7e3bbe960')
        run = self.create()
        arguments = dict(run_id=run['id'], task_id='add', paths=['agreement.py'], expected_scope=['calc.py', 'tests/'],
                         orchestrator_id='coordinator', authorization='Approved requirement REQ-1.', reason='Include the required adapter.')
        path = self.root / 'arguments.json'
        path.write_text(json.dumps(arguments))
        script = Path(__file__).resolve().parents[1] / 'skills/ub-execute/scripts/ub.py'
        process = subprocess.run([sys.executable, str(script), '--state', str(self.state), 'call',
                                  'task_scope_amend', '--args-file', str(path)], capture_output=True, text=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(json.loads(process.stdout)['revision'], 1)
