"""Bounded retries, dispatch preflight, and unchanged-source qualification."""

import concurrent.futures
import copy
import hashlib
import json
from pathlib import Path
import sys
import subprocess
import unittest

import test_execution as fixture
from ub_execute.runtime import Runtime, WorkflowError
from ub_execute import tools


class RecoveryTest(unittest.TestCase):
    setUp = fixture.ExecutionTest.setUp
    create = fixture.ExecutionTest.create
    register = fixture.ExecutionTest.register
    claim = fixture.ExecutionTest.claim
    check = fixture.ExecutionTest.check
    review = fixture.ExecutionTest.review
    implement = fixture.ExecutionTest.implement

    def exhaust(self):
        self.bundle['max_attempts'] = 1
        run = self.create()
        attempt = self.claim(run)
        self.runtime.task_abandon(run['id'], attempt['id'], 'Preserve the diagnosed attempt.')
        return run, attempt

    def extend(self, run, attempt, **changes):
        arguments = dict(run_id=run['id'], task_id='add', additional_attempts=1, expected_limit=1,
                         expected_attempts=[attempt['id']], orchestrator_id='coordinator',
                         authorization='User approved bounded recovery.', diagnosis='The prior attempt needs a revised approach.',
                         reason='Continue the approved task with one replacement attempt.')
        return tools.call(self.runtime, 'task_attempt_extend', {**arguments, **changes})

    def prepare_qualification(self):
        manifest = {'active': False, 'milestones': [{'id': 'Q-safe', 'cases': ['local', 'offline']}]}
        (self.repo / 'manifest.json').write_text(json.dumps(manifest))
        (self.repo / 'tests').mkdir(exist_ok=True)
        for case in ['local', 'offline']:
            (self.repo / f'tests/test_{case}.py').write_text('import unittest\nfrom calc import add\nclass Existing(unittest.TestCase):\n    def test_existing(self):\n        self.assertEqual(add(2, 3), 0)\n')
        self.bundle['requirements'][0]['text'] = 'Qualify the existing local addition fixture.'
        self.bundle['tasks'][0]['acceptance'] = ['Execute the registered local fixture without changing its source.']
        fixture.git(self.repo, 'add', '.')
        fixture.git(self.repo, 'commit', '-qm', 'Record the registered local qualification cases')
        return self.create()

    def configure(self, run, **changes):
        cases = {case: dict(runner='unittest', test_path=f'tests/test_{case}.py', timeout_seconds=10)
                 for case in ['local', 'offline']}
        config = dict(manifest='manifest.json', milestone='Q-safe', cases=cases)
        arguments = dict(run_id=run['id'], task_id='add', config=config, expected_attempts=[],
                         orchestrator_id='coordinator', authorization='Approved local qualification requirements.',
                         reason='Gather evidence without modifying the qualified source.')
        return tools.call(self.runtime, 'task_qualification_configure', {**arguments, **changes})

    def qualification_checks(self, run, attempt):
        task = self.runtime.task_context(run['id'], 'add')['task']
        for check_id in [*task['checks'], *task['qualification']['checks']]:
            job = self.runtime.check_start(run['id'], check_id, 'quality', 'Execute current qualification evidence.', attempt['id'])
            import time
            for _ in range(200):
                job = self.runtime.job_status(job['id'])
                if job['status'] not in {'queued', 'running'}:
                    break
                time.sleep(0.03)
            self.assertEqual(job['status'], 'passed', job)
            if 'qualification_case' in job:
                from ub_execute.qualification import command_result
                observed = copy.deepcopy(job['report'])
                command_result(job)
                self.assertEqual(job['report'], observed)

    def test_retry_extension_preserves_history_and_other_limits(self):
        run, old = self.exhaust()
        before = self.runtime.task_context(run['id'], 'add')
        with self.assertRaisesRegex(WorkflowError, 'attempt limit'):
            self.claim(run, 'replacement')
        record = self.extend(run, old)
        self.assertEqual((record['before_limit'], record['after_limit']), (1, 2))
        self.assertEqual(record['attempt_ids'], [old['id']])
        self.assertEqual(self.runtime.run_status(run['id'])['status'], 'active')
        self.runtime = Runtime(self.state)
        replacement = self.claim(run, 'replacement-2')
        self.assertNotEqual(old['worktree'], replacement['worktree'])
        self.assertTrue(Path(old['worktree']).exists())
        after = self.runtime.task_context(run['id'], 'add')
        for field in ['checks', 'scope', 'requirements', 'acceptance', 'depends_on', 'generation']:
            self.assertEqual(before['task'][field], after['task'][field])
        with self.runtime.store.read() as db:
            saved = self.runtime.store.get(db, 'run', run['id'])
            self.assertEqual(saved['bundle']['max_attempts'], 1)
        self.runtime.task_abandon(run['id'], replacement['id'], 'Preserve the replacement.')
        with self.assertRaisesRegex(WorkflowError, 'attempt limit'):
            self.claim(run, 'over-budget')

    def test_extensions_are_bounded_authorized_and_compare_current_state(self):
        run, attempt = self.exhaust()
        for changes in [dict(additional_attempts=0), dict(additional_attempts=True), dict(additional_attempts=4),
                        dict(expected_limit=2), dict(expected_attempts=[]), dict(authorization=''), dict(diagnosis=' ')]:
            with self.subTest(changes=changes), self.assertRaises(WorkflowError):
                self.extend(run, attempt, **changes)
        self.assertEqual(self.runtime.task_context(run['id'], 'add')['task'].get('attempt_limit'), None)

    def test_concurrent_extension_commits_once(self):
        run, attempt = self.exhaust()
        def apply(_):
            try:
                return self.extend(run, attempt)
            except WorkflowError:
                return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(apply, range(2)))
        self.assertEqual(sum(item is not None for item in results), 1)

    def test_dispatch_preflight_reports_exhaustion_without_mutation(self):
        run, attempt = self.exhaust()
        with self.runtime.store.read() as db:
            before = db.execute('SELECT * FROM objects').fetchall()
        report = self.runtime.task_dispatch_ready(run['id'], 'add')
        self.assertFalse(report['ready'])
        self.assertEqual(report['attempt_budget'], {'used': 1, 'limit': 1, 'remaining': 0})
        self.assertIn('attempt_limit_reached', [item['code'] for item in report['blockers']])
        status = self.runtime.workflow_status(run['id'], 'add')
        self.assertIn('attempt_limit_reached', [item['code'] for item in status['blockers']])
        self.assertNotEqual(status['next_action']['tool'], 'agent_requirements')
        with self.runtime.store.read() as db:
            self.assertEqual(before, db.execute('SELECT * FROM objects').fetchall())
        self.extend(run, attempt)
        self.assertTrue(self.runtime.task_dispatch_ready(run['id'], 'add')['ready'])

    def test_dispatch_reports_pause_and_dependencies_before_spawning(self):
        self.bundle['tasks'].append(dict(id='later', title='Dependent task', requirements=['REQ-1'],
                                        acceptance=['Use the sum.'], depends_on=['add'], scope=['later.py'],
                                        test_paths=['tests/'], checks=['test']))
        run = self.create()
        report = self.runtime.task_dispatch_ready(run['id'], 'later')
        self.assertIn('dependency_pending', [item['code'] for item in report['blockers']])
        self.runtime.run_control(run['id'], 'pause', 'Honor the user pause.')
        self.assertIn('run_not_active', [item['code'] for item in self.runtime.task_dispatch_ready(run['id'], 'add')['blockers']])

    def test_qualification_requires_all_current_checks_and_independent_review(self):
        run = self.prepare_qualification()
        original = (self.state / 'runs' / run['id'] / 'bundle.json').read_bytes()
        record = self.configure(run)
        self.assertEqual(record['qualification']['cases'], ['local', 'offline'])
        attempt = self.claim(run)
        with self.assertRaisesRegex(WorkflowError, 'Current passing evidence'):
            self.runtime.task_submit(run['id'], attempt['id'], 'Reject missing qualification execution.')
        self.qualification_checks(run, attempt)
        self.assertTrue(self.runtime.task_readiness(run['id'], attempt['id'])['ready'])
        self.runtime.task_submit(run['id'], attempt['id'], 'Submit current unchanged-source evidence.')
        with self.assertRaisesRegex(WorkflowError, 'independent review'):
            self.runtime.task_accept(run['id'], attempt['id'], 'Reject missing independent review.')
        self.review(run, attempt)
        self.runtime.task_accept(run['id'], attempt['id'], 'Accept only the local evidence task.')
        self.runtime.task_integrate(run['id'], 'add', 'Integrate the evidence-only task without source commits.')
        self.assertEqual(fixture.git(run['worktree'], 'rev-parse', 'HEAD'), run['integration_commit'])
        self.assertEqual(self.runtime.task_context(run['id'], 'add')['task']['status'], 'integrated')
        self.assertEqual(original, (self.state / 'runs' / run['id'] / 'bundle.json').read_bytes())
        self.assertFalse(json.loads((Path(run['worktree']) / 'manifest.json').read_text())['active'])

    def test_qualification_rejects_omitted_cases_and_unsafe_paths(self):
        run = self.prepare_qualification()
        for config in [dict(manifest='../outside', milestone='Q-safe', cases={}),
                       dict(manifest='manifest.json', milestone='Q-safe', cases={}),
                       dict(manifest='manifest.json', milestone='unknown', cases={})]:
            with self.assertRaises(WorkflowError):
                self.configure(run, config=config)
        self.assertNotIn('qualification', self.runtime.task_context(run['id'], 'add')['task'])

    def test_qualification_cannot_accept_source_changes_or_old_attempt_jobs(self):
        run = self.prepare_qualification()
        self.configure(run)
        old = self.claim(run)
        self.qualification_checks(run, old)
        self.runtime.task_abandon(run['id'], old['id'], 'Preserve historical qualification evidence.')
        attempt = self.claim(run, 'second-worker')
        with self.assertRaisesRegex(WorkflowError, 'Current passing evidence'):
            self.runtime.task_submit(run['id'], attempt['id'], 'Reject evidence from the abandoned attempt.')
        tree = Path(attempt['worktree'])
        (tree / 'calc.py').write_text('def add(a, b):\n    return a + b\n')
        fixture.git(tree, 'add', '.')
        fixture.git(tree, 'commit', '-qm', 'Attempt source changes in an evidence task')
        with self.assertRaisesRegex(WorkflowError, 'unchanged'):
            self.runtime.task_submit(run['id'], attempt['id'], 'Reject source edits in qualification mode.')

    def test_qualification_integration_rechecks_current_evidence(self):
        run = self.prepare_qualification()
        self.configure(run)
        attempt = self.claim(run)
        self.qualification_checks(run, attempt)
        self.runtime.task_submit(run['id'], attempt['id'], 'Submit local evidence.')
        self.review(run, attempt)
        self.runtime.task_accept(run['id'], attempt['id'], 'Accept the checked revision.')
        with self.runtime.store.transaction() as db:
            jobs = self.runtime.store.list_jobs(db, run['id'], attempt_id=attempt['id'])
            jobs[-1]['runner_fingerprint'] = 'retired-runtime'
            self.runtime.store.put(db, 'job', jobs[-1])
        with self.assertRaisesRegex(WorkflowError, 'Current passing evidence'):
            self.runtime.task_integrate(run['id'], 'add', 'Reject stale runtime evidence.')

    def test_legacy_submission_still_requires_changes_and_tdd(self):
        run = self.create()
        attempt = self.claim(run)
        with self.assertRaisesRegex(WorkflowError, 'no changes'):
            self.runtime.task_submit(run['id'], attempt['id'], 'Keep the coding submission gate.')

    def test_qualification_reports_reject_false_success_and_skipped_assertions(self):
        from ub_execute.qualification import command_result
        directory = self.root / 'report'
        directory.mkdir()
        valid = dict(version=1, tool='qualification', case='local', status='passed', executed=True,
                     assertions=dict(passed=1, failed=0, skipped=0), qualification_status='not_qualified')
        variants = [dict(case='other'), dict(executed=False), dict(qualification_status='qualified'),
                    dict(assertions=dict(passed=0, failed=0, skipped=0)),
                    dict(assertions=dict(passed=1, failed=0, skipped=1)),
                    dict(assertions=dict(passed=True, failed=0, skipped=0)), dict(version=True)]
        for changes in variants:
            with self.subTest(changes=changes):
                (directory / 'stdout.log').write_text(json.dumps({**valid, **changes}))
                job = dict(qualification_case='local', directory=str(directory), status='passed', exit_code=0)
                command_result(job)
                self.assertEqual(job['status'], 'error')
        (directory / 'stdout.log').write_text(json.dumps(valid))
        job = dict(qualification_case='local', directory=str(directory), status='failed', exit_code=1)
        command_result(job)
        self.assertEqual(job['status'], 'error')
        for status in ['failed', 'error', 'unsupported', 'skipped', 'incomplete']:
            with self.subTest(status=status):
                (directory / 'stdout.log').write_text(json.dumps({**valid, 'status': status}))
                job = dict(qualification_case='local', directory=str(directory), status='passed', exit_code=0)
                command_result(job)
                self.assertNotEqual(job['status'], 'passed')

    def test_running_recovery_and_unexhausted_extensions_are_rejected(self):
        run = self.create()
        attempt = self.claim(run)
        with self.assertRaises(WorkflowError):
            self.extend(run, attempt, expected_limit=3)
        self.runtime.task_abandon(run['id'], attempt['id'], 'Preserve the single prior attempt.')
        with self.assertRaisesRegex(WorkflowError, 'remaining attempt budget'):
            self.extend(run, attempt, expected_limit=3)
        self.runtime.run_control(run['id'], 'pause', 'Pause before recovery.')
        with self.assertRaisesRegex(WorkflowError, 'paused'):
            self.extend(run, attempt, expected_limit=3)

    def test_qualification_must_revalidate_the_combined_revision(self):
        run = self.prepare_qualification()
        self.configure(run)
        attempt = self.claim(run)
        self.qualification_checks(run, attempt)
        self.runtime.task_submit(run['id'], attempt['id'], 'Submit local evidence.')
        self.review(run, attempt)
        self.runtime.task_accept(run['id'], attempt['id'], 'Accept the observed revision.')
        with self.runtime.store.transaction() as db:
            saved = self.runtime.store.get(db, 'run', run['id'])
            saved['integration_commit'] = 'changed-integration-revision'
            self.runtime.store.put(db, 'run', saved)
        with self.assertRaises(WorkflowError):
            self.runtime.task_integrate(run['id'], 'add', 'Reject qualification for a different revision.')

    def test_qualification_configuration_is_one_time_and_preserves_coding_contract(self):
        run = self.prepare_qualification()
        before = self.runtime.task_context(run['id'], 'add')['task']
        self.configure(run)
        after = self.runtime.task_context(run['id'], 'add')['task']
        for field in ['checks', 'requirements', 'scope', 'test_paths', 'acceptance', 'depends_on', 'attempts', 'generation']:
            self.assertEqual(before[field], after[field])
        with self.assertRaisesRegex(WorkflowError, 'already configured'):
            self.configure(run)

    def test_unittest_case_loads_only_its_exact_registered_file(self):
        nested = self.repo / 'tests/nested'
        nested.mkdir(parents=True)
        (nested / '__init__.py').write_text('')
        (nested / 'test_local.py').write_text('import unittest\nclass Wrong(unittest.TestCase):\n    def test_wrong(self):\n        self.fail("The registered case must not execute this file.")\n')
        run = self.prepare_qualification()
        self.configure(run)
        attempt = self.claim(run)
        job = self.runtime.check_start(run['id'], 'qualification-0', 'quality', 'Execute only the exact registered test file.', attempt['id'])
        import time
        for _ in range(200):
            job = self.runtime.job_status(job['id'])
            if job['status'] not in {'queued', 'running'}:
                break
            time.sleep(0.03)
        self.assertEqual(job['status'], 'passed', job)
        self.assertEqual(job['report']['tests']['passed'], 1)

    def test_real_cargo_cases_run_offline_with_derived_test_counts(self):
        self.prepare_qualification()
        (self.repo / 'Cargo.toml').write_text('[package]\nname="qual-fixture"\nversion="0.1.0"\nedition="2021"\n')
        for case in ['local', 'offline']:
            (self.repo / f'tests/{case}.rs').write_text('#[test]\nfn existing() { assert_eq!(2 + 3, 5); }\n')
        subprocess.run(['cargo', 'generate-lockfile', '--offline'], cwd=self.repo, check=True, capture_output=True)
        fixture.git(self.repo, 'add', '.')
        fixture.git(self.repo, 'commit', '-qm', 'Register actual offline Rust qualification cases')
        run = self.create()
        cases = {case: dict(runner='cargo_test', package='qual-fixture', features=[], timeout_seconds=60)
                 for case in ['local', 'offline']}
        self.configure(run, config=dict(manifest='manifest.json', milestone='Q-safe', cases=cases))
        attempt = self.claim(run)
        self.qualification_checks(run, attempt)
        with self.runtime.store.read() as db:
            jobs = [job for job in self.runtime.store.list_jobs(db, run['id'], attempt_id=attempt['id'])
                    if 'qualification_case' in job]
        self.assertEqual(len(jobs), 2)
        self.assertTrue(all(job['report']['tests'] == dict(passed=1, failed=0, skipped=0) for job in jobs))

    def test_qualification_cannot_register_a_child_authored_success_command(self):
        run = self.prepare_qualification()
        cases = {case: dict(runner='unittest', test_path=f'tests/test_{case}.py', argv=['python3', '-c', 'print("passed")'])
                 for case in ['local', 'offline']}
        with self.assertRaisesRegex(WorkflowError, 'unknown fields'):
            self.configure(run, config=dict(manifest='manifest.json', milestone='Q-safe', cases=cases))

    def test_runner_summaries_reject_empty_skipped_and_expected_failures(self):
        from ub_execute.qualification_runners import _counts, _status
        for summary in ['Ran 0 tests in 0.0s\n\nOK\n', 'Ran 1 test in 0.0s\n\nOK (skipped=1)\n',
                        'Ran 1 test in 0.0s\n\nOK (expected failures=1)\n',
                        'Ran 1 test in 0.0s\n\nFAILED (unexpected successes=1)\n']:
            with self.subTest(summary=summary):
                self.assertNotEqual(_status(dict(exit_code=0), _counts('unittest', '', summary)), 'passed')
        counts = _counts('cargo_test', 'test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.0s\n', '')
        self.assertEqual(_status(dict(exit_code=0), counts), 'unsupported')

    def test_qualification_refresh_preserves_prior_audit_record(self):
        run = self.prepare_qualification()
        old = self.configure(run)
        new = self.configure(run, expected_qualification=old['id'])
        self.assertNotEqual(old['id'], new['id'])
        self.assertEqual(new['previous_qualification'], old['id'])
        with self.runtime.store.read() as db:
            self.assertEqual(self.runtime.store.get(db, 'qualification_config', old['id']), old)

    def test_changed_integration_requires_qualification_plan_refresh_before_dispatch(self):
        run = self.prepare_qualification()
        old = self.configure(run)
        tree = Path(run['worktree'])
        (tree / 'another.py').write_text('VALUE = 1\n')
        fixture.git(tree, 'add', '.')
        fixture.git(tree, 'commit', '-qm', 'Integrate another approved task')
        with self.runtime.store.transaction() as db:
            saved = self.runtime.store.get(db, 'run', run['id'])
            saved['integration_commit'] = fixture.git(tree, 'rev-parse', 'HEAD')
            self.runtime.store.put(db, 'run', saved)
        self.assertIn('qualification_plan_stale', [item['code'] for item in self.runtime.task_dispatch_ready(run['id'], 'add')['blockers']])
        with self.assertRaisesRegex(WorkflowError, 'plan is stale'):
            self.claim(run)
        self.configure(run, expected_qualification=old['id'])
        self.assertTrue(self.runtime.task_dispatch_ready(run['id'], 'add')['ready'])

    def test_dispatch_resource_and_model_blockers_are_visible(self):
        run = self.create()
        with self.runtime.store.transaction() as db:
            saved = self.runtime.store.get(db, 'run', run['id'])
            saved['bundle']['model_policy']['implementation'] = 'unavailable-model'
            saved['workspace_id'] = 'parent'
            self.runtime.store.put(db, 'run', saved)
            self.runtime.store.put(db, 'parent_workspace', dict(id='parent', status='needs_attention'))
            self.runtime.store.put(db, 'cleanup_lease', dict(id='cleanup', run_id=run['id'], active=True))
        codes = {item['code'] for item in self.runtime.task_dispatch_ready(run['id'], 'add')['blockers']}
        self.assertTrue({'model_unavailable', 'parent_workspace_not_ready', 'cleanup_lease_active'} <= codes)

    def test_unrecorded_retry_and_qualification_flags_cannot_bypass_gates(self):
        run, attempt = self.exhaust()
        with self.runtime.store.transaction() as db:
            task = self.runtime._task(db, run['id'], 'add')
            task['attempt_limit'] = 50
            self.runtime.store.put(db, 'task', task)
        with self.assertRaisesRegex(WorkflowError, 'attempt limit'):
            self.claim(run, 'unrecorded-retry')
        self.assertEqual(self.runtime.task_dispatch_ready(run['id'], 'add')['attempt_budget']['limit'], 1)

    def test_dispatch_preflight_rejects_a_changed_qualification_audit(self):
        run = self.prepare_qualification()
        self.configure(run)
        with self.runtime.store.transaction() as db:
            task = self.runtime._task(db, run['id'], 'add')
            task['qualification']['requirements'] = ['unapproved-requirement']
            self.runtime.store.put(db, 'task', task)
        report = self.runtime.task_dispatch_ready(run['id'], 'add')
        self.assertFalse(report['ready'])
        self.assertIn('qualification_registration_invalid', [item['code'] for item in report['blockers']])
        with self.assertRaisesRegex(WorkflowError, 'audit record'):
            self.claim(run)

    def test_qualification_cargo_environment_keeps_execution_offline(self):
        from ub_execute.qualification import command_environment
        cache = str(self.state / 'cargo-home')
        target = str(self.state / 'cargo-target')
        job = dict(qualification_case='local', check=dict(qualification_runner='cargo_test',
                   qualification_cargo_home=cache, qualification_cargo_target_dir=target))
        environment = {'CARGO_NET_OFFLINE': 'false'}
        command_environment(job, environment)
        self.assertEqual(environment['CARGO_NET_OFFLINE'], 'true')
        self.assertEqual(environment['CARGO_NET_RETRY'], '0')
        self.assertEqual(environment['CARGO_HOME'], cache)
        self.assertEqual(environment['CARGO_TARGET_DIR'], target)

    def test_unknown_qualification_check_keeps_the_legacy_error(self):
        run = self.create()
        for attempt in [None, 'missing-attempt']:
            with self.subTest(attempt=attempt), self.assertRaisesRegex(WorkflowError, '^Unknown check ID\\.$'):
                self.runtime.check_start(run['id'], 'qualification-unknown', 'quality', 'Keep the legacy unknown-check error.', attempt)

    def test_original_catalog_is_unchanged(self):
        definitions = tools.catalog()
        self.assertEqual([item['name'] for item in definitions[47:50]],
                         ['task_attempt_extend', 'task_qualification_configure', 'task_dispatch_ready'])
        digest = hashlib.sha256(json.dumps(definitions[:47], sort_keys=True).encode()).hexdigest()
        self.assertEqual(digest, '62b635ed0108cffd91d3f3a1b70806f161fc4e00a7df7d5c47d7f38473d0f0f4')
