import importlib
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from ub_execute.runtime import Runtime
from ub_execute.store import WorkflowError
from ub_execute.processes import held_lock


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args], text=True).strip()


class ParentTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'parent'
        self.repo.mkdir()
        git(self.repo, 'init', '-q')
        git(self.repo, 'config', 'user.email', 'test@example.invalid')
        git(self.repo, 'config', 'user.name', 'Parent Test')
        (self.repo / '.gitignore').write_text('node_modules\n.env*\n.ub-parent\n.next\n')
        (self.repo / 'package.json').write_text('{"name":"app","dependencies":{}}')
        (self.repo / 'package-lock.json').write_text('{"lockfileVersion":3}')
        (self.repo / 'app.js').write_text('module.exports = "parent";')
        (self.repo / 'node_modules').mkdir()
        (self.repo / '.env').write_text('DATABASE_URL=owner-secret\nADMIN_TOKEN=secret\n')
        git(self.repo, 'add', '.')
        git(self.repo, 'commit', '-qm', 'Prepare the parent')
        self.runtime = Runtime(self.root / 'state')
        try:
            module = importlib.import_module('ub_execute.parent')
        except ModuleNotFoundError:
            module = None
        self.assertIsNotNone(module, 'The parent attachment API must create a controlled child environment.')
        self.manager = module.ParentManager(self.runtime)

    def attach(self, **config):
        return self.manager.attach(str(self.repo), config, 'Attach the prepared environment.')

    def child(self, workspace):
        path = self.root / ('child-' + str(len(list(self.root.glob('child-*')))))
        git(self.repo, 'worktree', 'add', '-qb', path.name, str(path), 'HEAD')
        run = {'id':'run-one', 'workspace_id':workspace['id'], 'worktree':str(self.repo)}
        attempt = {'id':path.name, 'run_id':run['id'], 'worktree':str(path), 'base_commit':git(path,'rev-parse','HEAD')}
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'run', run)
            self.manager.prepare_child(db, run, attempt)
            self.runtime.store.put(db, 'attempt', attempt)
        return run, attempt, path

    def test_child_borrows_dependencies_and_uses_its_own_source(self):
        workspace = self.attach()
        run, attempt, child = self.child(workspace)
        self.assertEqual((child / 'node_modules').resolve(), (self.repo / 'node_modules').resolve())
        (child / 'app.js').write_text('module.exports = "child";')
        output = subprocess.check_output(['node', '-e', 'process.stdout.write(require("./app.js"))'], cwd=child, text=True)
        self.assertEqual(output, 'child')
        environment = self.manager.worker_environment({'run_id':run['id'], 'attempt_id':attempt['id']}, {'DATABASE_URL':'owner', 'ADMIN_TOKEN':'owner', 'PATH':os.environ['PATH']})
        self.assertNotIn('DATABASE_URL', environment)
        self.assertNotIn('ADMIN_TOKEN', environment)
        self.assertTrue(environment['NEXT_BUILD_DIR'].startswith(str(child.resolve())))
        envfile = child / '.ub-parent' / 'worker.env.json'
        self.assertEqual(envfile.stat().st_mode & 0o777, 0o600)
        self.assertEqual(git(child, 'check-ignore', str(envfile)), str(envfile))
        self.assertNotIn('secret', json.dumps(self.manager.context(workspace['id'])))

    def test_attachment_rejects_workspace_dependencies_that_resolve_parent_code(self):
        (self.repo / 'package.json').write_text('{"workspaces":["packages/*"]}')
        git(self.repo,'add','package.json')
        git(self.repo,'commit','-qm','Add linked packages')
        with self.assertRaisesRegex(WorkflowError, 'workspace|local package'):
            self.attach()

    def test_child_rejects_changed_manifest_and_existing_dependency_target(self):
        workspace = self.attach()
        run, attempt, child = self.child(workspace)
        (child / 'package.json').write_text('{"dependencies":{"other":"1"}}')
        with self.runtime.store.transaction() as db:
            with self.assertRaisesRegex(WorkflowError, 'manifest|dependency'):
                self.manager.prepare_child(db, run, attempt)
        (child / 'package.json').write_bytes((self.repo / 'package.json').read_bytes())
        (child / 'node_modules').unlink()
        (child / 'node_modules').mkdir()
        with self.runtime.store.transaction() as db:
            with self.assertRaisesRegex(WorkflowError, 'overwrite|exists'):
                self.manager.prepare_child(db, run, attempt)

    def test_changed_parent_dependency_invalidates_only_affected_evidence(self):
        workspace = self.attach()
        run, attempt, child = self.child(workspace)
        with self.runtime.store.transaction() as db:
            pure = self.manager.environment_evidence(db, run, attempt, [])
            dependency = self.manager.environment_evidence(db, run, attempt, ['dependencies'])
        (self.repo / 'package-lock.json').write_text('{"lockfileVersion":4}')
        with self.runtime.store.transaction() as db:
            self.assertTrue(self.manager.validate_evidence(db, run, pure))
            self.assertFalse(self.manager.validate_evidence(db, run, dependency))

    def test_dirty_refresh_preserves_child_and_release_preserves_parent(self):
        workspace = self.attach()
        run, attempt, child = self.child(workspace)
        (child / 'app.js').write_text('dirty child')
        with self.assertRaisesRegex(WorkflowError, 'uncommitted|dirty|changes'):
            self.manager.refresh(run['id'], attempt['id'], 'Refresh the child.')
        self.assertEqual((child / 'app.js').read_text(), 'dirty child')
        with self.runtime.store.transaction() as db:
            result = self.manager.release_child(db, attempt)
        self.assertTrue((self.repo / 'node_modules').is_dir())
        self.assertTrue((self.repo / '.env').is_file())
        self.assertEqual(result['released'], True)

    def test_dependency_reader_blocks_shared_dependency_transition(self):
        workspace = self.attach()
        run, attempt, child = self.child(workspace)
        job = {'id':'job-one','run_id':run['id'],'attempt_id':attempt['id'],'check':{'environment_dependencies':['dependencies']}}
        with self.runtime.store.transaction() as db:
            self.manager.acquire_check(db, run, job, attempt)
        self.addCleanup(self.manager.leases.release,job['environment_lease_id'])
        (self.repo / 'package-lock.json').write_text('changed')
        git(self.repo,'add','package-lock.json')
        git(self.repo,'commit','-qm','Update the dependency manifest')
        with self.assertRaisesRegex(WorkflowError, 'lease|reader|active'):
            self.manager.attach(str(self.repo), {}, 'Update the dependency generation.')
        with self.runtime.store.transaction() as db:
            self.manager.release_check(db, job)

    def test_children_receive_distinct_ports_and_http_evidence_tracks_child(self):
        workspace = self.attach(app={'port':43000,'port_count':100,'origin':'http://127.0.0.1:43000'})
        run, first, child = self.child(workspace)
        _, second, _ = self.child(workspace)
        self.addCleanup(self.manager.leases.release,first['parent_environment']['app']['lease_id'])
        self.addCleanup(self.manager.leases.release,second['parent_environment']['app']['lease_id'])
        self.assertNotEqual(first['parent_environment']['app']['port'],second['parent_environment']['app']['port'])
        first['app_server'] = {'id':'owned-server','origin':first['parent_environment']['app']['origin']}
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db,'attempt',first)
            evidence = self.manager.environment_evidence(db,run,first,['http'])
            self.assertTrue(self.manager.validate_evidence(db,run,evidence))
            first['app_server']['id'] = 'replacement'
            self.runtime.store.put(db,'attempt',first)
            self.assertFalse(self.manager.validate_evidence(db,run,evidence))

    def test_refresh_updates_integration_base_after_clean_git_reconciliation(self):
        workspace = self.attach()
        run, attempt, child = self.child(workspace)
        original = attempt['base_commit']
        (self.repo / 'integrated.js').write_text('module.exports = 1;')
        git(self.repo,'add','integrated.js')
        git(self.repo,'commit','-qm','Integrate another task')
        parent_head = git(self.repo,'rev-parse','HEAD')
        git(child,'merge','--ff-only',parent_head)
        self.manager.refresh(run['id'],attempt['id'],'Adopt the reconciled parent commit.')
        with self.runtime.store.transaction() as db:
            refreshed = self.runtime.store.get(db,'attempt',attempt['id'])
        self.assertEqual(refreshed['base_commit'],parent_head)
        self.assertEqual(refreshed['original_base_commit'],original)

    def test_coordinator_reconcile_adopts_only_verified_out_of_band_schema(self):
        workspace = self.attach()
        old, actual = 'old-fingerprint', 'actual-fingerprint'
        identity = {'host':'127.0.0.1','port':5432,'database':'test'}
        with self.runtime.store.transaction() as db:
            record = self.runtime.store.get(db, 'parent_workspace', workspace['id'])
            record.update(schema_fingerprint=old, database_identity=identity)
            self.runtime.store.put(db, 'parent_workspace', record)
        config_path = self.root / 'state' / 'parents' / workspace['id'] / 'config.json'
        config = json.loads(config_path.read_text())
        config['database'] = {'expected_identity':identity}
        config_path.write_text(json.dumps(config))
        capability = (config_path.parent / 'coordinator.capability').read_text().strip()
        verified = {'identity':identity, 'schema_fingerprint':actual, 'worker_restricted':True, 'hazards':[]}
        with patch('ub_execute.parent.inspect_database', return_value=verified):
            result = self.manager.reconcile(workspace['id'], capability, old, actual, [], True, 'Adopt the inspected schema.')
        self.assertEqual(result['schema_fingerprint'], actual)
        self.assertEqual(result['schema_generation'], workspace['schema_generation'] + 1)
        with self.runtime.store.transaction() as db:
            event = db.execute("SELECT action, data FROM events WHERE run_id=? ORDER BY time DESC LIMIT 1", (workspace['id'],)).fetchone()
        self.assertEqual(event[0], 'schema_reconciled')
        audit = json.loads(event[1])
        self.assertEqual(audit['native_writers_stopped'], True)
        self.assertEqual(audit['stopped_attempt_ids'], [])

    def test_coordinator_reconcile_rejects_wrong_expected_fingerprint(self):
        workspace = self.attach()
        identity = {'host':'127.0.0.1','port':5432,'database':'test'}
        with self.runtime.store.transaction() as db:
            record = self.runtime.store.get(db, 'parent_workspace', workspace['id'])
            record.update(schema_fingerprint='recorded', database_identity=identity)
            self.runtime.store.put(db, 'parent_workspace', record)
        config_path = self.root / 'state' / 'parents' / workspace['id'] / 'config.json'
        config = json.loads(config_path.read_text())
        config['database'] = {'expected_identity':identity}
        config_path.write_text(json.dumps(config))
        capability = (config_path.parent / 'coordinator.capability').read_text().strip()
        with self.assertRaisesRegex(WorkflowError, 'expected prior fingerprint'):
            self.manager.reconcile(workspace['id'], capability, 'wrong', 'actual', [], True, 'Reconcile safely.')

    def _rebind_fixture(self):
        workspace = self.attach()
        suffix = hashlib.sha256(str(self.root).encode()).hexdigest()[:8]
        source = {'host':'127.0.0.1','port':5432,'database':'source_' + suffix}
        target = {'host':'127.0.0.1','port':5432,'database':'target_' + suffix}
        config_path = self.root / 'state' / 'parents' / workspace['id'] / 'config.json'
        config = json.loads(config_path.read_text())
        config['database'] = {'expected_identity':source,'admin_env_file':str(self.root / 'source.env')}
        config_path.write_text(json.dumps(config))
        config_path.chmod(0o600)
        with self.runtime.store.transaction() as db:
            current = self.runtime.store.get(db, 'parent_workspace', workspace['id'])
            current.update(database_identity=source, schema_fingerprint='source-schema')
            self.runtime.store.put(db, 'parent_workspace', current)
            run = {'id':'preserved-run','workspace_id':workspace['id'],'status':'paused','integration_commit':'saved-commit'}
            self.runtime.store.put(db, 'run', run)
            self.runtime.store.put(db, 'attempt', {'id':'preserved-attempt','run_id':'preserved-run',
                                                    'status':'running','candidate_commit':'saved-candidate'})
        capability = (config_path.parent / 'coordinator.capability').read_text().strip()
        target_worker = self.root / 'target-worker.json'
        target_worker.write_text(json.dumps({'DATABASE_URL':f"postgresql://worker:private@127.0.0.1:5432/{target['database']}"}))
        target_worker.chmod(0o600)
        target_admin = self.root / 'target-admin.json'
        target_admin.write_text(json.dumps({'DATABASE_URL':f"postgresql://owner:private@127.0.0.1:5432/{target['database']}"}))
        target_admin.chmod(0o600)
        target_database = {'expected_identity':target,'admin_env_file':str(target_admin),
                           'worker_env_file':str(target_worker)}
        probes = {
            source['database']:{'identity':source,'schema_fingerprint':'source-schema','worker_restricted':True,'hazards':[]},
            target['database']:{'identity':target,'schema_fingerprint':'feature-schema','worker_restricted':True,'hazards':[]},
        }
        return workspace, source, target, capability, target_database, probes

    def test_database_rebind_updates_workspace_and_preserves_run_records(self):
        workspace, source, target, capability, target_database, probes = self._rebind_fixture()
        with patch('ub_execute.parent.inspect_database', side_effect=lambda config, _path: probes[config['expected_identity']['database']]):
            result = self.manager.rebind_database(workspace['id'], capability, source, 'source-schema', target_database,
                                                  target, 'feature-schema', ['preserved-attempt'], True,
                                                  'Use the cloned feature test database.')
        self.assertEqual(result['database_identity'], target)
        self.assertEqual(result['schema_fingerprint'], 'feature-schema')
        self.assertEqual(result['schema_generation'], workspace['schema_generation'] + 1)
        self.assertEqual(result['data_generation'], workspace['data_generation'] + 1)
        resource = self.manager._database_resource({'database_identity':target})
        self.assertEqual(result['data_generation'], self.manager.leases.data_generation(resource))
        self.assertEqual(self.manager.context(workspace['id'])['data_generation'], result['data_generation'])
        with self.runtime.store.transaction() as db:
            run = self.runtime.store.get(db, 'run', 'preserved-run')
            attempt = self.runtime.store.get(db, 'attempt', 'preserved-attempt')
            event = db.execute("SELECT action, data FROM events WHERE run_id=? ORDER BY sequence DESC LIMIT 1", (workspace['id'],)).fetchone()
        self.assertEqual(run['integration_commit'], 'saved-commit')
        self.assertEqual(run['status'], 'paused')
        self.assertEqual(attempt['status'], 'running')
        self.assertEqual(attempt['candidate_commit'], 'saved-candidate')
        self.assertEqual(event[0], 'workspace_database_rebound')
        self.assertNotIn('env_file', event[1])

    def test_database_rebind_rejects_unprepared_target_worker_before_intent(self):
        workspace, source, target, capability, target_database, probes = self._rebind_fixture()
        worker_file = Path(target_database['worker_env_file'])
        worker_file.chmod(0o644)
        with patch('ub_execute.parent.inspect_database', side_effect=lambda config, _path: probes[config['expected_identity']['database']]):
            with self.assertRaisesRegex(WorkflowError, 'private restricted worker'):
                self.manager.rebind_database(workspace['id'], capability, source, 'source-schema', target_database,
                                             target, 'feature-schema', [], True, 'Reject an unprepared target.')
        intent = self.root / 'state' / 'parents' / workspace['id'] / 'database-rebind.intent'
        self.assertFalse(intent.exists())
        self.assertEqual(self.manager.leases.active([self.manager._database_resource({'database_identity':source}),
                                                     self.manager._database_resource({'database_identity':target})]), [])

    def test_database_rebind_lock_serializes_same_workspace(self):
        workspace = self.attach()
        entered = threading.Event()

        def acquire_lock():
            with self.manager._database_rebind_lock(workspace['id']):
                entered.set()

        with self.manager._database_rebind_lock(workspace['id']):
            worker = threading.Thread(target=acquire_lock)
            worker.start()
            self.assertFalse(entered.wait(0.05))
        worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertTrue(entered.is_set())

    def test_database_rebind_recovers_after_config_swap_and_store_rollback(self):
        workspace, source, target, capability, target_database, probes = self._rebind_fixture()
        original_put = self.runtime.store.put
        did_fail = False

        def fail_after_config_write(db, kind, value):
            nonlocal did_fail
            if kind == 'parent_workspace' and value.get('database_identity') == target and not did_fail:
                did_fail = True
                raise RuntimeError('simulated coordinator crash')
            return original_put(db, kind, value)

        with patch('ub_execute.parent.inspect_database', side_effect=lambda config, _path: probes[config['expected_identity']['database']]), \
             patch.object(self.runtime.store, 'put', side_effect=fail_after_config_write):
            with self.assertRaisesRegex(RuntimeError, 'simulated coordinator crash'):
                self.manager.rebind_database(workspace['id'], capability, source, 'source-schema', target_database,
                                             target, 'feature-schema', ['preserved-attempt'], True,
                                             'Recover the private config swap.')
        intent = self.root / 'state' / 'parents' / workspace['id'] / 'database-rebind.intent'
        self.assertTrue(intent.is_file())
        saved_intent = intent.read_text()
        altered = json.loads(saved_intent)
        altered['target_fingerprint'] = 'unapproved-fingerprint'
        intent.write_text(json.dumps(altered))
        intent.chmod(0o600)
        with patch('ub_execute.parent.inspect_database', side_effect=lambda config, _path: probes[config['expected_identity']['database']]):
            with self.assertRaisesRegex(WorkflowError, 'intent digest'):
                self.manager.recover_database_rebind(workspace['id'], capability)
        intent.write_text(saved_intent)
        intent.chmod(0o600)
        with patch('ub_execute.parent.inspect_database', side_effect=lambda config, _path: probes[config['expected_identity']['database']]):
            result = self.manager.recover_database_rebind(workspace['id'], capability)
        self.assertEqual(result['database_identity'], target)
        resource = self.manager._database_resource({'database_identity':target})
        self.assertEqual(self.manager.leases.data_generation(resource), 1)
        self.assertEqual(self.manager.context(workspace['id'])['data_generation'], 1)
        self.assertFalse(intent.exists())

    def _reconcile_fixture(self):
        workspace = self.attach()
        old, actual = 'old-fingerprint', 'actual-fingerprint'
        identity = {'host':'127.0.0.1','port':5432,'database':'test'}
        with self.runtime.store.transaction() as db:
            record = self.runtime.store.get(db, 'parent_workspace', workspace['id'])
            record.update(schema_fingerprint=old, database_identity=identity)
            self.runtime.store.put(db, 'parent_workspace', record)
        config_path = self.root / 'state' / 'parents' / workspace['id'] / 'config.json'
        config = json.loads(config_path.read_text())
        config['database'] = {'expected_identity':identity}
        config_path.write_text(json.dumps(config))
        capability = (config_path.parent / 'coordinator.capability').read_text().strip()
        return workspace, old, actual, identity, capability

    def test_reconcile_requires_exact_stopped_attestations_for_active_and_paused_runs(self):
        workspace, old, actual, identity, capability = self._reconcile_fixture()
        attempts = [
            {'id':'active-attempt','run_id':'active-run','status':'running'},
            {'id':'paused-attempt','run_id':'paused-run','status':'submitted'},
        ]
        with self.runtime.store.transaction() as db:
            for run_id, status in [('active-run','active'),('paused-run','paused')]:
                self.runtime.store.put(db, 'run', {'id':run_id,'workspace_id':workspace['id'],'status':status})
            for attempt in attempts:
                self.runtime.store.put(db, 'attempt', attempt)
        verified = {'identity':identity, 'schema_fingerprint':actual, 'worker_restricted':True, 'hazards':[]}
        with patch('ub_execute.parent.inspect_database', return_value=verified):
            with self.assertRaisesRegex(WorkflowError, 'every nonterminal attempt'):
                self.manager.reconcile(workspace['id'], capability, old, actual, ['active-attempt'], True, 'Stop all native writers.')
            with self.assertRaisesRegex(WorkflowError, 'every nonterminal attempt'):
                self.manager.reconcile(workspace['id'], capability, old, actual, ['active-attempt','paused-attempt','extra'], True, 'Stop all native writers.')
            result = self.manager.reconcile(workspace['id'], capability, old, actual, ['active-attempt','paused-attempt'], True, 'Stop all native writers.')
        self.assertEqual(result['schema_generation'], workspace['schema_generation'] + 1)
        with self.runtime.store.transaction() as db:
            self.assertEqual(self.runtime.store.get(db, 'run', 'active-run')['status'], 'active')
            self.assertEqual(self.runtime.store.get(db, 'run', 'paused-run')['status'], 'paused')
            self.assertEqual(self.runtime.store.get(db, 'attempt', 'active-attempt')['status'], 'running')

    def test_reconcile_rejects_bad_capability_actual_identity_and_worker_role(self):
        workspace, old, actual, identity, capability = self._reconcile_fixture()
        valid = {'identity':identity, 'schema_fingerprint':actual, 'worker_restricted':True, 'hazards':[]}
        cases = [
            ('capability', 'wrong', valid, 'coordinator capability'),
            ('actual fingerprint', capability, {**valid,'schema_fingerprint':'different'}, 'supplied fingerprint'),
            ('identity', capability, {**valid,'identity':{'host':'wrong'}}, 'database identity'),
            ('worker privileges', capability, {**valid,'worker_restricted':False,'hazards':['CREATE']}, 'unsafe privileges'),
        ]
        for _, supplied_capability, probe, message in cases:
            with self.subTest(message=message), patch('ub_execute.parent.inspect_database', return_value=probe):
                with self.assertRaisesRegex(WorkflowError, message):
                    self.manager.reconcile(workspace['id'], supplied_capability, old, actual, [], True, 'Check all reconciliation guards.')

    def test_reconcile_rejects_held_worker_and_command_locks(self):
        workspace, old, actual, identity, capability = self._reconcile_fixture()
        verified = {'identity':identity, 'schema_fingerprint':actual, 'worker_restricted':True, 'hazards':[]}
        directory = self.root / 'job'
        directory.mkdir()
        with self.runtime.store.transaction() as db:
            self.runtime.store.put(db, 'run', {'id':'lock-run','workspace_id':workspace['id'],'status':'paused'})
            self.runtime.store.put(db, 'job', {'id':'lock-job','run_id':'lock-run','status':'completed','directory':str(directory)})
        for lock_name in ('worker.lock', 'command.lock'):
            with self.subTest(lock=lock_name), held_lock(directory / lock_name), patch('ub_execute.parent.inspect_database', return_value=verified):
                with self.assertRaisesRegex(WorkflowError, 'check worker is still active'):
                    self.manager.reconcile(workspace['id'], capability, old, actual, [], True, 'Check held locks.')

    def test_reconcile_rejects_a_conflicting_database_lease(self):
        workspace, old, actual, identity, capability = self._reconcile_fixture()
        with self.runtime.store.transaction() as db:
            workspace_record = self.runtime.store.get(db, 'parent_workspace', workspace['id'])
        resource = self.manager._database_resource(workspace_record)
        conflicting = self.manager.leases.acquire([(resource, 'exclusive')], {'run_id':'other-store','operation':'check'})
        self.addCleanup(self.manager.leases.release, conflicting)
        with patch('ub_execute.parent.inspect_database') as probe:
            with self.assertRaisesRegex(WorkflowError, 'active resource lease'):
                self.manager.reconcile(workspace['id'], capability, old, actual, [], True, 'Check conflicting lease.')
        probe.assert_not_called()
