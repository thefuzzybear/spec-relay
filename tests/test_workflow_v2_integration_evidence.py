"""Synthetic local Git checks for integrated-child bindings, not Newton evidence."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from ub_execute.workflow_v2.contracts import WorkflowError, digest_json
from ub_execute.workflow_v2.integration_evidence import (
    publish_integration_binding, request_id, validate_integration_plan,
    verify_integration_binding,
)
from ub_execute.workflow_v2.parent_coordinator import ParentCoordinator
from ub_execute.workflow_v2.parent_run import _publish


class IntegrationEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve() / 'repo'
        self.root.mkdir()
        (self.root / 'src').mkdir()
        (self.root / 'src/one.py').write_text('before = 1\n')
        self.git('init', '-q')
        self.git('config', 'user.name', 'Synthetic fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('add', 'src/one.py')
        self.git('commit', '-qm', 'baseline')
        self.baseline = self.git('rev-parse', 'HEAD')
        self.git('update-ref', 'refs/spec-relay/integration-test', self.baseline)

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], text=True).strip()

    def commit_tree(self, message, *parents):
        tree = self.git('write-tree')
        args = ['-c', 'user.name=Synthetic fixture', '-c', 'user.email=fixture@example.invalid',
                '-c', 'commit.gpgsign=false', 'commit-tree', tree]
        for parent in parents:
            args.extend(['-p', parent])
        args.extend(['-m', message])
        return self.git(*args)

    def test_scope_paths_include_both_sides_of_a_detected_rename(self):
        from ub_execute.workflow_v2.integration_evidence import _changed_paths
        self.git('config','diff.renames','true')
        self.git('mv','src/one.py','src/inside.py')
        renamed=self.commit_tree('rename into permitted destination',self.baseline)
        self.assertEqual(_changed_paths(str(self.root),self.baseline,renamed),
                         {'src/one.py','src/inside.py'})

    def make_parent(self, *, advance_ref=True):
        (self.root / 'src/one.py').write_text('after = 2\n')
        self.git('add', 'src/one.py')
        child = self.commit_tree('synthetic child', self.baseline)
        integrated = self.commit_tree('synthetic integrated', self.baseline, child)
        if advance_ref:
            self.git('update-ref', 'refs/spec-relay/integration-test', integrated, self.baseline)

        state = self.root / '.state/parent'
        state.mkdir(parents=True, mode=0o700)
        os.chmod(state, 0o700)
        package = {'repository_root': str(self.root),
                   'admission_inputs': {'baseline': {'git_sha': self.baseline},
                                        'policy': {'integration_ref': 'refs/spec-relay/integration-test'}},
                   'tasks': [{'id': 'A', 'scope': ['src/one.py']}]}
        workflow = {'workflow_hash': 'a' * 64,
                    'input': {'repository': {'base_revision': self.baseline}}}
        prepared = {'task_id': 'A', 'owner': 'owner-A', 'workflow': workflow}
        parent = SimpleNamespace(directory=state, package=package, prepared={'child-A': prepared}, children={})
        holder = {}
        coordinator = ParentCoordinator(
            str(state / 'parent.sqlite3'), [{'id': 'A', 'dependencies': [], 'paths': ['src/one.py']}],
            verify_completion=lambda task, owner, child, evidence:
            verify_integration_binding(holder['parent'], task, owner, child, evidence),
        )
        parent.coordinator = coordinator
        holder['parent'] = parent
        claim = coordinator.claim('A', 'owner-A', 'claim-A')
        coordinator.dispatch_intent('A', 'owner-A', claim['fence'], 'child-A')
        plan = {'task_id': 'A', 'owner': 'owner-A', 'fence': claim['fence'],
                'child_id': 'child-A', 'child_commit': child, 'expected_old': self.baseline,
                'ref': 'refs/spec-relay/integration-test', 'commit': integrated}
        status = {'complete': True, 'head': 'b' * 64, 'candidate': 'c' * 64}
        snapshot = {'manifest_sha256': 'd' * 64, 'source': {'commit': integrated},
                    'record_bindings': {'dependency_links_request_sha256': digest_json({})}}
        view = {'frozen_source': {'snapshot': snapshot}}
        evidence = {'workflow_hash': workflow['workflow_hash'], 'head': status['head'],
                    'candidate': status['candidate'], 'compiled_sha256': digest_json(workflow),
                    'snapshot_sha256': snapshot['manifest_sha256']}
        result = {'snapshot': snapshot, 'status': status, 'frozen_workflow': view, 'evidence': evidence}
        operation = request_id(plan)
        integration_dir = state / 'integrations'
        integration_dir.mkdir(mode=0o700)
        _publish(integration_dir / f'{operation}.json', plan)
        verified = {'plan_sha256': digest_json(plan), 'result': result}
        _publish(integration_dir / f'{operation}-verified.json', verified)
        self.addCleanup(coordinator.close)
        return parent, plan, result, evidence, view

    def frozen_gate(self):
        status = {'complete': True, 'head': 'b' * 64, 'candidate': 'c' * 64}
        return (patch('ub_execute.workflow_v2.frozen_workflow.validate_frozen_workflow', return_value=Path('/tmp')),
                patch('ub_execute.workflow_v2.frozen_workflow.frozen_status', return_value={'status': status}))

    def test_binding_requires_current_persisted_plan_result_and_real_git_scope(self):
        parent, plan, result, evidence, view = self.make_parent()
        validate, frozen = self.frozen_gate()
        with validate, frozen:
            parent.children['child-A'] = {'task_id': 'A', 'workflow': view}
            with self.assertRaisesRegex(WorkflowError, 'not verified'):
                parent.coordinator.accept('A', 'owner-A', plan['fence'], 'child-A', evidence)
            parent.children.clear()
            binding = publish_integration_binding(parent, plan, result)
            self.assertEqual(binding['source_commit'], plan['commit'])
            self.assertFalse(verify_integration_binding(parent, 'A', 'owner-A', 'child-A', evidence),
                             'Publication is allowed before parent.children is loaded.')
            parent.children['child-A'] = {'task_id': 'A', 'workflow': view}
            self.assertTrue(verify_integration_binding(parent, 'A', 'owner-A', 'child-A', evidence))
            parent.coordinator.accept('A', 'owner-A', plan['fence'], 'child-A', evidence)
            self.assertTrue(parent.coordinator.completion()['tasks_complete'])
            self.assertTrue(verify_integration_binding(parent, 'A', 'owner-A', 'child-A', evidence))
            self.assertFalse(verify_integration_binding(parent, 'A', 'other-owner', 'child-A', evidence))
            self.assertFalse(verify_integration_binding(parent, 'A', 'owner-A', 'child-A',
                                                        {**evidence, 'head': 'e' * 64}))

    def test_commit_scope_and_request_identity_are_enforced(self):
        parent, plan, result, _evidence, _view = self.make_parent()
        self.assertEqual(request_id(plan), request_id({key: value for key, value in plan.items()
                                                       if key != 'commit'}))
        self.assertNotEqual(request_id(plan), request_id({**plan, 'fence': plan['fence'] + 1}))
        (self.root / 'outside.txt').write_text('outside approved scope\n')
        self.git('add', 'outside.txt')
        child = self.commit_tree('out of scope child', self.baseline)
        integrated = self.commit_tree('out of scope integrated', self.baseline, child)
        self.git('update-ref', 'refs/spec-relay/integration-test', integrated)
        unsafe = {**plan, 'child_commit': child, 'commit': integrated}
        with self.assertRaisesRegex(WorkflowError, 'outside the canonical task scope'):
            publish_integration_binding(parent, unsafe, result)

    def test_preflight_accepts_valid_plan_before_cas_and_rejects_scope_and_lineage(self):
        parent, plan, _result, _evidence, _view = self.make_parent(advance_ref=False)
        self.assertEqual(validate_integration_plan(parent, plan), request_id(plan))
        self.assertEqual(self.git('rev-parse', 'refs/spec-relay/integration-test'), self.baseline)
        (self.root / 'outside.txt').write_text('out of scope\n')
        self.git('read-tree', self.baseline)
        self.git('add', 'outside.txt')
        out_of_scope_child = self.commit_tree('out of scope child', self.baseline)
        out_of_scope_merge = self.commit_tree('out of scope merge', self.baseline, out_of_scope_child)
        unsafe_scope = {**plan, 'child_commit': out_of_scope_child, 'commit': out_of_scope_merge}
        with self.assertRaisesRegex(WorkflowError, 'outside the canonical task scope'):
            validate_integration_plan(parent, unsafe_scope)
        self.assertEqual(self.git('rev-parse', 'refs/spec-relay/integration-test'), self.baseline)

        orphan_child = self.commit_tree('unbased child')
        unbased_merge = self.commit_tree('unbased merge', self.baseline, orphan_child)
        unsafe_lineage = {**plan, 'child_commit': orphan_child, 'commit': unbased_merge}
        with self.assertRaises(WorkflowError):
            validate_integration_plan(parent, unsafe_lineage)
        self.assertEqual(self.git('rev-parse', 'refs/spec-relay/integration-test'), self.baseline)

    def test_foreign_pre_advanced_ref_cannot_be_laundered_by_valid_child(self):
        parent, original_plan, result, _evidence, _view = self.make_parent(advance_ref=False)
        self.git('read-tree', self.baseline)
        (self.root / 'foreign.txt').write_text('foreign prefix\n')
        self.git('add', 'foreign.txt')
        foreign = self.commit_tree('foreign ref advance', self.baseline)
        self.git('read-tree', self.baseline)
        (self.root / 'src/one.py').write_text('legitimate child\n')
        self.git('add', 'src/one.py')
        child = self.commit_tree('legitimate child', self.baseline)
        tree = self.git('merge-tree', '--write-tree', foreign, child).splitlines()[0]
        merged = self.git('-c', 'user.name=Synthetic fixture', '-c', 'user.email=fixture@example.invalid',
                          '-c', 'commit.gpgsign=false', 'commit-tree', tree,
                          '-p', foreign, '-p', child, '-m', 'foreign plus legitimate child')
        plan = {**original_plan, 'child_commit': child, 'expected_old': foreign, 'commit': merged}
        self.git('update-ref', plan['ref'], foreign, self.baseline)
        with self.assertRaisesRegex(WorkflowError, 'recorded parent frontier'):
            validate_integration_plan(parent, plan)
        self.assertEqual(self.git('rev-parse', plan['ref']), foreign)

        integrations = parent.directory / 'integrations'
        operation = request_id(plan)
        _publish(integrations / f'{operation}.json', plan)
        _publish(integrations / f'{operation}-verified.json',
                 {'plan_sha256': digest_json(plan), 'result': result})
        self.git('update-ref', plan['ref'], merged, foreign)
        with self.assertRaisesRegex(WorkflowError, 'recorded parent frontier'):
            publish_integration_binding(parent, plan, result)
        self.assertEqual(self.git('rev-parse', plan['ref']), merged)

    def test_immutable_published_binding_rejects_changed_verified_record(self):
        parent, plan, result, evidence, view = self.make_parent()
        validate, frozen = self.frozen_gate()
        with validate, frozen:
            publish_integration_binding(parent, plan, result)
            parent.children['child-A'] = {'task_id': 'A', 'workflow': view}
            record = parent.directory / 'integrated-children' / (digest_json('child-A') + '.json')
            value = json.loads(record.read_text())
            value['owner'] = 'attacker'
            record.write_text(json.dumps(value))
            self.assertFalse(verify_integration_binding(parent, 'A', 'owner-A', 'child-A', evidence))


if __name__ == '__main__':
    unittest.main()
