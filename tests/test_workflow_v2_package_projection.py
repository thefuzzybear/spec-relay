"""Verify package projection validation without claiming execution authority."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract

from ub_execute.workflow_v2.contracts import WorkflowError
from ub_execute.workflow_v2.package_projection import validate_projections


class PackageProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.package = self.root / '.specs/example'
        self.package.mkdir(parents=True)
        self.spec = {'requirements': [{'id': 'R1', 'behavior': 'Run approved behavior.'}], 'decisions': []}
        self.pack = {'tasks': [{'id': 'A', 'requirementIds': ['R1'], 'dependencies': [],
                                'targetFiles': [{'path': 'src/a.py'}]}]}
        for name, value in [('spec.json', self.spec), ('tasks.json', self.pack)]:
            (self.package / name).write_text(json.dumps(value))
        sha = lambda name: hashlib.sha256((self.package / name).read_bytes()).hexdigest()
        self.projections = {'schema': 'bog-forge-v2-task-projections', 'version': 1,
                            'spec_sha256': sha('spec.json'), 'task_pack_sha256': sha('tasks.json'),
                            'inputs': {'A': {'spec': {'path': '.specs/example/spec.json', 'sha256': sha('spec.json')},
                                             'requirements': [{'id': 'R1', 'statement': 'Run approved behavior.'}],
                                             'tasks': [{'id': 'A', 'depends_on': [], 'requirement_ids': ['R1'], 'scope': ['src/a.py']}],
                                             'safeguards_profile': {'profile': 'explicit'}}}}

    def validate(self, value=None):
        with patch('ub_execute.workflow_v2.package_projection.compile_workflow', return_value={'workflow_hash': 'a' * 64}) as compiler:
            result = validate_projections(str(self.package), str(self.root), value or self.projections)
            self.assertEqual(compiler.call_count, 1)
            return result

    def test_validated_structure_does_not_grant_authority_or_claim_review(self):
        result = self.validate()
        self.assertEqual(result['status'], 'blocked_not_authorized')
        self.assertIs(result['authority_verified'], False)
        self.assertIs(result['semantic_oracle_review_verified'], False)
        self.assertIn('approval_envelope_not_verified', result['blocking_needs'])
        self.assertIn('semantic_links_not_verified', result['blocking_needs'])
        self.assertIn('path_checks_are_not_fenced', result['blocking_needs'])
        self.assertIn('handoff_missing', {item['code'] for item in result['readiness_blockers']})

    def rebind_pack(self):
        (self.package / 'tasks.json').write_text(json.dumps(self.pack))
        self.projections['task_pack_sha256'] = hashlib.sha256((self.package / 'tasks.json').read_bytes()).hexdigest()

    def test_separately_declared_tests_must_be_in_scope(self):
        self.pack['tasks'][0]['testFiles'] = [{'path': 'tests/test_a.py'}]
        self.pack['tasks'][0]['tdd'] = {'testFiles': [{'path': 'tests/test_b.py'}]}
        self.rebind_pack()
        with self.assertRaisesRegex(WorkflowError, 'scope differs'):
            self.validate()
        self.projections['inputs']['A']['tasks'][0]['scope'].extend(['tests/test_a.py', 'tests/test_b.py'])
        self.assertEqual(self.validate()['tasks'][0]['status'], 'structure_validated')

    def test_manual_task_is_reported_as_unsupported(self):
        self.pack['tasks'][0]['targetFiles'] = []
        self.pack['tasks'][0]['tdd'] = {'kind': 'manual'}
        self.rebind_pack()
        self.projections['inputs']['A'] = None
        with patch('ub_execute.workflow_v2.package_projection.compile_workflow') as compiler:
            result = validate_projections(str(self.package), str(self.root), self.projections)
        compiler.assert_not_called()
        self.assertEqual(result['tasks'][0]['status'], 'blocked')
        self.assertIn('manual_task_unsupported', {item['code'] for item in result['tasks'][0]['blockers']})

    def test_symlinked_test_target_is_rejected(self):
        with tempfile.TemporaryDirectory() as outside:
            (self.root / 'tests').symlink_to(outside, target_is_directory=True)
            self.pack['tasks'][0]['testFiles'] = [{'path': 'tests/test_a.py'}]
            self.rebind_pack()
            self.projections['inputs']['A']['tasks'][0]['scope'].append('tests/test_a.py')
            with self.assertRaisesRegex(WorkflowError, 'symlink target'):
                self.validate()

    def test_decision_blockers_survive_projection_validation(self):
        self.spec['decisions'] = [{'id': 'D8', 'status': 'open'}]
        (self.package / 'spec.json').write_text(json.dumps(self.spec))
        digest = hashlib.sha256((self.package / 'spec.json').read_bytes()).hexdigest()
        self.projections['spec_sha256'] = digest
        self.projections['inputs']['A']['spec']['sha256'] = digest
        result = self.validate()
        self.assertIn('D8', {item.get('decision_id') for item in result['readiness_blockers']})

    def test_target_swap_during_validation_is_detected(self):
        with tempfile.TemporaryDirectory() as outside:
            def swap(*args):
                (self.root / 'src').symlink_to(outside, target_is_directory=True)
                return {'workflow_hash': 'a' * 64}
            with patch('ub_execute.workflow_v2.package_projection.compile_workflow', side_effect=swap):
                with self.assertRaisesRegex(WorkflowError, 'readiness changed'):
                    validate_projections(str(self.package), str(self.root), self.projections)

    def test_separate_test_target_swap_during_validation_is_detected(self):
        self.pack['tasks'][0]['testFiles'] = [{'path': 'tests/test_a.py'}]
        self.rebind_pack()
        self.projections['inputs']['A']['tasks'][0]['scope'].append('tests/test_a.py')
        with tempfile.TemporaryDirectory() as outside:
            def swap(*args):
                (self.root / 'tests').symlink_to(outside, target_is_directory=True)
                return {'workflow_hash': 'a' * 64}
            with patch('ub_execute.workflow_v2.package_projection.compile_workflow', side_effect=swap):
                with self.assertRaisesRegex(WorkflowError, 'symlink target after validation'):
                    validate_projections(str(self.package), str(self.root), self.projections)

    def test_changed_pack_cannot_be_reused(self):
        (self.package / 'tasks.json').write_text(json.dumps(self.pack) + ' ')
        with self.assertRaisesRegex(WorkflowError, 'canonical artifacts'):
            self.validate()

    def test_scope_requirements_and_artifact_bindings_are_exact(self):
        for mutation in ('scope', 'statement', 'task', 'spec', 'safeguards', 'dependency'):
            with self.subTest(mutation=mutation):
                value = deepcopy(self.projections)
                item = value['inputs']['A']
                if mutation == 'scope': item['tasks'][0]['scope'].append('src/other.py')
                if mutation == 'statement': item['requirements'][0]['statement'] = 'Other behavior.'
                if mutation == 'task': item['tasks'][0]['id'] = 'B'
                if mutation == 'spec': item['spec']['path'] = '.specs/other/spec.json'
                if mutation == 'safeguards': del item['safeguards_profile']
                if mutation == 'dependency': item['tasks'][0]['depends_on'] = ['B']
                with self.assertRaises(WorkflowError):
                    self.validate(value)

    def test_compiler_failure_is_not_suppressed(self):
        with patch('ub_execute.workflow_v2.package_projection.compile_workflow', side_effect=WorkflowError('invalid proof')):
            with self.assertRaisesRegex(WorkflowError, 'invalid proof'):
                validate_projections(str(self.package), str(self.root), self.projections)

    def test_actual_v2_compiler_validates_proof_and_spec_binding(self):
        value = add_proof_contract(fixture(self.root), self.root)
        self.pack['tasks'][0]['targetFiles'] = [{'path': 'src/one.py'}, {'path': 'tests/test_one.py'}]
        (self.package / 'tasks.json').write_text(json.dumps(self.pack))
        self.projections['task_pack_sha256'] = hashlib.sha256((self.package / 'tasks.json').read_bytes()).hexdigest()
        spec_hash = self.projections['spec_sha256']
        approval = {'schema': 'delegation-plan-review', 'version': 1, 'decision': 'approved',
                    'reviewed_artifacts': {'spec': {'path': '.specs/example/spec.json', 'sha256': spec_hash}}}
        approval_bytes = json.dumps(approval, sort_keys=True, separators=(',', ':')).encode()
        (self.root / '.state/real-projection-review.json').write_bytes(approval_bytes)
        value['spec'] = {'path': '.specs/example/spec.json', 'sha256': spec_hash,
                         'approval_ref': 'sha256:' + hashlib.sha256(approval_bytes).hexdigest()}
        value['requirements'][0]['statement'] = 'Run approved behavior.'
        self.projections['inputs']['A'] = value
        result = validate_projections(str(self.package), str(self.root), self.projections)
        self.assertEqual(len(result['tasks'][0]['workflow_hash']), 64)
        self.assertFalse(result['authority_verified'])
        value['safeguards_profile']['proof_contracts'][0]['oracle']['sha256'] = '0' * 64
        with self.assertRaises(WorkflowError):
            validate_projections(str(self.package), str(self.root), self.projections)


if __name__ == '__main__':
    unittest.main()
