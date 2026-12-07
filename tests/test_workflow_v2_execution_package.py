import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract
from ub_execute.workflow_v2.contracts import WorkflowError, digest_json
from ub_execute.workflow_v2.execution_package import (_artifact_hashes,
    compile_execution_package, validate_execution_package, validate_integration_ref)


class ExecutionPackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.package = self.root / '.specs/example'
        self.package.mkdir(parents=True)
        self.spec = {'requirements': [{'id': 'R1', 'behavior': 'Do the work.', 'acceptance': ['It works.']}], 'decisions': []}
        self.pack = {'tasks': [{'id': 'A', 'requirementIds': ['R1'], 'acceptanceRefs': ['R1-AC01'],
                                'dependencies': [], 'targetFiles': [{'path': 'src/one.py'}],
                                'testFiles': [{'path': 'tests/test_one.py'}]}]}
        self.write_package()

    def write_package(self):
        (self.package / 'spec.json').write_text(json.dumps(self.spec))
        (self.package / 'tasks.json').write_text(json.dumps(self.pack))

    def baseline(self):
        if not (self.root / '.git').exists():
            subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        subprocess.run(['git', '-C', str(self.root), 'add', '-A'], check=True)
        staged = subprocess.run(['git', '-C', str(self.root), 'diff', '--cached', '--quiet'], check=False)
        if staged.returncode != 0:
            subprocess.run(['git', '-C', str(self.root), '-c', 'user.name=Test', '-c',
                            'user.email=test@example.invalid', 'commit', '-qm', 'test baseline'], check=True)
        revision = subprocess.run(['git', '-C', str(self.root), 'rev-parse', '--verify', 'HEAD'],
                                  check=True, capture_output=True, text=True).stdout.strip()
        return {'repository_root': str(self.root), 'git_sha': revision}

    def receipt(self, policy, baseline):
        return {'schema': 'bog-forge-host-authority-receipt-v1', 'authority': 'user',
                'basis': 'current_request', 'source_locator': 'current user instruction: authorize Newton journey',
                'approved_package_sha256': digest_json(_artifact_hashes(self.package)),
                'approved_policy_sha256': digest_json(policy),
                'approved_baseline_sha256': digest_json(baseline)}

    def test_compile_is_deterministic_and_exposes_slots_and_semantic_links(self):
        a = compile_execution_package(str(self.package), str(self.root))
        b = compile_execution_package(str(self.package), str(self.root))
        self.assertEqual(a, b)
        self.assertEqual(a['derived_execution_map']['tasks'][0]['scope'], ['src/one.py', 'tests/test_one.py'])
        link = a['tasks'][0]['requirement_links'][0]
        self.assertEqual(link['acceptance'][0]['id'], 'R1-AC01')
        self.assertEqual(link['oracle_status'], 'not_bound')
        self.assertEqual(a['projection_slots'][0]['required_requirement_ids'], ['R1'])
        self.assertFalse(a['execution_ready'])

    def test_real_newton_and_draft_are_classified_without_claiming_readiness(self):
        base = Path('/Users/fuzzybear/.codex/worktrees/newton-feedback/backkr-staging/.specs')
        if not (base / 'newton-feedback/tasks.json').is_file():
            self.skipTest('Local audit package is unavailable.')
        approval = json.loads((base.parent / '.state/newton-feedback-execution-approval.json').read_text())
        newton_pack = json.loads((base / 'newton-feedback/tasks.json').read_text())
        newton_policy = {'schema': 'bog-forge-execution-policy', 'version': 1,
                         'budgets': {task['id']: {'max_attempts': 2, 'max_calls': 10} for task in newton_pack['tasks']}}
        baseline = {'repository_root': str(base.parent), 'git_sha': subprocess.run(
            ['git', '-C', str(base.parent), 'rev-parse', '--verify', 'HEAD'],
            check=True, capture_output=True, text=True).stdout.strip()}
        newton = compile_execution_package(str(base / 'newton-feedback'), str(base.parent), approval=approval,
                                           policy=newton_policy, baseline=baseline,
                                           authority_receipt={'schema': 'bog-forge-host-authority-receipt-v1',
                                                              'authority': 'user', 'basis': 'current_request',
                                                              'source_locator': 'current user instruction: authorize Newton journey',
                                                              'approved_package_sha256': digest_json(_artifact_hashes(base / 'newton-feedback')),
                                                              'approved_policy_sha256': digest_json(newton_policy),
                                                              'approved_baseline_sha256': digest_json(baseline)})
        draft = compile_execution_package(str(base / 'in-app-help'), str(base.parent))
        self.assertEqual(len(newton['tasks']), 16)
        self.assertEqual(newton['status'], 'approved')
        self.assertTrue(newton['approval_verified'])
        self.assertTrue(any(b['code'] == 'task_projection_missing' for b in newton['blockers']))
        self.assertEqual(len(draft['tasks']), 13)
        self.assertTrue(any(b['code'] == 'decision_unresolved' for b in draft['blockers']))
        self.assertFalse(newton['execution_ready'])

    def test_supported_projection_compiles_and_is_digest_bound(self):
        workflow = add_proof_contract(fixture(self.root), self.root)
        self.write_package()
        spec_raw = (self.package / 'spec.json').read_bytes()
        spec_sha = hashlib.sha256(spec_raw).hexdigest()
        approval = {'schema': 'delegation-plan-review', 'version': 1, 'decision': 'approved',
                    'authority': 'user',
                    'reviewed_artifacts': {'spec': {'path': '.specs/example/spec.json', 'sha256': spec_sha},
                                           'package': {'.specs/example/' + name: {'sha256': hashlib.sha256((self.package / name).read_bytes()).hexdigest(),
                                                                                 'bytes': (self.package / name).stat().st_size}
                                                       for name in ('spec.json', 'tasks.json')}}}
        approval_raw = json.dumps(approval, sort_keys=True, separators=(',', ':')).encode()
        approval_path = self.root / '.state/package-approval.json'
        approval_path.parent.mkdir(parents=True, exist_ok=True)
        approval_path.write_bytes(approval_raw)
        workflow['repository'] = {'root': str(self.root), 'base_revision': 'abc123'}
        workflow['spec'] = {'path': '.specs/example/spec.json', 'sha256': spec_sha,
                            'approval_ref': 'sha256:' + hashlib.sha256(approval_raw).hexdigest()}
        workflow['requirements'][0]['statement'] = self.spec['requirements'][0]['behavior']
        workflow['tasks'][0]['scope'] = ['src/one.py', 'tests/test_one.py']
        projection_set = {'schema': 'bog-forge-v2-task-projections', 'version': 1,
                          'spec_sha256': spec_sha,
                          'task_pack_sha256': hashlib.sha256((self.package / 'tasks.json').read_bytes()).hexdigest(),
                          'inputs': {'A': workflow}}
        policy = {'schema': 'bog-forge-execution-policy', 'version': 1,
                  'budgets': {'A': {'max_attempts': 2, 'max_calls': 5}}}
        baseline = self.baseline()
        result = compile_execution_package(str(self.package), str(self.root), projections=projection_set,
                                           approval=approval, policy=policy, baseline=baseline,
                                           authority_receipt=self.receipt(policy, baseline),
                                           parent_capabilities={'status': 'validated',
                                                                'runtime_sha256': 'b' * 64,
                                                                'projection_set_sha256': digest_json(projection_set)})
        self.assertEqual(result['projection_validation']['status'], 'blocked_not_authorized')
        self.assertEqual(result['projection_set_sha256'], digest_json(projection_set))
        self.assertEqual(result['tasks'][0]['status'], 'projection_validated')
        self.assertTrue(result['approval_verified'])
        self.assertEqual(result['tasks'][0]['proof_links'][0]['semantic_review_status'], 'review_required')
        self.assertEqual(result['tasks'][0]['proof_links'][0]['oracle_sha256'],
                         workflow['safeguards_profile']['proof_contracts'][0]['oracle']['sha256'])
        self.assertNotIn('projection_contract_invalid', {b['code'] for b in result['tasks'][0]['blockers']})
        self.assertFalse(result['execution_ready'])
        self.assertTrue(validate_execution_package(result)['valid'])

    def test_revalidation_rejects_rehashed_forged_fields_and_changed_source(self):
        result = self._fully_bound_package()
        self.assertTrue(validate_execution_package(result)['valid'])
        for mutate in (
                lambda value: value['tasks'][0].__setitem__('scope', ['src/forged.py']),
                lambda value: value.__setitem__('approval_verified', False),
                lambda value: value['admission_inputs']['policy']['budgets']['A'].__setitem__('max_calls', 99)):
            forged = json.loads(json.dumps(result))
            mutate(forged)
            forged['execution_package_sha256'] = digest_json({key: item for key, item in forged.items()
                                                               if key != 'execution_package_sha256'})
            with self.assertRaises(WorkflowError):
                validate_execution_package(forged)
        (self.package / 'spec.json').write_text(json.dumps({'requirements': [{'id': 'R1', 'behavior': 'Changed.'}],
                                                            'decisions': []}))
        with self.assertRaises(WorkflowError):
            validate_execution_package(result)

    def test_revalidation_rejects_unknown_versions_and_oversized_packages(self):
        result = self._fully_bound_package()
        result['version'] = 2
        result['execution_package_sha256'] = digest_json({key: item for key, item in result.items()
                                                           if key != 'execution_package_sha256'})
        with self.assertRaises(WorkflowError):
            validate_execution_package(result)
        result = self._fully_bound_package()
        from unittest.mock import patch
        with patch('ub_execute.workflow_v2.execution_package._MAX_EXECUTION_PACKAGE_BYTES', 8):
            with self.assertRaises(WorkflowError):
                validate_execution_package(result)

    def test_integration_ref_must_be_safe_and_not_checked_out(self):
        baseline = self.baseline()
        branch = subprocess.run(['git', '-C', str(self.root), 'symbolic-ref', '-q', 'HEAD'],
                                check=True, capture_output=True, text=True).stdout.strip()
        with self.assertRaisesRegex(WorkflowError, 'checked-out'):
            validate_integration_ref(self.root, branch)
        self.assertEqual(validate_integration_ref(self.root, 'refs/spec-relay/acceptance').get('checked_out'), False)
        for ref in ('main', 'refs/heads/../main', 'refs/remotes/origin/x'):
            with self.subTest(ref=ref), self.assertRaises(WorkflowError):
                validate_integration_ref(self.root, ref)

    def test_dirty_manifest_is_checked_only_during_admission_replay_source_validation(self):
        baseline = self.baseline()
        from ub_execute.workflow_v2.execution_package import _current_dirty_manifest, _validate_baseline
        (self.root / 'late-setup.txt').write_text('setup')
        baseline['dirty_manifest'] = _current_dirty_manifest(self.root)
        self.assertTrue(_validate_baseline(baseline, self.root))
        (self.root / 'late-setup.txt').write_text('later setup')
        self.assertFalse(_validate_baseline(baseline, self.root))
        self.assertTrue(_validate_baseline(baseline, self.root, verify_dirty=False))

    def _fully_bound_package(self, final_acceptance=None):
        workflow = add_proof_contract(fixture(self.root), self.root)
        if final_acceptance is None:
            self.spec['requirements'][0]['acceptance'] = []
            self.pack['tasks'][0]['acceptanceRefs'] = []
        self.write_package()
        spec_raw = (self.package / 'spec.json').read_bytes()
        spec_sha = hashlib.sha256(spec_raw).hexdigest()
        approval = {'schema': 'delegation-plan-review', 'version': 1, 'decision': 'approved',
                    'authority': 'user',
                    'reviewed_artifacts': {'spec': {'path': '.specs/example/spec.json', 'sha256': spec_sha},
                                           'package': {'.specs/example/' + name: {'sha256': hashlib.sha256((self.package / name).read_bytes()).hexdigest(),
                                                                                 'bytes': (self.package / name).stat().st_size}
                                                       for name in ('spec.json', 'tasks.json')}}}
        approval_raw = json.dumps(approval, sort_keys=True, separators=(',', ':')).encode()
        approval_path = self.root / '.state/package-approval.json'
        approval_path.parent.mkdir(parents=True, exist_ok=True)
        approval_path.write_bytes(approval_raw)
        workflow['repository'] = {'root': str(self.root), 'base_revision': 'abc123'}
        workflow['spec'] = {'path': '.specs/example/spec.json', 'sha256': spec_sha,
                            'approval_ref': 'sha256:' + hashlib.sha256(approval_raw).hexdigest()}
        workflow['requirements'][0]['statement'] = self.spec['requirements'][0]['behavior']
        workflow['tasks'][0]['scope'] = ['src/one.py', 'tests/test_one.py']
        projection_set = {'schema': 'bog-forge-v2-task-projections', 'version': 1,
                          'spec_sha256': spec_sha,
                          'task_pack_sha256': hashlib.sha256((self.package / 'tasks.json').read_bytes()).hexdigest(),
                          'inputs': {'A': workflow}}
        policy = {'schema': 'bog-forge-execution-policy', 'version': 1,
                  'budgets': {'A': {'max_attempts': 2, 'max_calls': 5}}}
        if final_acceptance is not None:
            policy['final_acceptance'] = final_acceptance
        baseline = self.baseline()
        return compile_execution_package(str(self.package), str(self.root), projections=projection_set,
                                         approval=approval, policy=policy, baseline=baseline,
                                         authority_receipt=self.receipt(policy, baseline),
                                         parent_capabilities={'status': 'validated',
                                                              'runtime_sha256': 'b' * 64,
                                                              'projection_set_sha256': digest_json(projection_set)})

    def test_approval_rejects_paths_outside_package_and_symlink_components(self):
        policy = {'schema': 'bog-forge-execution-policy', 'version': 1,
                  'budgets': {'A': {'max_attempts': 1, 'max_calls': 1}}}
        baseline = {'repository_root': str(self.root), 'git_sha': 'a' * 40}
        spec_sha = hashlib.sha256((self.package / 'spec.json').read_bytes()).hexdigest()
        approval = {'schema': 'delegation-plan-review', 'decision': 'approved', 'authority': 'user',
                    'reviewed_artifacts': {'spec': {'path': '.specs/example/spec.json', 'sha256': spec_sha},
                                           'package': {'../escape/spec.json': {'sha256': spec_sha, 'bytes': 1}}}}
        self.assertFalse(compile_execution_package(str(self.package), str(self.root), approval=approval,
                                                   policy=policy, baseline=baseline)['approval_verified'])
        with tempfile.TemporaryDirectory() as outside:
            (Path(outside) / 'spec.json').write_bytes((self.package / 'spec.json').read_bytes())
            (self.root / '.specs/link').symlink_to(outside, target_is_directory=True)
            approval['reviewed_artifacts']['package'] = {
                '.specs/link/spec.json': {'sha256': hashlib.sha256((Path(outside) / 'spec.json').read_bytes()).hexdigest(),
                                          'bytes': (Path(outside) / 'spec.json').stat().st_size}}
            self.assertFalse(compile_execution_package(str(self.package), str(self.root), approval=approval,
                                                       policy=policy, baseline=baseline)['approval_verified'])

    def test_malformed_policy_types_return_blockers(self):
        for policy in (None, [], {'schema': 'bog-forge-execution-policy', 'version': 1,
                                  'budgets': {'A': {'max_calls': True, 'max_attempts': 2}}},
                       {'schema': 'bog-forge-execution-policy', 'version': 1,
                        'budgets': {'A': {'max_calls': 2, 'max_attempts': 2}, 'EXTRA': {'max_calls': 1, 'max_attempts': 1}}}):
            result = compile_execution_package(str(self.package), str(self.root), policy=policy)
            self.assertFalse(result['execution_ready'])
            self.assertTrue(result['blockers'])

    def test_every_requirement_and_canonical_acceptance_criterion_needs_a_task_link(self):
        self.spec['requirements'][0]['acceptance'].append('It also recovers.')
        self.write_package()
        result = compile_execution_package(str(self.package), str(self.root))
        self.assertIn('acceptance_criterion_unlinked', {blocker['code'] for blocker in result['blockers']})
        self.pack['tasks'][0]['acceptanceRefs'] = []
        self.write_package()
        result = compile_execution_package(str(self.package), str(self.root))
        self.assertIn('task_requirement_acceptance_missing', {blocker['code'] for blocker in result['blockers']})
        self.assertIn('acceptance_criterion_unlinked', {blocker['code'] for blocker in result['blockers']})

    def test_unknown_acceptance_reference_fails_compilation(self):
        self.pack['tasks'][0]['acceptanceRefs'] = ['R1-AC99']
        self.write_package()
        from ub_execute.workflow_v2.contracts import WorkflowError
        with self.assertRaisesRegex(WorkflowError, 'outside its requirement links'):
            compile_execution_package(str(self.package), str(self.root))


if __name__ == '__main__':
    unittest.main()
