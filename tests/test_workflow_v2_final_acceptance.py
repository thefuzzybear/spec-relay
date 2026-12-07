import json
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from copy import deepcopy
from unittest.mock import patch

from test_workflow_v2_execution_package import ExecutionPackageTests
from ub_execute.workflow_v2.contracts import WorkflowError, digest_json
from ub_execute.workflow_v2.final_acceptance import (_final_contract, _review_reports,
    _receipt_matches_check, _validate_review_binding, validate_final_acceptance)
from ub_execute.workflow_v2.parent_coordinator import ParentCoordinator
from ub_execute.workflow_v2.snapshot_execution import capture_snapshot, run_check


class FinalAcceptanceTests(unittest.TestCase):
    def test_missing_optional_final_contract_blocks_acceptance_only(self):
        package_case = ExecutionPackageTests(methodName='runTest')
        package_case.setUp()
        self.addCleanup(package_case.doCleanups)
        package = package_case._fully_bound_package()
        result = validate_final_acceptance({'execution_package': package}, None, None, None, None, None)
        self.assertFalse(result['full_spec_accepted'])
        self.assertEqual(result['blockers'][0]['code'], 'final_acceptance_policy_missing')

    def test_final_policy_requires_each_approved_check_and_fixed_review_roles(self):
        contract = {'schema': 'bog-forge-final-acceptance-v1', 'version': 1,
                    'checks': [{'id': 'core', 'kind': 'unittest', 'argv': ['python3', '-m', 'unittest'],
                                'cwd': '.', 'environment': {}, 'timeout_seconds': 60,
                                'report': {'format': 'unittest-text', 'minimum_tests': 1},
                                'writable_paths': [], 'read_paths': []}],
                    'review_roles': ['components_workflows', 'data_evidence', 'implementation_resilience',
                                     'intent_requirements', 'security_governance'],
                    'terra_role': 'final_challenge', 'walkthrough_required': True}
        parsed, blocker = _final_contract({'final_acceptance': contract})
        self.assertIsNone(blocker)
        self.assertEqual(parsed['checks'][0]['id'], 'core')
        contract['review_roles'] = ['intent_requirements']
        parsed, blocker = _final_contract({'final_acceptance': contract})
        self.assertIsNone(parsed)
        self.assertEqual(blocker['code'], 'final_acceptance_policy_invalid')
        contract['review_roles'] = sorted({'intent_requirements', 'components_workflows', 'data_evidence',
                                           'security_governance', 'implementation_resilience'})
        contract['checks'][0]['kind'] = []
        parsed, blocker = _final_contract({'final_acceptance': contract})
        self.assertIsNone(parsed)
        self.assertEqual(blocker['code'], 'final_acceptance_check_invalid')

    def test_review_gate_rejects_missing_or_duplicate_review_roles(self):
        with self.assertRaisesRegex(WorkflowError, 'five Luna reviews'):
            _review_reports([], snapshot={}, checks_sha256='a' * 64,
                            walkthrough_sha256='b' * 64, walkthrough_criteria={}, owners=set())
        malformed = [{'model_family': 'luna', 'role': []}] * 6
        with self.assertRaisesRegex(WorkflowError, 'unsupported family or role'):
            _review_reports(malformed, snapshot={}, checks_sha256='a' * 64,
                            walkthrough_sha256='b' * 64, walkthrough_criteria={}, owners=set())

    def test_review_provenance_accepts_unknown_cost_and_checks_requested_family(self):
        snapshot = {'source_sha256': 'a' * 64, 'source': {'commit': 'b' * 40}}
        report = {'schema': 'bog-forge-final-review-v1', 'version': 1, 'model_family': 'luna',
                  'role': 'data_evidence', 'reviewer_id': 'reviewer', 'decision': 'approved',
                  'source_sha256': 'a' * 64, 'commit': 'b' * 40, 'checks_sha256': 'c' * 64,
                  'requested_model': 'gpt-6-luna', 'reported_model': None,
                  'report_source': 'agent report', 'cost': 'unknown', 'model_attested': False}
        report.update(walkthrough_sha256='d' * 64, observation_source='reviewed browser artifact',
                      tool_refs=[{'criterion_id': 'R1-AC01', 'artifact_path': '/private/item.png',
                                  'artifact_sha256': 'e' * 64, 'tool': 'image-viewer'}])
        _validate_review_binding(report, family='luna', role='data_evidence', snapshot=snapshot,
                                 checks_sha256='c' * 64, walkthrough_sha256='d' * 64,
                                 walkthrough_criteria={'R1-AC01': {'path': '/private/item.png',
                                                                    'sha256': 'e' * 64}}, owners=set())
        for invalid_cost in ({'unit': 'microusd', 'amount': True},
                             {'unit': 'microusd', 'amount': -1}):
            with self.subTest(cost=invalid_cost), self.assertRaises(WorkflowError):
                _validate_review_binding({**report, 'cost': invalid_cost}, family='luna',
                                         role='data_evidence', snapshot=snapshot,
                                         checks_sha256='c' * 64, walkthrough_sha256='d' * 64,
                                         walkthrough_criteria={'R1-AC01': {'path': '/private/item.png',
                                                                            'sha256': 'e' * 64}}, owners=set())
        with self.assertRaisesRegex(WorkflowError, 'does not bind'):
            _validate_review_binding({**report, 'requested_model': 'gpt-6.1-terra'},
                                     family='luna', role='data_evidence', snapshot=snapshot,
                                     checks_sha256='c' * 64, walkthrough_sha256='d' * 64,
                                     walkthrough_criteria={'R1-AC01': {'path': '/private/item.png',
                                                                        'sha256': 'e' * 64}}, owners=set())

    def test_synthetic_full_acceptance_uses_current_snapshot_checks_reviews_and_walkthrough(self):
        """This synthetic unit fixture proves the gate can pass. It is not Newton evidence."""
        package_case = ExecutionPackageTests(methodName='runTest')
        package_case.setUp()
        self.addCleanup(package_case.doCleanups)
        with tempfile.TemporaryDirectory() as temp:
            temp_root = Path(temp).resolve()
            output_file = str(temp_root / 'build-output/result.txt')
            final_contract = {'schema': 'bog-forge-final-acceptance-v1', 'version': 1,
                              'checks': [{'id': 'core', 'kind': 'command',
                                          'argv': [sys.executable, '-c',
                                                   "from pathlib import Path; import sys; Path(sys.argv[1]).write_text('synthetic build output')",
                                                   output_file],
                                          'cwd': '.',
                                          'environment': {}, 'timeout_seconds': 30,
                                          'report': {'format': 'exit-zero', 'minimum_tests': 0},
                                          'writable_paths': ['build-output'], 'read_paths': ['src/one.py']}],
                              'review_roles': ['components_workflows', 'data_evidence',
                                               'implementation_resilience', 'intent_requirements',
                                               'security_governance'],
                              'terra_role': 'final_challenge', 'walkthrough_required': True}
            execution_package = package_case._fully_bound_package(final_contract)
            accepted_evidence = {'status': 'synthetic-unit-fixture', 'child': 'fixture-child'}
            coordinator_graph = [{'id': item['id'], 'dependencies': item['dependencies'],
                                 'paths': item['scope']} for item in execution_package['graph']]
            coordinator = ParentCoordinator(str(temp_root / 'parent.sqlite'), coordinator_graph,
                                            verify_completion=lambda task, owner, child, evidence:
                                            evidence == accepted_evidence)
            self.addCleanup(coordinator.close)
            claim = coordinator.claim('A', 'owner-A', 'claim-A')
            coordinator.dispatch_intent('A', 'owner-A', claim['fence'], 'child-A')
            coordinator.accept('A', 'owner-A', claim['fence'], 'child-A', accepted_evidence)
            rows = coordinator.db.execute('SELECT id,owner,evidence FROM parent_tasks ORDER BY id').fetchall()
            accepted_sha = digest_json([{'task_id': task_id, 'owner': owner,
                                         'evidence': json.loads(raw)} for task_id, owner, raw in rows])
            admission = execution_package['admission_inputs']
            bindings = {'package_sha256': execution_package['package_sha256'],
                        'approval_sha256': digest_json({'approval': admission['approval'],
                                                        'authority_receipt': admission['authority_receipt']}),
                        'policy_sha256': execution_package['policy_sha256'],
                        'evidence_sha256': accepted_sha}
            verification = Path(temp_root / 'verification')
            verification.mkdir(mode=0o700)
            snapshot = capture_snapshot(execution_package['repository_root'],
                                        admission['baseline']['git_sha'], bindings, str(verification),
                                        output_links={'build-output': str(temp_root / 'build-output')})
            check = final_contract['checks'][0]
            manifest = {'schema': 'workflow-v2-check-manifest', 'bindings': bindings,
                        'checks': [{key: check[key] for key in ('id', 'argv', 'cwd', 'environment',
                                                                 'timeout_seconds', 'writable_paths', 'read_paths')} ]}
            def run_synthetic_check(check_manifest, writable_paths, read_paths):
                try:
                    return run_check(snapshot, 'core', check_manifest,
                                     writable_paths=writable_paths, read_paths=read_paths,
                                     require_sandbox=True)
                except WorkflowError as exc:
                    if 'cannot enforce a profile' not in str(exc):
                        raise
                    # Managed-host fallback is test-only; process/log/receipt remain real.
                    with patch('ub_execute.workflow_v2.snapshot_execution._sandbox_command',
                               side_effect=lambda current, argv, cwd, writes, reads, required: (list(argv), cwd)):
                        return run_check(snapshot, 'core', check_manifest,
                                         writable_paths=writable_paths, read_paths=read_paths,
                                         require_sandbox=True)

            checked = run_synthetic_check(manifest, check['writable_paths'], check['read_paths'])
            self.assertTrue(checked['passed'], checked)
            self.assertEqual((temp_root / 'build-output/result.txt').read_text(), 'synthetic build output')
            check_info = {'manifest_sha256': digest_json(manifest),
                          'check_receipts_sha256': digest_json({'manifest_sha256': digest_json(manifest),
                                                                'receipts': [{'check_id': 'core',
                                                                              'receipt_sha256': checked['receipt']['receipt_sha256']}]}),
                          'check_ids': ['core'], 'parsed_reports': []}
            reviews = []
            role_hashes = {}
            for role in final_contract['review_roles']:
                review = {'schema': 'bog-forge-final-review-v1', 'version': 1,
                          'model_family': 'luna', 'role': role, 'reviewer_id': 'synthetic-' + role,
                          'decision': 'approved', 'source_sha256': snapshot['source_sha256'],
                          'commit': snapshot['source']['commit'], 'checks_sha256': check_info['check_receipts_sha256'],
                          'requested_model': 'gpt-6-luna', 'reported_model': None,
                          'report_source': 'synthetic unit fixture, not Newton evidence',
                          'cost': 'unknown', 'model_attested': False,
                          'walkthrough_sha256': 'pending',
                          'observation_source': 'synthetic browser artifact review', 'tool_refs': []}
                reviews.append(review)
                role_hashes[role] = digest_json(review)
            terra = {'schema': 'bog-forge-final-review-v1', 'version': 1,
                     'model_family': 'terra', 'role': 'final_challenge', 'reviewer_id': 'synthetic-terra',
                     'decision': 'approved', 'source_sha256': snapshot['source_sha256'],
                     'commit': snapshot['source']['commit'], 'checks_sha256': check_info['check_receipts_sha256'],
                     'requested_model': 'gpt-6.1-terra', 'reported_model': None,
                     'report_source': 'synthetic unit fixture, not Newton evidence',
                     'cost': 'unknown', 'model_attested': False,
                     'walkthrough_sha256': 'pending',
                     'observation_source': 'synthetic browser artifact review', 'tool_refs': [],
                     'luna_report_sha256s': role_hashes,
                     'check_receipts_sha256': check_info['check_receipts_sha256']}
            reviews.append(terra)
            private_root = temp_root / 'private-artifacts'
            private_root.mkdir(mode=0o700)
            criterion_artifact = private_root / 'R1-AC01.json'
            criterion_artifact.write_text(json.dumps({'fixture': 'synthetic browser artifact, not Newton evidence'}))
            criterion_artifact.chmod(0o600)
            walkthrough = {'schema': 'bog-forge-served-build-walkthrough-v1', 'version': 1,
                           'status': 'passed', 'served_build_commit': snapshot['source']['commit'],
                           'source_sha256': snapshot['source_sha256'],
                           'criteria': [{'criterion_id': 'R1-AC01', 'status': 'passed',
                                         'served_build_commit': snapshot['source']['commit'],
                                         'mode': 'browser_walkthrough',
                                         'evidence': {'path': str(criterion_artifact),
                                                      'sha256': hashlib.sha256(criterion_artifact.read_bytes()).hexdigest(),
                                                      'media_type': 'application/json'}}]}
            walkthrough_sha = digest_json(walkthrough)
            for review in reviews:
                review['walkthrough_sha256'] = walkthrough_sha
                review['tool_refs'] = [{'criterion_id': 'R1-AC01',
                                        'artifact_path': str(criterion_artifact),
                                        'artifact_sha256': walkthrough['criteria'][0]['evidence']['sha256'],
                                        'tool': 'synthetic-viewer'}]
            role_hashes = {review['role']: digest_json(review) for review in reviews[:-1]}
            reviews[-1]['luna_report_sha256s'] = role_hashes
            reviews[-1]['walkthrough_sha256'] = walkthrough_sha
            parent = {'coordinator': coordinator, 'execution_package': execution_package,
                      'accepted_evidence_sha256': accepted_sha, 'private_artifact_root': str(private_root)}
            results = [{'check_id': 'core', 'manifest_sha256': digest_json(manifest),
                        'receipt': checked['receipt'], 'passed': True}]
            accepted = validate_final_acceptance(parent, snapshot, manifest, results, reviews, walkthrough)
            self.assertTrue(accepted['full_spec_accepted'], accepted)
            self.assertFalse(accepted['review_evidence']['model_provenance'][0]['model_attested'])

            # A real, successful same-snapshot command receipt cannot be relabeled as this check.
            different_command_manifest = deepcopy(manifest)
            different_command_manifest['checks'][0]['argv'] = ['/usr/bin/true']
            different_command = run_synthetic_check(different_command_manifest,
                                                    check['writable_paths'], check['read_paths'])
            self.assertTrue(different_command['passed'])
            relabeled = deepcopy(results)
            relabeled[0]['receipt'] = different_command['receipt']
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, relabeled, reviews,
                                                       walkthrough)['full_spec_accepted'])

            # Valid successful receipts with changed env/cwd are rejected independently.
            different_env_manifest = deepcopy(manifest)
            different_env_manifest['checks'][0]['environment'] = {'LANG': 'C'}
            different_env = run_synthetic_check(different_env_manifest,
                                                check['writable_paths'], check['read_paths'])
            relabeled = deepcopy(results)
            relabeled[0]['receipt'] = different_env['receipt']
            self.assertTrue(different_env['passed'])
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, relabeled, reviews,
                                                       walkthrough)['full_spec_accepted'])

            different_cwd_manifest = deepcopy(manifest)
            different_cwd_manifest['checks'][0]['cwd'] = 'src'
            absolute_writable = [str(temp_root / 'build-output')]
            absolute_read = [str(Path(snapshot['workspace']) / 'src/one.py')]
            different_cwd_manifest['checks'][0]['writable_paths'] = absolute_writable
            different_cwd_manifest['checks'][0]['read_paths'] = absolute_read
            different_cwd = run_synthetic_check(different_cwd_manifest, absolute_writable, absolute_read)
            relabeled = deepcopy(results)
            relabeled[0]['receipt'] = different_cwd['receipt']
            self.assertTrue(different_cwd['passed'])
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, relabeled, reviews,
                                                       walkthrough)['full_spec_accepted'])

            # Also exercise individual hash/path comparisons in isolation.
            launch = json.loads(Path(checked['receipt']['launch_record']).read_text())
            policy_check = final_contract['checks'][0]
            self.assertTrue(_receipt_matches_check(checked['receipt'], snapshot, policy_check))
            self.assertFalse(_receipt_matches_check({**checked['receipt'],
                                                     'environment_sha256': digest_json({'PATH': '/bin'})},
                                                    snapshot, policy_check))
            launch['cwd'] = str(Path(snapshot['workspace']) / 'src')
            altered_launch = temp_root / 'altered-launch.json'
            altered_launch.write_text(json.dumps(launch))
            self.assertFalse(_receipt_matches_check({**checked['receipt'],
                                                     'launch_record': str(altered_launch)},
                                                    snapshot, policy_check))

            bad_results = []
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, bad_results, reviews,
                                                       walkthrough)['full_spec_accepted'])
            bad_manifest = deepcopy(manifest)
            bad_manifest['checks'][0]['argv'] = [sys.executable, '-c', 'print("forged")']
            self.assertFalse(validate_final_acceptance(parent, snapshot, bad_manifest, results, reviews,
                                                       walkthrough)['full_spec_accepted'])
            bad_results = deepcopy(results)
            bad_results[0]['receipt']['sandbox_enforced'] = False
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, bad_results, reviews,
                                                       walkthrough)['full_spec_accepted'])
            bad_reviews = deepcopy(reviews)
            bad_reviews[0]['source_sha256'] = '0' * 64
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, results, bad_reviews,
                                                       walkthrough)['full_spec_accepted'])
            bad_reviews = deepcopy(reviews)
            bad_reviews[0]['reviewer_id'] = 'owner-A'
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, results, bad_reviews,
                                                       walkthrough)['full_spec_accepted'])
            bad_reviews = deepcopy(reviews)
            bad_reviews[-1]['luna_report_sha256s']['intent_requirements'] = '0' * 64
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, results, bad_reviews,
                                                       walkthrough)['full_spec_accepted'])
            bad_walkthrough = deepcopy(walkthrough)
            bad_walkthrough['criteria'] = []
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, results, reviews,
                                                       bad_walkthrough)['full_spec_accepted'])
            replaced_artifact = private_root / 'R1-AC01-replaced.json'
            replaced_artifact.write_text(json.dumps({'fixture': 'replacement synthetic artifact'}))
            replaced_artifact.chmod(0o600)
            replacement_walkthrough = deepcopy(walkthrough)
            replacement_walkthrough['criteria'][0]['evidence'] = {
                'path': str(replaced_artifact),
                'sha256': hashlib.sha256(replaced_artifact.read_bytes()).hexdigest(),
                'media_type': 'application/json'}
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, results, reviews,
                                                       replacement_walkthrough)['full_spec_accepted'])
            # Updating the walkthrough digest alone cannot reuse reviews of the old artifact.
            replacement_walkthrough_sha = digest_json(replacement_walkthrough)
            self.assertNotEqual(replacement_walkthrough_sha, walkthrough_sha)
            self.assertTrue(all(review['walkthrough_sha256'] == walkthrough_sha for review in reviews))
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, results, reviews,
                                                       replacement_walkthrough)['full_spec_accepted'])
            bad_snapshot = deepcopy(snapshot)
            bad_snapshot['source']['bindings']['package_sha256'] = '0' * 64
            self.assertFalse(validate_final_acceptance(parent, bad_snapshot, manifest, results, reviews,
                                                       walkthrough)['full_spec_accepted'])
            criterion_artifact.write_text('tampered synthetic evidence')
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, results, reviews,
                                                       walkthrough)['full_spec_accepted'])
            coordinator.verify_completion = lambda *args: False
            self.assertFalse(validate_final_acceptance(parent, snapshot, manifest, results, reviews,
                                                       walkthrough)['full_spec_accepted'])


if __name__ == '__main__':
    unittest.main()
