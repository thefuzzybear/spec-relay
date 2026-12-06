import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import WorkflowError, candidate_fingerprint, compile_workflow
from ub_execute.workflow_v2.contracts import digest_json
from ub_execute.workflow_v2.proofs import PROOF_RULES, run_python_proof, validate_proof_evidence


def sha(data):
    return hashlib.sha256(data).hexdigest()


def add_proof_contract(value, root):
    target = root / 'src/one.py'
    target.write_text('def double(value):\n    return value + 1\n', encoding='utf-8')
    test = root / 'tests/test_one.py'
    test.write_text(
        'import unittest\nfrom one import double\n\n'
        'class TestDouble(unittest.TestCase):\n'
        '    def test_double(self):\n        self.assertEqual(double(2), 4)\n',
        encoding='utf-8',
    )
    value['checks'][0]['argv'] = ['python3', '-m', 'unittest', 'test_one']
    value['checks'][0]['environment'] = {'PYTHONPATH': 'src:tests'}
    value['checks'][0]['inputs'] = ['src/one.py', 'tests/test_one.py']
    value['tests'][0]['path'] = 'tests/test_one.py'
    value['checks'][0]['report']['minimum_tests'] = 1
    fixture_path = root / 'proof-fixture.json'
    oracle_path = root / 'proof-oracle.json'
    fixture_bytes = b'{"case":"double","value":2}\n'
    oracle_bytes = b'{"expected":4,"schema":"independent-oracle"}\n'
    fixture_path.write_bytes(fixture_bytes)
    oracle_path.write_bytes(oracle_bytes)
    profile = {
        'schema': 'workflow-v2-safeguards-profile', 'version': 1, 'profile_id': 'test-profile',
        'profile_revision': '',
        'ruleset_sha256': sha(json.dumps(sorted(PROOF_RULES), separators=(',', ':')).encode()),
        'proof_contracts': [{
            'id': 'proof-double', 'requirement_id': 'R1', 'test_id': 'T1',
            'case_id': 'test_one.TestDouble.test_double', 'runner_check_id': 'core',
            'target_paths': ['src/one.py'],
            'fixture': {'path': 'proof-fixture.json', 'sha256': sha(fixture_bytes), 'independent_source': 'approved-spec-fixture'},
            'oracle': {'path': 'proof-oracle.json', 'sha256': sha(oracle_bytes), 'independent_source': 'independent-test-oracle'},
            'expected_behavior': 'double(2) returns 4',
            'calibration': {'known_good': 'double-v1', 'known_bad': 'double-plus-one', 'stale': 'old-source'},
            'challenge': {'id': 'fault-add-one', 'path': 'src/one.py',
                          'before_sha256': sha(b'return value * 2'), 'before_text': 'return value * 2',
                          'after_text': 'return value + 0', 'assertion': 'test_double fails after fault'},
        }],
        'progress': {'repeat_limit': 2, 'maximum_candidate_cycles': 5},
        'standards_profiles': [],
    }
    profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
    value['safeguards_profile'] = profile
    return value


class PythonProofTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.value = add_proof_contract(fixture(self.root), self.root)

    def tearDown(self):
        self.temp.cleanup()

    def test_self_hosted_fault_copy_preserves_hash_bound_package_dependencies(self):
        package = self.root / 'src/ub_execute'
        (package / 'workflow_v2').mkdir(parents=True)
        (package / '__init__.py').write_text('')
        (package / 'workflow_v2/contracts.py').write_text('SCHEMA = "self-host-test"\n')
        helper = package / 'helper.py'
        helper.write_text('OFFSET = 0\n')
        target = self.root / 'src/one.py'
        target.write_text('from ub_execute.helper import OFFSET\ndef double(value):\n    return value * 2\n')
        workflow = compile_workflow(self.value, self.root)
        before = candidate_fingerprint(workflow, self.root)
        original = target.read_bytes()
        evidence = run_python_proof(workflow, 'proof-double', 'known-bad', self.root)
        self.assertEqual(evidence['status'], 'passed', evidence)
        self.assertEqual(evidence['classification'], 'semantic_red')
        self.assertEqual(evidence['test_count'], 1)
        self.assertEqual(target.read_bytes(), original)
        helper.write_text('OFFSET = 1\n')
        self.assertNotEqual(candidate_fingerprint(workflow, self.root), before)

    def test_self_hosted_dependency_directory_symlink_is_rejected(self):
        package = self.root / 'src/ub_execute'
        (package / 'workflow_v2').mkdir(parents=True)
        (package / 'workflow_v2/contracts.py').write_text('SCHEMA = "self-host-test"\n')
        (package / 'linked').symlink_to(self.root / 'tests', target_is_directory=True)
        workflow = compile_workflow(self.value, self.root)
        with self.assertRaisesRegex(WorkflowError, 'cannot use symlinks'):
            candidate_fingerprint(workflow, self.root)

    def test_real_named_case_captures_semantic_red_then_green_and_target_trace(self):
        oracle = json.loads((Path(__file__).parent / 'fixtures/workflow_safeguard_oracles.json').read_text(encoding='utf-8'))
        expected = next(case['expected_observed'] for case in oracle['cases'] if case['id'] == 'PROOF-GOOD-001')
        self.assertEqual(expected['status'], 'pass')
        workflow = compile_workflow(self.value, self.root)
        red = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(red['classification'], 'semantic_red')
        self.assertEqual(red['case_outcome'], 'failed')
        self.assertEqual(red['test_count'], 1)
        self.assertTrue(red['target_hits'])
        self.assertEqual(red['test_source_sha256'], red['test_source_sha256_after'])

        target = self.root / 'src/one.py'
        target.write_text('def double(value):\n    return value * 2\n', encoding='utf-8')
        green_workflow = compile_workflow(self.value, self.root)
        green = run_python_proof(green_workflow, 'proof-double', 'green', self.root)
        self.assertEqual(green['classification'], 'green')
        self.assertEqual(green['case_outcome'], 'passed')
        self.assertTrue(green['target_hits'])
        # The red and green runs must retain the exact same declared test source.
        self.assertEqual(red['test_source_sha256'], green['test_source_sha256'])

    def test_subtest_assertions_produce_valid_four_phase_proof(self):
        test = self.root / 'tests/test_one.py'
        test.write_text(
            'import unittest\nfrom one import double\n\n'
            'class TestDouble(unittest.TestCase):\n'
            '    def test_double(self):\n'
            '        expected = {-2: -4, 0: 0, 2: 4}\n'
            '        for value, result in expected.items():\n'
            '            with self.subTest(value=value):\n'
            '                self.assertEqual(double(value), result)\n\n'
            'class TestAuxiliary(unittest.TestCase):\n'
            '    def test_auxiliary_passes(self):\n'
            '        self.assertTrue(True)\n', encoding='utf-8')
        workflow = compile_workflow(self.value, self.root)
        red = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(red['status'], 'passed', red)
        self.assertEqual(red['classification'], 'semantic_red')
        self.assertEqual(red['case_outcome'], 'failed')
        self.assertEqual(red['failure_count'], 3)
        self.assertEqual(red['test_count'], 1)

        (self.root / 'src/one.py').write_text('def double(value):\n    return value * 2\n', encoding='utf-8')
        green_workflow = compile_workflow(self.value, self.root)
        green = run_python_proof(green_workflow, 'proof-double', 'green', self.root)
        known_good = run_python_proof(green_workflow, 'proof-double', 'known-good', self.root)
        known_bad = run_python_proof(green_workflow, 'proof-double', 'known-bad', self.root)
        self.assertEqual(green['status'], 'passed', green)
        self.assertEqual(known_good['status'], 'passed', known_good)
        self.assertEqual(known_bad['status'], 'passed', known_bad)
        self.assertEqual(known_bad['classification'], 'semantic_red')
        checked = validate_proof_evidence(green_workflow, [red, green, known_good, known_bad], self.root)
        self.assertTrue(checked['valid'], checked['blockers'])
        self.assertTrue(checked['semantics_require_independent_review'])

    def test_subtest_proof_rejects_runtime_error_skip_zero_and_foreign_cases(self):
        cases = {
            'runtime-error': (
                '    def test_double(self):\n'
                '        with self.subTest(value=2):\n'
                '            raise RuntimeError("test harness failure")\n'),
            'skip': (
                '    def test_double(self):\n'
                '        self.skipTest("selected case skipped")\n'),
            'zero': (
                '    def test_double(self):\n'
                '        pass\n'),
        }
        for case_id, body in cases.items():
            with self.subTest(case=case_id):
                test = self.root / 'tests/test_one.py'
                test.write_text('import unittest\nfrom one import double\n\nclass TestDouble(unittest.TestCase):\n' + body,
                                encoding='utf-8')
                workflow = compile_workflow(self.value, self.root)
                evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
                self.assertEqual(evidence['status'], 'blocked', evidence)
                self.assertNotEqual(evidence['classification'], 'semantic_red')

    def test_foreign_failure_cannot_supply_selected_semantic_red(self):
        test = self.root / 'tests/test_one.py'
        test.write_text(
            'import unittest\nfrom one import double\n\n'
            'class TestDouble(unittest.TestCase):\n'
            '    def test_double(self):\n'
            '        self.assertGreater(double(2), 0)\n\n'
            '    def test_foreign_case(self):\n'
            '        self.fail("foreign failure")\n', encoding='utf-8')
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['status'], 'blocked', evidence)
        self.assertEqual(evidence['case_outcome'], 'passed')
        self.assertEqual(evidence['failure_count'], 0)
        self.assertNotEqual(evidence['classification'], 'semantic_red')

    def test_always_pass_test_cannot_create_target_behavior_evidence(self):
        test = self.root / 'tests/test_one.py'
        test.write_text('import unittest\nclass TestDouble(unittest.TestCase):\n    def test_double(self):\n        self.assertTrue(True)\n', encoding='utf-8')
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['status'], 'blocked')
        self.assertEqual(evidence['classification'], 'invalid_proof')
        self.assertFalse(evidence['target_hits'])

    def test_opt_in_profile_must_cover_every_requirement(self):
        value = self.value
        value['requirements'].append({'id': 'R2', 'statement': 'Keep the declared behavior.', 'test_ids': ['T1'], 'task_ids': ['A']})
        value['tests'][0]['requirement_ids'].append('R2')
        value['tasks'][0]['requirement_ids'].append('R2')
        with self.assertRaisesRegex(WorkflowError, 'Every declared requirement'):
            compile_workflow(value, self.root)

    def test_wrapper_runner_is_rejected_and_interpreter_flags_are_preserved(self):
        self.value['checks'][0]['argv'] = ['python3', 'runner-wrapper.py', '-m', 'unittest', 'test_one']
        with self.assertRaisesRegex(WorkflowError, 'declared Python unittest command'):
            compile_workflow(self.value, self.root)
        self.value['checks'][0]['argv'] = ['python3', '-X', 'utf8', '-m', 'unittest', 'test_one']
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['invoked_argv'][1:], ['-X', 'utf8', '-m', 'unittest', 'test_one'])

    def test_runner_import_failure_is_not_semantic_red(self):
        test = self.root / 'tests/test_one.py'
        test.write_text('import absent_module_for_proof_test\n', encoding='utf-8')
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['status'], 'blocked')
        self.assertEqual(evidence['classification'], 'invalid_proof')
        self.assertEqual(evidence['test_count'], 0)

    def test_mocked_target_does_not_count_as_target_execution(self):
        test = self.root / 'tests/test_one.py'
        test.write_text(
            'import unittest\nfrom unittest.mock import patch\n\n'
            'class TestDouble(unittest.TestCase):\n'
            '    @patch("one.double", return_value=4)\n'
            '    def test_double(self, mocked):\n        self.assertEqual(mocked(2), 4)\n',
            encoding='utf-8')
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['status'], 'blocked')
        self.assertFalse(evidence['target_hits'])

    def test_wrong_target_exception_is_a_semantic_red(self):
        (self.root / 'src/one.py').write_text('def double(value):\n    raise RuntimeError("wrong failure")\n', encoding='utf-8')
        (self.root / 'tests/test_one.py').write_text(
            'import unittest\nfrom one import double\n\n'
            'class TestDouble(unittest.TestCase):\n'
            '    def test_double(self):\n'
            '        with self.assertRaises(ZeroDivisionError):\n            double(2)\n',
            encoding='utf-8')
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        oracle = json.loads((Path(__file__).parent / 'fixtures/workflow_safeguard_oracles.json').read_text(encoding='utf-8'))
        expected = next(case['expected_observed'] for case in oracle['cases'] if case['id'] == 'PROOF-RED-WRONG-SUT-EXCEPTION-001')
        self.assertEqual(expected['status'], 'valid-baseline-failure')
        self.assertEqual(evidence['classification'], 'semantic_red')
        self.assertTrue(evidence['target_hits'])

    def test_uncaught_target_exception_is_a_semantic_red(self):
        (self.root / 'src/one.py').write_text('def double(value):\n    raise RuntimeError("wrong failure")\n', encoding='utf-8')
        (self.root / 'tests/test_one.py').write_text(
            'import unittest\nfrom one import double\n\n'
            'class TestDouble(unittest.TestCase):\n'
            '    def test_double(self):\n        self.assertEqual(double(2), 4)\n',
            encoding='utf-8')
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['case_outcome'], 'error')
        self.assertTrue(evidence['exception_in_target'])
        self.assertEqual(evidence['classification'], 'semantic_red')

    def test_caught_target_exception_does_not_hide_later_test_import_error(self):
        (self.root / 'src/one.py').write_text(
            'def double(value):\n    try:\n        raise KeyError("caught")\n'
            '    except KeyError:\n        return 4\n', encoding='utf-8')
        (self.root / 'tests/test_one.py').write_text(
            'import unittest\nfrom one import double\n\n'
            'class TestDouble(unittest.TestCase):\n'
            '    def test_double(self):\n        self.assertEqual(double(2), 4)\n'
            '        import missing_proof_test_module\n', encoding='utf-8')
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['case_outcome'], 'error')
        self.assertFalse(evidence['exception_in_target'])
        self.assertEqual(evidence['classification'], 'invalid_proof')

    def test_red_green_evidence_rejects_changed_test_source(self):
        workflow = compile_workflow(self.value, self.root)
        red = run_python_proof(workflow, 'proof-double', 'red', self.root)
        (self.root / 'src/one.py').write_text('def double(value):\n    return value * 2\n', encoding='utf-8')
        green_workflow = compile_workflow(self.value, self.root)
        green = run_python_proof(green_workflow, 'proof-double', 'green', self.root)
        test = self.root / 'tests/test_one.py'
        test.write_text(test.read_text(encoding='utf-8') + '\n# changed after red\n', encoding='utf-8')
        latest_workflow = compile_workflow(self.value, self.root)
        checked = validate_proof_evidence(latest_workflow, [red, green], self.root)
        self.assertFalse(checked['valid'])
        self.assertEqual(checked['classifications']['proof-double'], 'stale-proof-pair')

    def test_red_green_evidence_rejects_a_stale_running_build(self):
        workflow = compile_workflow(self.value, self.root)
        red = run_python_proof(workflow, 'proof-double', 'red', self.root)
        (self.root / 'src/one.py').write_text('def double(value):\n    return value * 2\n', encoding='utf-8')
        green_workflow = compile_workflow(self.value, self.root)
        green = run_python_proof(green_workflow, 'proof-double', 'green', self.root)
        (self.root / 'src/one.py').write_text('def double(value):\n    return value * 3\n', encoding='utf-8')
        latest_workflow = compile_workflow(self.value, self.root)
        checked = validate_proof_evidence(latest_workflow, [red, green], self.root)
        self.assertFalse(checked['valid'])
        self.assertEqual(checked['classifications']['proof-double'], 'stale-build')

    def test_isolated_known_bad_challenge_never_changes_repository_target(self):
        target = self.root / 'src/one.py'
        target.write_text('def double(value):\n    return value * 2\n', encoding='utf-8')
        challenge = self.value['safeguards_profile']['proof_contracts'][0]['challenge']
        challenge.update({'before_sha256': sha(b'return value * 2'), 'before_text': 'return value * 2', 'after_text': 'return value + 0'})
        profile = self.value['safeguards_profile']
        profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
        workflow = compile_workflow(self.value, self.root)
        original = target.read_bytes()
        evidence = run_python_proof(workflow, 'proof-double', 'known-bad', self.root)
        self.assertTrue(evidence['isolated_challenge'])
        self.assertEqual(evidence['classification'], 'semantic_red')
        self.assertEqual(target.read_bytes(), original)

    def test_known_good_fixture_runs_the_named_case_against_the_target(self):
        target = self.root / 'src/one.py'
        target.write_text('def double(value):\n    return value * 2\n', encoding='utf-8')
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'known-good', self.root)
        self.assertEqual(evidence['status'], 'passed')
        self.assertEqual(evidence['classification'], 'green')
        self.assertEqual(evidence['known_good_fixture_id'], 'double-v1')

    def test_fault_that_survives_the_test_is_not_a_valid_known_bad_calibration(self):
        target = self.root / 'src/one.py'
        target.write_text('def double(value):\n    return value * 2\n', encoding='utf-8')
        challenge = self.value['safeguards_profile']['proof_contracts'][0]['challenge']
        challenge.update({'before_sha256': sha(b'return value * 2'), 'before_text': 'return value * 2', 'after_text': 'return value * 2'})
        profile = self.value['safeguards_profile']
        profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'known-bad', self.root)
        self.assertEqual(evidence['case_outcome'], 'passed')
        self.assertEqual(evidence['status'], 'blocked')


if __name__ == '__main__':
    unittest.main()
