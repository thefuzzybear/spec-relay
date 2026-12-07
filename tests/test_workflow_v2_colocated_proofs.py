"""Regression tests for explicit co-located Python proof bindings."""
import json
import unittest

import test_workflow_v2_proofs as legacy
from ub_execute.workflow_v2 import WorkflowError, compile_workflow
from ub_execute.workflow_v2.contracts import digest_json
from ub_execute.workflow_v2.colocated_proofs import archive_source
from ub_execute.workflow_v2.proofs import run_python_proof, validate_proof_evidence


class ColocatedProofTests(unittest.TestCase):
    def setUp(self):
        legacy.PythonProofTests.setUp(self)
        self.path = self.root / 'tests/test_one.py'
        self.source = (
            'import unittest\n\n'
            'FACTOR = 2\n\n'
            'def double(value):\n    return value + 1\n\n'
            'class TestDouble(unittest.TestCase):\n'
            '    def test_double(self):\n        self.assertEqual(double(2), 4)\n'
        )
        self.path.write_text(self.source)
        self.contract = self.value['safeguards_profile']['proof_contracts'][0]
        self.contract['target_paths'] = ['tests/test_one.py']
        self.contract['challenge']['path'] = 'tests/test_one.py'
        red_snapshot = archive_source(self.root.resolve(), self.source.encode('utf-8'))
        self.contract['colocated_binding'] = {'version': 1, 'mutable_functions': ['double'],
                                              'red_source_snapshot': red_snapshot}
        if 'tests/test_one.py' not in self.value['tasks'][0]['scope']:
            self.value['tasks'][0]['scope'].append('tests/test_one.py')
        self._revision()

    def tearDown(self):
        legacy.PythonProofTests.tearDown(self)

    def _revision(self):
        profile = self.value['safeguards_profile']
        profile['profile_revision'] = digest_json({key: value for key, value in profile.items() if key != 'profile_revision'})

    def _archive_red_source(self):
        self.contract['colocated_binding']['red_source_snapshot'] = archive_source(
            self.root.resolve(), self.path.read_bytes())
        self._revision()

    def _phases(self):
        self.path.write_text(self.source)
        self._archive_red_source()
        self.path.write_text(self.source.replace('return value + 1', 'return value * 2'))
        workflow = compile_workflow(self.value, self.root)
        red = run_python_proof(workflow, 'proof-double', 'red', self.root)
        return workflow, [red, *[run_python_proof(workflow, 'proof-double', phase, self.root)
                                 for phase in ('green', 'known-good', 'known-bad')]]

    def test_red_snapshot_reference_rejects_invalid_types(self):
        for value in (None, False, 1, "snapshot", [], {}, {"path": "x", "sha256": "bad"}):
            with self.subTest(value=value):
                self.contract['colocated_binding']['red_source_snapshot'] = value
                self._revision()
                with self.assertRaises(WorkflowError):
                    compile_workflow(self.value, self.root)

    def test_archived_red_keeps_actual_hashes_and_distinct_build(self):
        workflow, evidence = self._phases()
        self.assertEqual(evidence[0]['status'], 'passed', evidence[0])
        self.assertEqual(evidence[0]['test_source_sha256'], evidence[0]['test_source_sha256_after'])
        self.assertEqual(evidence[0]['executed_test_source_sha256'], evidence[0]['test_source_sha256'])
        self.assertEqual(evidence[0]['executed_test_source_sha256_after'], evidence[0]['test_source_sha256_after'])
        self.assertNotEqual(evidence[0]['root_test_source_sha256'], evidence[0]['test_source_sha256'])
        self.assertNotEqual(evidence[0]['build_id'], evidence[1]['build_id'])
        forged = json.loads(json.dumps(evidence))
        forged[0]['build_id'] = forged[1]['build_id']
        forged[0]['evidence_hash'] = digest_json({key: value for key, value in forged[0].items() if key != 'evidence_hash'})
        self.assertFalse(validate_proof_evidence(workflow, forged, self.root)['valid'])

    def test_colocated_rejects_directory_and_native_loading_inputs(self):
        for imports, expression in [
            ('import os\n', 'os.getcwd()'),
            ('from pathlib import Path\n', 'Path.cwd()'),
            ('from os import getcwd as current_directory\n', 'current_directory()'),
            ('import ctypes\n', 'value'),
            ('', '__builtins__["open"]'),
        ]:
            with self.subTest(expression=expression):
                source = imports + self.source.replace('return value + 1', 'return ' + expression)
                self.path.write_text(source)
                self._archive_red_source()
                with self.assertRaises(WorkflowError):
                    compile_workflow(self.value, self.root)

    def test_direct_colocated_red_without_adapter_pin_keeps_actual_source(self):
        self.contract['colocated_binding'].pop('red_source_snapshot')
        self._revision()
        workflow = compile_workflow(self.value, self.root)
        red = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.path.write_text(self.source.replace('return value + 1', 'return value * 2'))
        workflow = compile_workflow(self.value, self.root)
        evidence = [red, *[run_python_proof(workflow, 'proof-double', phase, self.root)
                          for phase in ('green', 'known-good', 'known-bad')]]
        self.assertTrue(validate_proof_evidence(workflow, evidence, self.root)['valid'])

    def test_archived_red_preserves_full_standards_adapter_pin(self):
        from ub_execute.workflow_v2.contracts import sha256
        from ub_execute.workflow_v2.native_proofs import NATIVE_RULES
        good = self.source.replace('return value + 1', 'return value * 2')
        self.path.write_text(good)
        source = self.root / 'src/example.ts'
        source.write_text('export const answer: number = 42;\n')
        parser = self.root / 'node_modules/typescript/lib/typescript.js'
        parser.parent.mkdir(parents=True)
        parser.write_text('// Parser path fixture; this test runs only Python proof.\n')
        self.value['checks'][0]['inputs'].append('src/example.ts')
        self.value['tasks'][0]['scope'].append('src/example.ts')
        profile = self.value['safeguards_profile']
        profile['version'] = 2
        profile['ruleset_sha256'] = sha256(json.dumps(sorted(NATIVE_RULES), separators=(',', ':')).encode())
        profile['standards_profiles'] = [{
            'language': 'typescript', 'task_ids': ['A'], 'paths': ['src/example.ts'],
            'rule_ids': ['TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION'],
            'checks': [{'id': 'core', 'role': role} for role in ('parser', 'lint', 'typecheck')],
            'exceptions': [], 'sql_cases': [], 'proof_contract_ids': [], 'parser_module': str(parser),
            'check_adapters': [{'check_id': 'core', 'adapter_files': [
                {'path': 'tests/test_one.py', 'sha256': sha256(self.path.read_bytes())}],
                'fingerprint_paths': ['src/example.ts'], 'receipt_schema': 'command-receipt-v1'}],
        }]
        self._revision()
        snapshot = self.contract['colocated_binding'].pop('red_source_snapshot')
        self._revision()
        with self.assertRaisesRegex(WorkflowError, 'archived red source snapshot'):
            compile_workflow(self.value, self.root)
        self.contract['colocated_binding']['red_source_snapshot'] = snapshot
        self._revision()
        workflow = compile_workflow(self.value, self.root)
        evidence = [run_python_proof(workflow, 'proof-double', phase, self.root)
                    for phase in ('red', 'green', 'known-good', 'known-bad')]
        self.assertTrue(validate_proof_evidence(workflow, evidence, self.root)['valid'])
        self.assertEqual(self.path.read_text(), good)
        self.path.write_text(good.replace('return value * 2', 'return value * 3'))
        with self.assertRaisesRegex(WorkflowError, 'adapter file digest is stale'):
            compile_workflow(self.value, self.root)

    def test_private_adapter_is_an_immutable_runtime_input(self):
        source = self.source.replace('import unittest', 'import unittest\nfrom pathlib import Path')
        source = source.replace('return value + 1', 'return value * 2')
        source = source.replace('        self.assertEqual(double(2), 4)',
            '        try:\n'
            '            Path("proof-adapter/sitecustomize.py").write_text("changed")\n'
            '        except PermissionError:\n'
            '            pass\n'
            '        self.assertEqual(double(2), 4)')
        self.path.write_text(source)
        self._archive_red_source()
        evidence = run_python_proof(compile_workflow(self.value, self.root), 'proof-double', 'green', self.root)
        self.assertEqual(evidence['case_outcome'], 'passed')
        self.assertEqual(evidence['status'], 'blocked')
        self.assertIn('write_to_bound_input', evidence['policy_violations'])

    def test_named_proof_selection_does_not_waive_full_required_check(self):
        from ub_execute.workflow_v2 import run_check
        self.source += ('\n    def test_unselected_failure(self):\n'
                        '        raise RuntimeError("Full check must reject this case")\n')
        workflow, evidence = self._phases()
        checked = validate_proof_evidence(workflow, evidence, self.root)
        self.assertTrue(checked['valid'], checked)
        check = run_check(workflow, 'core', self.root)
        self.assertEqual(check['status'], 'blocked', check)
        self.assertEqual(check['exit_code'], 1, check)
        self.assertTrue(check['evidence_valid'], check)
        self.assertFalse(check['timed_out'], check)

    def test_colocated_real_red_and_green_keep_immutable_program(self):
        workflow, evidence = self._phases()
        self.assertNotEqual(evidence[0]['test_source_sha256'], evidence[1]['test_source_sha256'])
        self.assertEqual(evidence[0]['immutable_inputs_sha256'], evidence[1]['immutable_inputs_sha256'])
        result = validate_proof_evidence(workflow, evidence, self.root)
        self.assertTrue(result['valid'], result)

    def test_colocated_binding_rejects_changed_assertion_import_global_and_helper(self):
        mutations = [
            ('self.assertEqual(double(2), 4)', 'self.assertEqual(double(2), 5)'),
            ('import unittest', 'import unittest\nimport os'),
            ('FACTOR = 2', 'FACTOR = 3'),
            ('def double(value):', 'def double(value=2):'),
        ]
        for before, after in mutations:
            with self.subTest(before=before):
                self.path.write_text(self.source)
                workflow, evidence = self._phases()
                self.path.write_text(self.path.read_text().replace(before, after))
                with self.assertRaisesRegex(WorkflowError, 'immutable source'):
                    validate_proof_evidence(workflow, evidence, self.root)

    def test_colocated_binding_rejects_mutable_test_or_assertions(self):
        for name, source in [('TestDouble', self.source), ('double', self.source.replace('return value + 1', 'assert value == 2\n    return value + 1'))]:
            with self.subTest(name=name):
                self.path.write_text(source)
                self.contract['colocated_binding']['mutable_functions'] = [name]
                self._revision()
                with self.assertRaises(WorkflowError):
                    compile_workflow(self.value, self.root)

    def test_colocated_binding_does_not_count_test_as_target(self):
        self.path.write_text(self.source.replace('double(2)', '3'))
        self._archive_red_source()
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['status'], 'blocked')
        self.assertFalse(evidence['target_hits'])

    def test_colocated_binding_rejects_undeclared_import_and_dynamic_lookup(self):
        for addition in ('import missing_helper\n', 'VALUE = globals()\n', 'import importlib\n'):
            with self.subTest(addition=addition):
                self.path.write_text(addition + self.source)
                with self.assertRaises(WorkflowError):
                    compile_workflow(self.value, self.root)

    def test_colocated_binding_freezes_imported_helper_and_directory_inputs(self):
        helper = self.root / 'tests/helper.py'
        helper.write_text('EXPECTED = 4\n')
        self.value['checks'][0]['inputs'].append('tests')
        self.source = 'from helper import EXPECTED\n' + self.source.replace('double(2), 4', 'double(2), EXPECTED')
        self.path.write_text(self.source)
        workflow, evidence = self._phases()
        self.assertTrue(validate_proof_evidence(workflow, evidence, self.root)['valid'])
        helper.write_text('EXPECTED = 5\n')
        self.assertFalse(validate_proof_evidence(workflow, evidence, self.root)['valid'])

    def test_colocated_from_package_rejects_undeclared_submodule(self):
        package = self.root / 'tests/pkg'
        package.mkdir()
        (package / '__init__.py').write_text('')
        (package / 'helper.py').write_text('EXPECTED = 4\n')
        self.path.write_text('from pkg import helper\n' + self.source)
        self._archive_red_source()
        self.value['checks'][0]['inputs'].append('tests/pkg/__init__.py')
        with self.assertRaisesRegex(WorkflowError, 'undeclared'):
            compile_workflow(self.value, self.root)

    def test_colocated_namespace_and_package_initializer_are_not_omitted(self):
        package = self.root / 'tests/pkg'
        package.mkdir()
        (package / 'helper.py').write_text('EXPECTED = 4\n')
        self.path.write_text('import pkg.helper\n' + self.source)
        self._archive_red_source()
        self.value['checks'][0]['inputs'].append('tests/pkg/helper.py')
        # Namespace packages are outside this restricted import model.
        with self.assertRaises(WorkflowError):
            compile_workflow(self.value, self.root)
        (package / '__init__.py').write_text('')
        with self.assertRaisesRegex(WorkflowError, 'initializer'):
            compile_workflow(self.value, self.root)
        self.value['checks'][0]['inputs'].append('tests/pkg/__init__.py')
        compile_workflow(self.value, self.root)

    def test_colocated_binding_rejects_symlinks_and_missing_inputs(self):
        for kind in ('symlink', 'missing'):
            with self.subTest(kind=kind):
                extra = self.root / ('extra-' + kind + '.py')
                if kind == 'symlink':
                    extra.symlink_to(self.path)
                self.value['checks'][0]['inputs'].append(extra.name)
                with self.assertRaises(WorkflowError):
                    compile_workflow(self.value, self.root)
                self.value['checks'][0]['inputs'].pop()

    def test_colocated_utf8_crlf_body_offsets_remain_exact(self):
        self.source = '# café\r\n' + self.source.replace('\n', '\r\n')
        self.path.write_bytes(self.source.encode('utf-8'))
        self._archive_red_source()
        # Keep exact CRLF bytes on both phases rather than text-mode normalization.
        red = run_python_proof(compile_workflow(self.value, self.root), 'proof-double', 'red', self.root)
        self.path.write_bytes(self.source.replace('return value + 1', 'return value * 2').encode('utf-8'))
        workflow = compile_workflow(self.value, self.root)
        green = run_python_proof(workflow, 'proof-double', 'green', self.root)
        self.assertEqual(red['immutable_inputs_sha256'], green['immutable_inputs_sha256'])
        self.assertEqual(red['status'], 'passed')
        self.assertEqual(green['status'], 'passed')

    def test_colocated_multiline_phases_keep_exact_attribution(self):
        from ub_execute.workflow_v2.contracts import sha256
        self.contract['challenge'].update(before_text='return intermediate', after_text='return intermediate + 1', before_sha256=sha256(b'return intermediate'))
        self._revision()
        red = run_python_proof(compile_workflow(self.value, self.root), 'proof-double', 'red', self.root)
        self.path.write_text(self.source.replace('return value + 1', 'intermediate = value * 2\n    return intermediate'))
        workflow = compile_workflow(self.value, self.root)
        evidence = [red, *[run_python_proof(workflow, 'proof-double', phase, self.root) for phase in ('green', 'known-good', 'known-bad')]]
        self.assertNotEqual(red['colocated_execution']['target_spans'], evidence[1]['colocated_execution']['target_spans'])
        self.assertNotEqual(red['colocated_execution']['execution_environment_sha256'], evidence[1]['colocated_execution']['execution_environment_sha256'])
        self.assertTrue(validate_proof_evidence(workflow, evidence, self.root)['valid'])
        for key in ('target_spans', 'source_snapshot', 'span_binding_sha256', 'execution_environment_sha256'):
            with self.subTest(key=key):
                forged = json.loads(json.dumps(evidence))
                forged[0]['colocated_execution'][key] = forged[1]['colocated_execution'][key]
                forged[0]['evidence_hash'] = digest_json({name: value for name, value in forged[0].items() if name != 'evidence_hash'})
                self.assertFalse(validate_proof_evidence(workflow, forged, self.root)['valid'])

    def test_colocated_binding_rejects_forged_red_source_hashes(self):
        workflow, evidence = self._phases()
        forged = json.loads(json.dumps(evidence))
        forged[0]['target_source_sha256'] = 'f' * 64
        forged[0]['target_source_sha256_after'] = 'f' * 64
        forged[0]['evidence_hash'] = digest_json({key: value for key, value in forged[0].items() if key != 'evidence_hash'})
        self.assertFalse(validate_proof_evidence(workflow, forged, self.root)['valid'])

    def test_colocated_binding_rejects_undeclared_reads_and_global_mutation(self):
        cases = [
            ('def double(value):\n    return open(\"hidden.json\").read()\n', ['double']),
            ('from pathlib import Path\n\nCACHE = []\n\ndef double(value):\n    CACHE.append(value)\n    return value\n', ['double']),
            ('CACHE = []\nALIAS = CACHE\n\ndef double(value):\n    ALIAS.append(value)\n    return value\n', ['double']),
            ('CACHE = list()\n\ndef double(value):\n    CACHE.append(value)\n    return value\n', ['double']),
            ('CACHE = []\ndef append_expected(values):\n    values.append(0)\n\ndef double(value):\n    append_expected(CACHE)\n    return value\n', ['double']),
        ]
        for replacement, selectors in cases:
            with self.subTest(replacement=replacement):
                prefix = self.source[:self.source.index('def double(value):')]
                suffix = self.source[self.source.index('class TestDouble') :]
                self.path.write_text(prefix + replacement + suffix)
                self.contract['colocated_binding']['mutable_functions'] = selectors
                self._revision()
                with self.assertRaises(WorkflowError):
                    compile_workflow(self.value, self.root)

    def test_colocated_runner_blocks_reads_outside_private_run_root(self):
        self.path.write_text(
            'import unittest\nfrom pathlib import Path\n\n'
            'def double(value):\n    return value + 1\n\n'
            'class TestDouble(unittest.TestCase):\n'
            '    def test_double(self):\n'
            '        Path(\"/etc/hosts\").read_text()\n'
            '        self.assertEqual(double(2), 4)\n'
        )
        self._archive_red_source()
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['status'], 'blocked')
        self.assertEqual(evidence['exception_type'], 'PermissionError')

    def test_colocated_runner_blocks_undeclared_file_under_repository_root(self):
        hidden = self.root / 'hidden-input.json'
        hidden.write_text('{\"secret\":true}\n')
        self.path.write_text(
            'import unittest\nfrom pathlib import Path\n\n'
            'def double(value):\n    return value + 1\n\n'
            'class TestDouble(unittest.TestCase):\n'
            '    def test_double(self):\n'
            f'        Path({str(hidden)!r}).read_text()\n'
            '        self.assertEqual(double(2), 4)\n'
        )
        self._archive_red_source()
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['status'], 'blocked')
        self.assertEqual(evidence['exception_type'], 'PermissionError')

    def test_colocated_runner_preserves_bound_source_from_child_writes(self):
        original = self.source
        self.path.write_text(
            'import unittest\nfrom pathlib import Path\n\n'
            'def double(value):\n    return value + 1\n\n'
            'class TestDouble(unittest.TestCase):\n'
            '    def test_double(self):\n'
            '        Path(__file__).write_text(\"changed\")\n'
            '        self.assertEqual(double(2), 4)\n'
        )
        self._archive_red_source()
        expected = self.path.read_bytes()
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['status'], 'blocked')
        self.assertEqual(self.path.read_bytes(), expected)

    def test_colocated_runner_blocks_caught_hardlink_policy_violation(self):
        self.path.write_text(
            'import os\nimport unittest\nfrom pathlib import Path\n\n'
            'def double(value):\n    return value + 1\n\n'
            'class TestDouble(unittest.TestCase):\n'
            '    def test_double(self):\n'
            '        try:\n'
            '            os.link(__file__, str(Path(__file__).with_suffix(".link")))\n'
            '        except PermissionError:\n'
            '            pass\n'
            '        self.assertEqual(double(2), 3)\n'
        )
        self._archive_red_source()
        workflow = compile_workflow(self.value, self.root)
        evidence = run_python_proof(workflow, 'proof-double', 'red', self.root)
        self.assertEqual(evidence['status'], 'blocked')
        self.assertIn('hardlink_creation', evidence['policy_violations'])

    def test_colocated_binding_rejects_missing_or_forged_digest(self):
        workflow, evidence = self._phases()
        for replacement in (None, '0' * 64):
            modified = json.loads(json.dumps(evidence))
            if replacement is None:
                modified[0].pop('immutable_inputs_sha256')
            else:
                modified[0]['immutable_inputs_sha256'] = replacement
            modified[0]['evidence_hash'] = digest_json({key: value for key, value in modified[0].items() if key != 'evidence_hash'})
            self.assertFalse(validate_proof_evidence(workflow, modified, self.root)['valid'])

    def test_colocated_binding_rejects_unverifiable_historical_source_and_keeps_record(self):
        workflow, evidence = self._phases()
        snapshot = evidence[0]['colocated_execution']['source_snapshot']
        (self.root / snapshot['path']).unlink()
        self.assertEqual(len(evidence), 4)
        with self.assertRaisesRegex(WorkflowError, 'missing or unsafe'):
            validate_proof_evidence(workflow, evidence, self.root)
