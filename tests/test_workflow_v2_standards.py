import hashlib
import json
import shutil
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract
from ub_execute.workflow_v2 import WorkflowError, compile_workflow, run_check
from ub_execute.workflow_v2.contracts import digest_json
from ub_execute.workflow_v2.standards import check_standards, validate_profiles


def existing_node_modules():
    for parent in Path(__file__).resolve().parents:
        candidate = parent / 'backkr-staging' / 'node_modules'
        if (candidate / 'typescript/lib/typescript.js').is_file():
            return candidate
    return Path('/nonexistent/spec-relay-node-modules')


class StandardsProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        value = add_proof_contract(fixture(self.root), self.root)
        target = self.root / 'src/one.py'
        target.write_text('def double(value):\n    return value * 2\n', encoding='utf-8')
        value['safeguards_profile']['standards_profiles'] = [{
            'language': 'python', 'task_ids': ['A'], 'paths': ['src/one.py', 'tests/test_one.py'],
            'rule_ids': ['PY.CAST', 'PY.ANY', 'PY.SUPPRESSION'],
            'checks': [{'id': 'core', 'role': 'unit'}], 'exceptions': [], 'sql_cases': [], 'proof_contract_ids': [],
        }]
        profile = value['safeguards_profile']
        profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
        self.value = value

    def tearDown(self):
        self.temp.cleanup()

    def test_python_ast_profile_blocks_cast_any_and_suppressions_after_real_check(self):
        source = self.root / 'src/one.py'
        source.write_text(
            'from typing import Any, cast\n'
            'def double(value: Any):\n'
            '    result = cast(int, value)  # type: ignore\n'
            '    return result * 2\n', encoding='utf-8')
        workflow = compile_workflow(self.value, self.root)
        evidence = run_check(workflow, 'core', self.root)
        self.assertEqual(evidence['status'], 'passed')
        report = check_standards(workflow, 'A', self.root, [evidence])
        self.assertEqual(report['status'], 'blocked')
        self.assertEqual({finding['rule_id'] for finding in report['findings']}, {'PY.CAST', 'PY.ANY', 'PY.SUPPRESSION'})

    def test_clean_python_profile_passes_with_current_named_check_evidence(self):
        workflow = compile_workflow(self.value, self.root)
        evidence = run_check(workflow, 'core', self.root)
        report = check_standards(workflow, 'A', self.root, [evidence])
        self.assertEqual(report['status'], 'passed', report['findings'])

    def test_stale_or_missing_runner_evidence_blocks_language_profile(self):
        workflow = compile_workflow(self.value, self.root)
        report = check_standards(workflow, 'A', self.root, [])
        self.assertEqual(report['status'], 'blocked')
        self.assertEqual(report['findings'][0]['status'], 'blocked')

    def test_language_profiles_cannot_omit_core_rules_or_waive_core_bans(self):
        from ub_execute.workflow_v2.standards import validate_profiles
        profile = dict(self.value['safeguards_profile']['standards_profiles'][0])
        profile['rule_ids'] = ['PY.PUBLIC-ANNOTATIONS']
        with self.assertRaisesRegex(WorkflowError, 'omits one or more required safety rules'):
            validate_profiles([profile], self.value, self.root.resolve())
        profile['rule_ids'] = ['PY.CAST', 'PY.ANY', 'PY.SUPPRESSION']
        profile['exceptions'] = [{'rule_id': 'PY.ANY', 'path': 'src/one.py', 'reason': 'test', 'approval_ref': 'approval-1', 'expires_after_candidate_cycle': 1}]
        with self.assertRaisesRegex(WorkflowError, 'cannot waive a core'):
            validate_profiles([profile], self.value, self.root.resolve())

    def test_typescript_blocks_when_target_repo_has_no_parser_lint_or_typecheck(self):
        value = self.value
        value['tasks'][0]['scope'].append('src/example.ts')
        (self.root / 'src/example.ts').write_text('const user = payload as any as User;\n', encoding='utf-8')
        value['safeguards_profile']['standards_profiles'].append({
            'language': 'typescript', 'task_ids': ['A'], 'paths': ['src/example.ts'],
            'rule_ids': ['TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION'],
            'checks': [],
            'exceptions': [], 'sql_cases': [], 'proof_contract_ids': [],
            'parser_module': str(existing_node_modules() / 'typescript/lib/typescript.js'),
        })
        profile = value['safeguards_profile']
        profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
        workflow = compile_workflow(value, self.root)
        checks = [run_check(workflow, 'core', self.root)]
        report = check_standards(workflow, 'A', self.root, checks)
        self.assertEqual(report['status'], 'blocked')
        self.assertTrue(report['unsupported'])
        self.assertIn('unsupported', {finding['status'] for finding in report['findings']})
        self.assertIn('TS.ANY', {finding.get('rule_id') for finding in report['findings']})

    def test_typescript_ast_allows_as_const_and_satisfies(self):
        from ub_execute.workflow_v2.standards import _typescript_violations
        module = existing_node_modules() / 'typescript/lib/typescript.js'
        if not module.is_file():
            self.skipTest('Existing TypeScript parser module is unavailable on this host.')
        source = self.root / 'permitted.ts'
        source.write_text("const mode = 'safe' as const;\nconst options = { mode } satisfies Options;\n", encoding='utf-8')
        result = _typescript_violations(source, str(module), {'TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION'})
        self.assertIsNotNone(result)
        self.assertEqual(result[0], [])

    def test_typescript_ast_blocks_any_double_assertion_nonnull_and_suppression(self):
        from ub_execute.workflow_v2.standards import _typescript_violations
        module = existing_node_modules() / 'typescript/lib/typescript.js'
        if not module.is_file():
            self.skipTest('Existing TypeScript parser module is unavailable on this host.')
        source = self.root / 'unsafe.ts'
        source.write_text('const user = payload as any as User; // @ts-ignore\nconst value = maybe!;\n', encoding='utf-8')
        selected = {'TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION'}
        result = _typescript_violations(source, str(module), selected)
        self.assertIsNotNone(result)
        self.assertTrue({'TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION'} <=
                        {item['rule_id'] for item in result[0]})

    def _native_typescript_profile(self):
        from ub_execute.workflow_v2.standards import _native_source_fingerprint
        source = self.root / 'src/example.ts'
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text('const answer: number = 42;\n', encoding='utf-8')
        parser = self.root / 'node_modules/typescript/lib/typescript.js'
        parser.parent.mkdir(parents=True)
        parser.write_text('// installed parser fixture\n', encoding='utf-8')
        adapter = self.root / 'test_adapter.py'
        adapter.write_text('# approved adapter fixture\n', encoding='utf-8')
        check = self.value['checks'][0]
        check['inputs'] = list(dict.fromkeys([*check['inputs'], 'src/example.ts', 'test_adapter.py']))
        self.value['tasks'][0]['scope'].append('src/example.ts')
        self.value['safeguards_profile']['version'] = 2
        profile = {
            'language': 'typescript', 'task_ids': ['A'], 'paths': ['src/example.ts'],
            'rule_ids': ['TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION'],
            'checks': [{'id': 'core', 'role': 'parser'}, {'id': 'core', 'role': 'lint'}, {'id': 'core', 'role': 'typecheck'}],
            'exceptions': [], 'sql_cases': [], 'proof_contract_ids': [], 'parser_module': str(parser),
            'check_adapters': [{'check_id': 'core', 'adapter_files': [{'path': 'test_adapter.py', 'sha256': hashlib.sha256(adapter.read_bytes()).hexdigest()}],
                                'fingerprint_paths': ['src/example.ts'], 'receipt_schema': 'command-receipt-v1'}],
        }
        return profile, _native_source_fingerprint

    def test_v2_typescript_accepts_only_digest_bound_adapter(self):
        profile, _ = self._native_typescript_profile()
        validate_profiles([profile], self.value, self.root.resolve())
        profile['check_adapters'][0]['adapter_files'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(WorkflowError, 'digest is stale'):
            validate_profiles([profile], self.value, self.root.resolve())

    def test_mixed_profile_python_contracts_keep_v1_validation_rules(self):
        from ub_execute.workflow_v2.proofs import _validate_python_contracts
        contracts = self.value['safeguards_profile']['proof_contracts']
        self.assertIsNotNone(_validate_python_contracts(self.value, self.root.resolve(), contracts))
        mixed = [dict(contracts[0], native_runner={'kind': 'vitest-json-v1'})]
        with self.assertRaisesRegex(WorkflowError, 'subset is invalid'):
            _validate_python_contracts(self.value, self.root.resolve(), mixed)

    def test_native_receipt_requires_current_fingerprint_and_private_report(self):
        from ub_execute.workflow_v2.standards import _native_check_receipt
        profile, fingerprint = self._native_typescript_profile()
        binding = profile['check_adapters'][0]
        report_path = self.root / 'native-report.txt'
        report_path.write_text('vitest output\n', encoding='utf-8')
        report_path.chmod(0o600)
        log_path = self.root / 'native-log.txt'
        source_hash = fingerprint(self.root.resolve(), binding['fingerprint_paths'])
        receipt = {'native_exit_code': 0, 'report_path': 'native-report.txt',
                   'report_sha256': hashlib.sha256(report_path.read_bytes()).hexdigest(),
                   'source_fingerprint_before': source_hash, 'source_fingerprint_after': source_hash}
        log_path.write_text(json.dumps(receipt) + '\n', encoding='utf-8')
        evidence = {'check_id': 'core', 'raw_log': {'path': str(log_path)}, 'status': 'passed'}
        workflow = {'input': {'checks': self.value['checks']}}
        with mock.patch('ub_execute.workflow_v2.state._check_evidence', return_value=True):
            self.assertTrue(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), 'candidate'))
            receipt['native_exit_code'] = 1
            log_path.write_text(json.dumps(receipt) + '\n', encoding='utf-8')
            self.assertFalse(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), 'candidate'))
            receipt['native_exit_code'] = 0
            receipt['source_fingerprint_after'] = 'f' * 64
            log_path.write_text(json.dumps(receipt) + '\n', encoding='utf-8')
            self.assertFalse(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), 'candidate'))
            receipt['source_fingerprint_after'] = source_hash
            receipt['report_path'] = 'missing-report.txt'
            log_path.write_text(json.dumps(receipt) + '\n', encoding='utf-8')
            self.assertFalse(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), 'candidate'))

    def test_legacy_json_config_is_not_a_modern_manifest(self):
        from ub_execute.workflow_v2.standards import _native_check_receipt
        profile, fingerprint = self._native_typescript_profile()
        binding = profile['check_adapters'][0]
        config = self.root / 'runner-config.json'
        config.write_text('{"task_id":"A"}\n')
        binding['adapter_files'].append({'path': config.name, 'sha256': hashlib.sha256(config.read_bytes()).hexdigest()})
        self.value['checks'][0]['inputs'].append(config.name)
        validate_profiles([profile], self.value, self.root.resolve())
        config_bytes = config.read_bytes()
        config.write_text('{"task_id":"changed"}\n')
        with self.assertRaisesRegex(WorkflowError, 'digest is stale'):
            validate_profiles([profile], self.value, self.root.resolve())
        config.write_bytes(config_bytes)
        report = self.root / 'legacy-report.txt'
        report.write_text('Actual repository command output\n')
        report.chmod(0o600)
        source_hash = fingerprint(self.root.resolve(), binding['fingerprint_paths'])
        receipt = {'native_exit_code': 0, 'report_path': report.name,
                   'report_sha256': hashlib.sha256(report.read_bytes()).hexdigest(),
                   'source_fingerprint_before': source_hash, 'source_fingerprint_after': source_hash}
        log = self.root / 'legacy.log'
        evidence = {'check_id': 'core', 'raw_log': {'path': str(log)}, 'status': 'passed'}
        workflow = {'input': {'checks': self.value['checks']}}
        with mock.patch('ub_execute.workflow_v2.state._check_evidence', return_value=True):
            log.write_text(json.dumps(receipt) + '\n')
            self.assertTrue(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), 'candidate'))
            for field, invalid in [('native_exit_code', 7), ('report_sha256', '0' * 64),
                                   ('source_fingerprint_after', '0' * 64), ('report_path', 'missing.txt')]:
                with self.subTest(field=field):
                    log.write_text(json.dumps(dict(receipt, **{field: invalid})) + '\n')
                    self.assertFalse(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), 'candidate'))
            log.write_text(json.dumps(receipt) + '\n')
            report.chmod(0o644)
            self.assertFalse(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), 'candidate'))
            report.chmod(0o600)
            workflow['input']['checks'][0] = dict(workflow['input']['checks'][0], kind='command', runner='command',
                                                report={'format': 'exit-zero', 'minimum_tests': 0})
            self.assertFalse(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), 'candidate'))
            binding['adapter_files'] = binding['adapter_files'][:1]
            self.assertFalse(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), 'candidate'))

    def test_legacy_json_receipt_passes_with_real_check_evidence(self):
        from ub_execute.workflow_v2.standards import _native_check_receipt
        profile, fingerprint = self._native_typescript_profile()
        binding = profile['check_adapters'][0]
        config = self.root / 'runner-config.json'
        config.write_text('{"task_id":"A"}\n')
        binding['adapter_files'].append({'path': config.name, 'sha256': hashlib.sha256(config.read_bytes()).hexdigest()})
        self.value['checks'][0]['inputs'].append(config.name)
        report = self.root / 'legacy-report.txt'
        report.write_text('Repository checks passed\n')
        report.chmod(0o600)
        source_hash = fingerprint(self.root.resolve(), binding['fingerprint_paths'])
        receipt = {'native_exit_code': 0, 'report_path': report.name,
                   'report_sha256': hashlib.sha256(report.read_bytes()).hexdigest(),
                   'source_fingerprint_before': source_hash, 'source_fingerprint_after': source_hash}
        adapter = self.root / 'test_adapter.py'
        adapter.write_text('import json, unittest\n'
                           'class RepositoryTest(unittest.TestCase):\n'
                           '    def test_repository(self):\n'
                           '        self.assertEqual(6 * 7, 42)\n'
                           'print(json.dumps(' + repr(receipt) + '))\n'
                           'if __name__ == \"__main__\": unittest.main()\n')
        binding['adapter_files'][0]['sha256'] = hashlib.sha256(adapter.read_bytes()).hexdigest()
        repository = dict(self.value['checks'][0], id='repository',
                          argv=['python3', '-m', 'unittest', 'test_adapter'], environment={'PYTHONPATH': '.'})
        self.value['checks'].append(repository)
        binding['check_id'] = 'repository'
        for item in profile['checks']:
            item['id'] = 'repository'
        validate_profiles([profile], self.value, self.root.resolve())
        self.value['safeguards_profile']['version'] = 1
        workflow = compile_workflow(self.value, self.root)
        evidence = run_check(workflow, 'repository', self.root)
        from ub_execute.workflow_v2 import candidate_fingerprint
        candidate = candidate_fingerprint(workflow, self.root)
        self.assertEqual(evidence['status'], 'passed')
        self.assertTrue(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), candidate))
        (self.root / 'src/example.ts').write_text('const answer: number = 43;\n')
        self.assertFalse(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), candidate))

    def test_v2_stream_native_receipt_replays_current_and_frozen_logs(self):
        import sys
        from copy import deepcopy
        from ub_execute.workflow_v2 import candidate_fingerprint, compile_workflow, run_check_streams
        from ub_execute.workflow_v2.repository_check import run_repository_check
        from ub_execute.workflow_v2.standards import _native_check_receipt
        profile, _ = self._native_typescript_profile()
        binding = profile['check_adapters'][0]
        manifest_path = '.state/check/manifest.json'
        manifest = self.root / manifest_path
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps({'schema': 'workflow-v2-repository-check', 'version': 1,
                                       'paths': binding['fingerprint_paths'], 'commands': [
                                           {'role': role, 'argv': [sys.executable, '-c', 'print("checked")'],
                                            'environment': {}, 'timeout_seconds': 10}
                                           for role in ('lint', 'typecheck')]}))
        binding['adapter_files'].append({'path': manifest_path, 'sha256': hashlib.sha256(manifest.read_bytes()).hexdigest()})
        receipt = run_repository_check(self.root.resolve(), manifest_path)['receipt']
        value = add_proof_contract(fixture(self.root), self.root)
        repository_check = dict(value['checks'][0], id='repository', kind='command', runner='command',
                                report={'format': 'exit-zero', 'minimum_tests': 0},
                                argv=[sys.executable, '-c', 'print(' + repr(json.dumps(receipt)) + ')'])
        value['checks'].append(repository_check)
        binding['check_id'] = 'repository'
        workflow = compile_workflow(value, self.root)
        evidence = run_check_streams(workflow, 'repository', self.root, self.root / 'stream-logs')
        candidate = candidate_fingerprint(workflow, self.root)
        self.assertTrue(_native_check_receipt(workflow, evidence, binding, self.root.resolve(), candidate))
        frozen_root = self.root / 'snapshot'
        frozen_root.mkdir()
        for name in ('src', 'tests', '.specs', 'context.md', '.state/check'):
            source = self.root / name
            if source.is_dir():
                shutil.copytree(source, frozen_root / name)
            elif source.is_file():
                shutil.copy2(source, frozen_root / name)
        report_target = frozen_root / receipt['report_path']
        report_target.parent.mkdir(parents=True, mode=0o700)
        shutil.copy2(self.root / receipt['report_path'], report_target)
        for item in evidence['raw_logs'].values():
            source = Path(item['path'])
            target = frozen_root / source.relative_to(self.root.resolve())
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
            target.chmod(0o400)
        frozen = deepcopy(workflow)
        frozen['frozen_source'] = {'schema': 'test'}
        self.assertTrue(_native_check_receipt(frozen, evidence, binding, frozen_root.resolve(), candidate))

    def test_python_profile_cannot_cache_away_native_receipt_for_shared_check(self):
        from ub_execute.workflow_v2 import standards as standards_module
        ts_profile, _ = self._native_typescript_profile()
        ts_profile['check_adapters'][0]['fingerprint_paths'] = ['src', 'test_adapter.py']
        ts_profile['checks'] = [{'id': 'core', 'role': 'parser'}, {'id': 'core', 'role': 'lint'},
                                {'id': 'core', 'role': 'typecheck'}]
        python_profile = self.value['safeguards_profile']['standards_profiles'][0]
        python_profile['checks'] = [{'id': 'core', 'role': 'unit'}]
        workflow_input = self.value
        workflow_input['safeguards_profile']['standards_profiles'] = [python_profile, ts_profile]
        workflow = {'workflow_hash': 'workflow-hash', 'repository_root': str(self.root.resolve()), 'input': workflow_input}
        evidence = [{'check_id': 'core', 'status': 'passed'}]
        for profiles in ([python_profile, ts_profile], [ts_profile, python_profile]):
            workflow_input['safeguards_profile']['standards_profiles'] = profiles
            with mock.patch.object(standards_module, 'validate_compiled_workflow', return_value=self.root.resolve()), \
                    mock.patch.object(standards_module, 'candidate_fingerprint', return_value='candidate'), \
                    mock.patch('ub_execute.workflow_v2.state._check_evidence', return_value=True), \
                    mock.patch.object(standards_module, '_native_check_receipt', return_value=False) as receipt:
                report = standards_module.check_standards(workflow, 'A', self.root, evidence)
            self.assertEqual(report['status'], 'blocked')
            self.assertEqual(receipt.call_count, 1)
            blocked = next(item for item in report['findings'] if item.get('language') == 'typescript')
            self.assertEqual(blocked['status'], 'blocked')
            self.assertEqual(blocked['check_ids'], ['core'])

    def test_configured_typescript_parser_linter_and_typecheck_use_current_evidence(self):
        node_root = existing_node_modules()
        parser = node_root / 'typescript/lib/typescript.js'
        tsc = node_root / 'typescript/bin/tsc'
        eslint = node_root / 'eslint/bin/eslint.js'
        ts_parser = node_root / '@typescript-eslint/parser/dist/index.js'
        ts_plugin = node_root / '@typescript-eslint/eslint-plugin/dist/index.js'
        if not all(path.is_file() for path in (parser, tsc, eslint, ts_parser, ts_plugin)) or not shutil.which('node'):
            self.skipTest('Existing TypeScript parser, lint, or typecheck tools are unavailable on this host.')
        source = self.root / 'src/example.ts'
        config = self.root / 'eslint.config.mjs'
        source.write_text("interface Options { mode: 'safe' }\nconst mode = 'safe' as const;\nconst options = { mode } satisfies Options;\n", encoding='utf-8')
        config.write_text(
            f"import parser from {json.dumps(str(ts_parser))};\n"
            f"import plugin from {json.dumps(str(ts_plugin))};\n"
            "export default [{ files: ['**/*.ts'], languageOptions: { parser }, "
            "plugins: { '@typescript-eslint': plugin }, "
            "rules: { '@typescript-eslint/no-explicit-any': 'error' } }];\n",
            encoding='utf-8')
        self.value['tasks'][0]['scope'].extend(['src/example.ts', 'eslint.config.mjs'])
        parser_script = ('const ts=require(process.argv[1]);const fs=require("fs");'
                         'const f=ts.createSourceFile(process.argv[2],fs.readFileSync(process.argv[2],"utf8"),'
                         'ts.ScriptTarget.Latest,true);process.exit(f.parseDiagnostics.length?1:0)')
        self.value['checks'].extend([
            {'id': 'ts-parser', 'kind': 'command', 'argv': ['node', '-e', parser_script, str(parser), 'src/example.ts'],
             'cwd': '.', 'environment': {}, 'prerequisites': ['Node.js', 'TypeScript parser'],
             'inputs': ['src/example.ts'], 'report': {'format': 'exit-zero', 'minimum_tests': 0},
             'timeout_seconds': 30, 'runner': 'command'},
            {'id': 'ts-lint', 'kind': 'command', 'argv': ['node', str(eslint), '--config', 'eslint.config.mjs', 'src/example.ts'],
             'cwd': '.', 'environment': {}, 'prerequisites': ['Node.js', 'ESLint', 'TypeScript ESLint parser'],
             'inputs': ['src/example.ts', 'eslint.config.mjs'], 'report': {'format': 'exit-zero', 'minimum_tests': 0},
             'timeout_seconds': 30, 'runner': 'command'},
            {'id': 'ts-typecheck', 'kind': 'command', 'argv': ['node', str(tsc), '--noEmit', '--strict', '--skipLibCheck', '--target', 'ES2020', 'src/example.ts'],
             'cwd': '.', 'environment': {}, 'prerequisites': ['Node.js', 'TypeScript compiler'],
             'inputs': ['src/example.ts'], 'report': {'format': 'exit-zero', 'minimum_tests': 0},
             'timeout_seconds': 30, 'runner': 'command'},
        ])
        self.value['safeguards_profile']['standards_profiles'].append({
            'language': 'typescript', 'task_ids': ['A'], 'paths': ['src/example.ts'],
            'rule_ids': ['TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION'],
            'checks': [{'id': 'ts-parser', 'role': 'parser'}, {'id': 'ts-lint', 'role': 'lint'},
                       {'id': 'ts-typecheck', 'role': 'typecheck'}],
            'exceptions': [], 'sql_cases': [], 'proof_contract_ids': [], 'parser_module': str(parser),
        })
        profile = self.value['safeguards_profile']
        profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
        workflow = compile_workflow(self.value, self.root)
        evidence = [run_check(workflow, check_id, self.root) for check_id in ('core', 'ts-parser', 'ts-lint', 'ts-typecheck')]
        report = check_standards(workflow, 'A', self.root, evidence)
        self.assertEqual(report['status'], 'passed', report['findings'])

        source.write_text('const user = payload as any as User;\n', encoding='utf-8')
        changed_workflow = compile_workflow(self.value, self.root)
        changed_evidence = [run_check(changed_workflow, check_id, self.root)
                            for check_id in ('core', 'ts-parser', 'ts-lint', 'ts-typecheck')]
        blocked = check_standards(changed_workflow, 'A', self.root, changed_evidence)
        self.assertEqual(blocked['status'], 'blocked')
        self.assertTrue(any(item.get('rule_id') == 'TS.ANY' for item in blocked['findings']))

    def test_sql_profile_executes_bound_positive_negative_cases_and_plan(self):
        query = self.root / 'queries/visible.sql'
        schema = self.root / 'queries/schema.sql'
        data = self.root / 'queries/data.sql'
        query.parent.mkdir()
        query.write_text('SELECT id FROM records WHERE tenant_id = ? AND id = ? LIMIT ?', encoding='utf-8')
        schema.write_text('CREATE TABLE records (id INTEGER, tenant_id TEXT);', encoding='utf-8')
        data.write_text("INSERT INTO records VALUES (7, 'tenant-demo'); INSERT INTO records VALUES (8, 'tenant-other');", encoding='utf-8')
        profile = {'sql_cases': [{
            'id': 'tenant-visibility', 'query_path': 'src/visible.sql',
            'schema_path': 'queries/schema.sql', 'data_path': 'queries/data.sql',
            'params_positive': ['tenant-demo', 7, 10], 'expected_positive': [[7]],
            'params_negative': ['tenant-other', 7, 10], 'expected_negative': [],
            'max_rows': 10, 'max_fixture_rows': 10, 'require_plan': True,
        }]}
        query_destination = self.root / 'src/visible.sql'
        query_destination.parent.mkdir(exist_ok=True)
        query_destination.write_text(query.read_text(encoding='utf-8'), encoding='utf-8')
        from ub_execute.workflow_v2.standards import _sql_case
        result = _sql_case(self.root, profile['sql_cases'][0])
        self.assertEqual(result['status'], 'passed')
        self.assertEqual(result['fixture_statement_count'], 2)
        self.assertEqual(result['plan_statement_count'], 1)
        self.assertEqual(result['negative_rows'], 0)

    def test_sql_query_missing_bound_tenant_scope_fails_negative_fixture(self):
        query = self.root / 'src/unsafe.sql'
        schema = self.root / 'queries/schema.sql'
        data = self.root / 'queries/data.sql'
        query.parent.mkdir(exist_ok=True)
        (self.root / 'queries').mkdir(exist_ok=True)
        query.write_text("SELECT id FROM records WHERE tenant_id = 'tenant-demo' AND id = ? LIMIT ?", encoding='utf-8')
        schema.write_text('CREATE TABLE records (id INTEGER, tenant_id TEXT);', encoding='utf-8')
        data.write_text("INSERT INTO records VALUES (7, 'tenant-demo'); INSERT INTO records VALUES (8, 'tenant-other');", encoding='utf-8')
        case = {
            'id': 'tenant-scope-missing', 'query_path': 'src/unsafe.sql', 'schema_path': 'queries/schema.sql',
            'data_path': 'queries/data.sql', 'params_positive': [7, 10], 'expected_positive': [[7]],
            'params_negative': ['tenant-other', 7, 10], 'expected_negative': [],
            'max_rows': 10, 'max_fixture_rows': 10, 'require_plan': False,
        }
        from ub_execute.workflow_v2.standards import _sql_case
        result = _sql_case(self.root, case)
        self.assertEqual(result['status'], 'blocked')

    def test_sql_fixture_cannot_attach_a_file_database(self):
        from ub_execute.workflow_v2.standards import _sql_case
        external_database = self.root.parent / (self.root.name + '-forbidden.db')
        (self.root / 'queries').mkdir()
        (self.root / 'queries/schema.sql').write_text(f"ATTACH DATABASE '{external_database}' AS external;", encoding='utf-8')
        (self.root / 'queries/data.sql').write_text('', encoding='utf-8')
        (self.root / 'src/attach.sql').parent.mkdir(exist_ok=True)
        (self.root / 'src/attach.sql').write_text('SELECT 1', encoding='utf-8')
        case = {'id': 'attach-denied', 'query_path': 'src/attach.sql', 'schema_path': 'queries/schema.sql',
                'data_path': 'queries/data.sql', 'params_positive': [1], 'expected_positive': [[1]],
                'params_negative': [2], 'expected_negative': [], 'max_rows': 10,
                'max_fixture_rows': 10, 'require_plan': False}
        result = _sql_case(self.root, case)
        self.assertEqual(result['status'], 'blocked')
        self.assertFalse(external_database.exists())

    def test_sql_recursive_query_stops_at_virtual_machine_instruction_limit(self):
        from ub_execute.workflow_v2.standards import _sql_case
        (self.root / 'queries').mkdir()
        (self.root / 'queries/schema.sql').write_text('CREATE TABLE records (id INTEGER);', encoding='utf-8')
        (self.root / 'queries/data.sql').write_text('', encoding='utf-8')
        (self.root / 'src/recursive.sql').parent.mkdir(exist_ok=True)
        (self.root / 'src/recursive.sql').write_text(
            'WITH RECURSIVE countup(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM countup) SELECT x FROM countup WHERE x = -1',
            encoding='utf-8')
        case = {'id': 'bounded-recursive-query', 'query_path': 'src/recursive.sql', 'schema_path': 'queries/schema.sql',
                'data_path': 'queries/data.sql', 'params_positive': [], 'expected_positive': [],
                'params_negative': [], 'expected_negative': [], 'max_rows': 10,
                'max_fixture_rows': 10, 'require_plan': False}
        result = _sql_case(self.root, case)
        self.assertEqual(result['status'], 'blocked')


if __name__ == '__main__':
    unittest.main()
