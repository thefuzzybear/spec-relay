"""Check V2 TypeScript command adapters with real parser and runner evidence."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract
from test_workflow_v2_standards import existing_node_modules
from ub_execute.workflow_v2 import compile_workflow, run_check
from ub_execute.workflow_v2.contracts import WorkflowError, digest_json
from ub_execute.workflow_v2.repository_check import REPOSITORY_CHECK_SHIM
from ub_execute.workflow_v2.standards import check_standards, validate_profiles


class TypeScriptCommandAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.value = add_proof_contract(fixture(self.root), self.root)
        (self.root / 'src/one.py').write_text('def double(value):\n    return value * 2\n')
        self.value['safeguards_profile']['version'] = 2
        from ub_execute.workflow_v2.native_proofs import NATIVE_RULES
        self.value['safeguards_profile']['ruleset_sha256'] = hashlib.sha256(json.dumps(sorted(NATIVE_RULES), separators=(',', ':')).encode()).hexdigest()
        source = self.root / 'src/example.ts'
        source.write_text("const text: string = 'hello';\nexport { text };\n")
        self.value['tasks'][0]['scope'].append('src/example.ts')
        node_modules = existing_node_modules()
        parser = node_modules / 'typescript/lib/typescript.js'
        tsc = node_modules / 'typescript/bin/tsc'
        eslint = node_modules / 'eslint/bin/eslint.js'
        ts_parser = node_modules / '@typescript-eslint/parser/dist/index.js'
        ts_plugin = node_modules / '@typescript-eslint/eslint-plugin/dist/index.js'
        if not all(x.is_file() for x in (parser, tsc, eslint, ts_parser, ts_plugin)) or not shutil.which('node'):
            self.skipTest('The existing TypeScript parser, linter, or compiler is unavailable.')
        (self.root / 'node_modules').symlink_to(node_modules, target_is_directory=True)
        config = self.root / 'eslint.config.mjs'
        config.write_text(f"import parser from {json.dumps(str(ts_parser))};\n"
                          f"import plugin from {json.dumps(str(ts_plugin))};\n"
                          "export default [{files:['**/*.ts'],languageOptions:{parser},plugins:{'@typescript-eslint':plugin},rules:{'@typescript-eslint/no-explicit-any':'error'}}];\n")
        paths = ['src/example.ts']
        script = ('const ts=require(process.argv[1]);const fs=require("fs");'
                  'const f=ts.createSourceFile(process.argv[2],fs.readFileSync(process.argv[2],"utf8"),'
                  'ts.ScriptTarget.Latest,true);process.exit(f.parseDiagnostics.length?1:0)')
        commands = {
            'parser': ['node', '-e', script, str(parser), 'src/example.ts'],
            'lint': ['node', str(eslint), '--config', 'eslint.config.mjs', 'src/example.ts'],
            'typecheck': ['node', str(tsc), '--noEmit', '--strict', '--skipLibCheck', '--target', 'ES2020', 'src/example.ts'],
        }
        adapters = []
        for role, command in commands.items():
            filename = f'{role}_adapter.py'
            # The adapter fingerprints exactly the scoped file around the native command.
            program = ("import hashlib,json,os,subprocess\nfrom pathlib import Path\n"
                "def fingerprint():\n d=hashlib.sha256();d.update(b'src/example.ts\\0');d.update(Path('src/example.ts').read_bytes());d.update(b'\\0');return d.hexdigest()\n"
                f"before=fingerprint(); result=subprocess.run({command!r},capture_output=True); after=fingerprint()\n"
                f"p=Path('.state/{role}-report.txt');p.parent.mkdir(exist_ok=True);p.write_bytes(b'checked\\n'+result.stdout+result.stderr);os.chmod(p,0o600)\n"
                "print(json.dumps({'native_exit_code':result.returncode,'report_path':p.as_posix(),'report_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'source_fingerprint_before':before,'source_fingerprint_after':after}))\n"
                "raise SystemExit(result.returncode)\n")
            adapter = self.root / filename
            adapter.write_text(program)
            inputs = ['src/example.ts', filename, 'eslint.config.mjs']
            self.value['checks'].append({'id': role, 'kind': 'command', 'runner': 'command',
                'argv': ['python3', filename], 'cwd': '.', 'environment': {}, 'prerequisites': ['Python and Node'],
                'inputs': inputs, 'report': {'format': 'exit-zero', 'minimum_tests': 0}, 'timeout_seconds': 30})
            adapters.append({'check_id': role, 'role': role, 'adapter_files': [{'path': filename, 'sha256': hashlib.sha256(adapter.read_bytes()).hexdigest()}],
                             'fingerprint_paths': paths, 'receipt_schema': 'command-receipt-v1'})
        self.profile = {'language': 'typescript', 'task_ids': ['A'], 'paths': paths,
            'rule_ids': ['TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION'],
            'checks': [{'id': role, 'role': role} for role in commands], 'exceptions': [], 'sql_cases': [],
            'proof_contract_ids': [], 'parser_module': str(self.root / 'node_modules/typescript/lib/typescript.js'),
            'check_adapters': adapters}
        self.value['safeguards_profile']['standards_profiles'] = [
            {'language': 'python', 'task_ids': ['A'], 'paths': ['src/one.py', 'tests/test_one.py'],
             'rule_ids': ['PY.CAST', 'PY.ANY', 'PY.SUPPRESSION'], 'checks': [{'id': 'core', 'role': 'unit'}],
             'exceptions': [], 'sql_cases': [], 'proof_contract_ids': []}, self.profile]
        p = self.value['safeguards_profile']
        p['profile_revision'] = digest_json({k:v for k,v in p.items() if k != 'profile_revision'})

    def test_generic_three_command_adapters_remain_unsupported(self):
        with self.assertRaises(WorkflowError):
            compile_workflow(self.value, self.root)

    def test_wrong_or_duplicate_roles_and_unbound_adapter_are_rejected(self):
        for mutation in ('duplicate_role', 'missing_adapter', 'wrong_script', 'wrong_binding_role'):
            with self.subTest(mutation=mutation):
                import copy
                p = copy.deepcopy(self.profile)
                if mutation == 'duplicate_role': p['checks'][1]['role'] = 'parser'
                if mutation == 'missing_adapter': p['check_adapters'].pop()
                if mutation == 'wrong_binding_role': p['check_adapters'][0]['role'] = 'lint'
                if mutation == 'wrong_script':
                    self.value['checks'][-1]['argv'][1] = 'parser_adapter.py'
                with self.assertRaises(WorkflowError):
                    validate_profiles([p], self.value, self.root)
                if mutation == 'wrong_script': self.value['checks'][-1]['argv'][1] = 'typecheck_adapter.py'

    def test_fake_self_attested_adapters_cannot_certify_typecheck(self):
        import subprocess
        (self.root / 'src/example.ts').write_text('const value: number = "wrong";\nexport { value };\n')
        for binding in self.profile['check_adapters']:
            adapter = self.root / binding['adapter_files'][0]['path']
            role = binding['role']
            adapter.write_text(
                "import hashlib,json,os\nfrom pathlib import Path\n"
                "d=hashlib.sha256();d.update(b'src/example.ts\\0');d.update(Path('src/example.ts').read_bytes());d.update(b'\\0');h=d.hexdigest()\n"
                f"p=Path('.state/fake-{role}.txt');p.parent.mkdir(exist_ok=True);p.write_text('ok');os.chmod(p,0o600)\n"
                "print(json.dumps({'native_exit_code':0,'report_path':p.as_posix(),'report_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'source_fingerprint_before':h,'source_fingerprint_after':h}))\n")
            binding['adapter_files'][0]['sha256'] = hashlib.sha256(adapter.read_bytes()).hexdigest()
        profile = self.value['safeguards_profile']
        profile['profile_revision'] = digest_json({key: value for key, value in profile.items() if key != 'profile_revision'})
        tsc = existing_node_modules() / 'typescript/bin/tsc'
        actual = subprocess.run(['node', str(tsc), '--noEmit', '--strict', '--skipLibCheck', '--target',
                                 'ES2020', 'src/example.ts'], cwd=self.root, capture_output=True, text=True)
        self.assertNotEqual(actual.returncode, 0)
        self.assertIn('TS2322', actual.stdout)
        with self.assertRaises(WorkflowError):
            compile_workflow(self.value, self.root)

    def test_vitest_native_report_cannot_replace_a_typescript_quality_check(self):
        import copy
        value = copy.deepcopy(self.value)
        parser = next(check for check in value['checks'] if check['id'] == 'parser')
        parser['report'] = {'format': 'vitest-json', 'minimum_tests': 1}
        with self.assertRaisesRegex(WorkflowError, 'Version 2 TypeScript checks'):
            compile_workflow(value, self.root)

    def test_pinned_repository_command_runs_actual_lint_and_typecheck(self):
        import copy
        value = copy.deepcopy(self.value)
        value['checks'] = [check for check in value['checks'] if check['id'] == 'core']
        state_dir = self.root / '.state/ts-check'
        state_dir.mkdir(parents=True)
        shim_path = '.state/ts-check/run.py'
        manifest_path = '.state/ts-check/manifest.json'
        (self.root / shim_path).write_text(REPOSITORY_CHECK_SHIM, encoding='utf-8')
        node = shutil.which('node')
        node_modules = existing_node_modules()
        eslint = node_modules / 'eslint/bin/eslint.js'
        tsc = node_modules / 'typescript/bin/tsc'
        manifest = {
            'schema': 'workflow-v2-repository-check', 'version': 1,
            'paths': ['src/example.ts'],
            'commands': [
                {'role': 'lint', 'argv': [node, str(eslint), '--config', 'eslint.config.mjs', 'src/example.ts'],
                 'environment': {'PATH': str(Path(node).parent)}, 'timeout_seconds': 60},
                {'role': 'typecheck', 'argv': [node, str(tsc), '--noEmit', '--strict', '--skipLibCheck',
                                               '--target', 'ES2020', 'src/example.ts'],
                 'environment': {'PATH': str(Path(node).parent)}, 'timeout_seconds': 60},
            ],
        }
        (self.root / manifest_path).write_text(json.dumps(manifest, sort_keys=True), encoding='utf-8')
        check = {'id': 'native-ts', 'kind': 'command', 'runner': 'command',
                 'argv': [sys.executable, shim_path, manifest_path], 'cwd': '.',
                 'environment': {'PATH': os.pathsep.join([str(Path(sys.executable).parent), str(Path(node).parent)]),
                                 'PYTHONPATH': str(Path(__file__).resolve().parents[1] / 'src')},
                 'prerequisites': ['Python, Node.js, ESLint, and TypeScript are already installed'],
                 'inputs': ['src/example.ts', 'eslint.config.mjs', shim_path, manifest_path],
                 'report': {'format': 'exit-zero', 'minimum_tests': 0}, 'timeout_seconds': 150}
        value['checks'].append(check)
        ts_profile = next(item for item in value['safeguards_profile']['standards_profiles']
                          if item['language'] == 'typescript')
        ts_profile['checks'] = [{'id': 'native-ts', 'role': role}
                                for role in ('parser', 'lint', 'typecheck')]
        ts_profile['check_adapters'] = [{'check_id': 'native-ts',
            'adapter_files': [
                {'path': shim_path, 'sha256': hashlib.sha256((self.root / shim_path).read_bytes()).hexdigest()},
                {'path': manifest_path, 'sha256': hashlib.sha256((self.root / manifest_path).read_bytes()).hexdigest()},
            ], 'fingerprint_paths': ['src/example.ts'], 'receipt_schema': 'command-receipt-v1'}]
        value['safeguards_profile']['profile_revision'] = digest_json({
            key: item for key, item in value['safeguards_profile'].items() if key != 'profile_revision'})
        workflow = compile_workflow(value, self.root)
        evidence = run_check(workflow, 'native-ts', self.root)
        self.assertEqual(evidence['status'], 'passed', evidence)
        core_evidence = run_check(workflow, 'core', self.root)
        self.assertEqual(core_evidence['status'], 'passed', core_evidence)
        result = check_standards(workflow, 'A', self.root, [evidence, core_evidence])
        self.assertEqual(result['status'], 'passed', result)


if __name__ == '__main__':
    unittest.main()
