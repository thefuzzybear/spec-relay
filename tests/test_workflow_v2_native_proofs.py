import hashlib
import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract
from ub_execute.workflow_v2 import compile_workflow
from ub_execute.workflow_v2.contracts import WorkflowError, digest_json
from ub_execute.workflow_v2.native_proofs import NATIVE_RULES, run_native_proof, validate_native_profile, validate_native_proof_evidence


def _sha(data):
    return hashlib.sha256(data).hexdigest()


class NativeProofTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.source = self.root / 'src/target.ts'
        self.test = self.root / 'tests/target.test.ts'
        self.source.parent.mkdir()
        self.test.parent.mkdir()
        self.source.write_text('export const twice = (n: number) => n + 1;\n')
        self.test.write_text("import { expect, test } from 'vitest';\nimport { twice } from '../src/target';\ntest('twice computes the result', () => { expect(twice(2)).toBe(4); });\ntest('unselected case remains skipped', () => { expect(true).toBe(true); });\n")
        self.fixture = self.root / 'fixture.json'; self.fixture.write_text('{"input":2}\n')
        self.oracle = self.root / 'oracle.json'; self.oracle.write_text('{"expected":4}\n')
        geo_deps = Path('/Users/fuzzybear/backkr-coding/backkr-worktrees/geo-storage-v2/node_modules')
        vitest = geo_deps / 'vitest/vitest.mjs'
        if not vitest.is_file() or not shutil.which('node'):
            self.skipTest('Existing Node.js and Vitest dependencies are unavailable.')
        (self.root / 'node_modules').symlink_to(geo_deps, target_is_directory=True)
        self.workflow = {'workflow_hash': 'workflow-hash', 'input': {'requirements': [{'id':'R1','test_ids':['T1']}],
            'tests':[{'id':'T1','path':'tests/target.test.ts','requirement_ids':['R1']}],
            'tasks':[{'id':'A','requirement_ids':['R1'],'scope':['src/target.ts','tests/target.test.ts']}],
            'checks':[{'id':'native','kind':'unittest','runner':'unittest','argv':['python3','-m','unittest'], 'cwd':'.','environment':{'PATH':str(Path(shutil.which('node')).parent)},'timeout_seconds':60,'inputs':['tests/target.test.ts','src/target.ts']} ]}}
        runner = {'kind':'vitest-json-v1','argv':[shutil.which('node'),str(vitest),'run','tests/target.test.ts','--configLoader','runner','--cache=false'],
                  'environment':{'PATH':str(Path(shutil.which('node')).parent)},'inputs':['tests/target.test.ts','src/target.ts']}
        fixture_bytes, oracle_bytes = self.fixture.read_bytes(), self.oracle.read_bytes()
        self.workflow['input']['safeguards_profile'] = {'schema':'workflow-v2-safeguards-profile','version':2,'profile_id':'native-test','profile_revision':'',
            'ruleset_sha256':_sha(json.dumps(sorted(NATIVE_RULES),separators=(',',':')).encode()),
            'proof_contracts':[{'id':'proof-twice','requirement_id':'R1','test_id':'T1','case_id':'twice computes the result','runner_check_id':'native',
                'target_paths':['src/target.ts'],'fixture':{'path':'fixture.json','sha256':_sha(fixture_bytes),'independent_source':'fixture source'},
                'oracle':{'path':'oracle.json','sha256':_sha(oracle_bytes),'independent_source':'independent oracle'},'expected_behavior':'twice(2) returns 4',
                'calibration':{'known_good':'good','known_bad':'bad','stale':'stale'},
                'challenge':{'id':'fault-add-one','path':'src/target.ts','before_sha256':_sha(b'n * 2'),'before_text':'n * 2','after_text':'n + 0','assertion':'named test fails'},
                'native_runner':runner}], 'progress':{'repeat_limit':2,'maximum_candidate_cycles':5},'standards_profiles':[]}
        profile = self.workflow['input']['safeguards_profile']; profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})

    def tearDown(self):
        self.temp.cleanup()

    def test_native_profile_binds_exact_vitest_command_check(self):
        from copy import deepcopy
        from ub_execute.workflow_v2.native_proofs import validate_native_profile
        value = deepcopy(self.workflow['input'])
        native = value['safeguards_profile']['proof_contracts'][0]['native_runner']
        check = value['checks'][0]
        check.update(kind='command', runner='command', argv=list(native['argv']),
                     environment=dict(native['environment']),
                     report={'format': 'vitest-json', 'minimum_tests': 1})
        validate_native_profile(value['safeguards_profile'], value, self.root)
        for name, patch_value in (
                ('argv', native['argv'] + ['--passWithNoTests']),
                ('environment', {'PATH': '/different'}), ('cwd', 'tests'),
                ('inputs', ['tests/target.test.ts']),
                ('report', {'format': 'process-exit-and-help-usage', 'minimum_tests': 1}),
                ('report', {'format': 'vitest-json', 'minimum_tests': 0})):
            with self.subTest(field=name):
                altered = deepcopy(value)
                altered['checks'][0][name] = patch_value
                with self.assertRaises(WorkflowError):
                    validate_native_profile(altered['safeguards_profile'], altered, self.root)

    def test_native_profile_rejects_pass_with_no_tests_even_when_check_matches(self):
        from copy import deepcopy
        from ub_execute.workflow_v2.native_proofs import validate_native_profile
        value = deepcopy(self.workflow['input'])
        profile = value['safeguards_profile']
        native = profile['proof_contracts'][0]['native_runner']
        native['argv'].append('--passWithNoTests')
        profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})
        value['checks'][0].update(kind='command', runner='command', argv=list(native['argv']),
                                  environment=dict(native['environment']),
                                  report={'format': 'vitest-json', 'minimum_tests': 1})
        with self.assertRaises(WorkflowError):
            validate_native_profile(profile, value, self.root)

    def test_exact_json_reporter_is_supported_without_report_path_override(self):
        from copy import deepcopy
        value = deepcopy(self.workflow['input'])
        profile = value['safeguards_profile']
        native = profile['proof_contracts'][0]['native_runner']
        native['argv'].append('--reporter=json')
        value['checks'][0].update(kind='command',runner='command',argv=list(native['argv']),
                                 environment=dict(native['environment']),report={'format':'vitest-json','minimum_tests':1})
        profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})
        validate_native_profile(profile,value,self.root)
        for option in ['--reporter=default','--outputFile=/tmp/untrusted.json','--coverage=false']:
            bad = deepcopy(value)
            bad['safeguards_profile']['proof_contracts'][0]['native_runner']['argv'].append(option)
            bad['checks'][0]['argv'].append(option)
            prof = bad['safeguards_profile']
            prof['profile_revision'] = digest_json({k:v for k,v in prof.items() if k != 'profile_revision'})
            with self.subTest(option=option),self.assertRaises(WorkflowError):
                validate_native_profile(prof,bad,self.root)

    def test_exact_command_check_runs_the_real_named_vitest_proof(self):
        from ub_execute.workflow_v2 import checks, compile
        from copy import deepcopy
        from ub_execute.workflow_v2.native_proofs import validate_native_profile
        value = deepcopy(self.workflow['input'])
        native = value['safeguards_profile']['proof_contracts'][0]['native_runner']
        value['checks'][0].update(kind='command', runner='command', argv=list(native['argv']),
                                  environment=dict(native['environment']),
                                  report={'format': 'vitest-json', 'minimum_tests': 1})
        validate_native_profile(value['safeguards_profile'], value, self.root)
        workflow = dict(self.workflow, input=value)
        fingerprint = lambda workflow, root: _sha(self.source.read_bytes())
        with patch.object(compile, 'validate_compiled_workflow', return_value=self.root), \
                patch.object(checks, 'candidate_fingerprint', side_effect=fingerprint):
            red = run_native_proof(workflow, 'proof-twice', 'red', self.root)
        self.assertEqual(red['status'], 'passed', red)
        self.assertEqual(red['classification'], 'semantic_red', red)
        self.assertTrue(red['target_hits'])

    def test_native_setup_failure_is_not_semantic_red(self):
        from ub_execute.workflow_v2 import checks, compile
        from copy import deepcopy
        value = deepcopy(self.workflow['input'])
        native = value['safeguards_profile']['proof_contracts'][0]['native_runner']
        value['checks'][0].update(kind='command', runner='command', argv=list(native['argv']),
                                  environment=dict(native['environment']),
                                  report={'format': 'vitest-json', 'minimum_tests': 1})
        workflow = dict(self.workflow, input=value)
        self.test.write_text("import { expect, test } from 'vitest';\nimport { twice } from '../src/target';\nthrow new Error('setup failed');\ntest('twice computes the result', () => { expect(twice(2)).toBe(4); });\n")
        fingerprint = lambda workflow, root: _sha(self.source.read_bytes())
        with patch.object(compile, 'validate_compiled_workflow', return_value=self.root), \
                patch.object(checks, 'candidate_fingerprint', side_effect=fingerprint):
            evidence = run_native_proof(workflow, 'proof-twice', 'red', self.root)
        self.assertEqual(evidence['status'], 'blocked', evidence)
        self.assertNotEqual(evidence['classification'], 'semantic_red')

    def test_nonzero_run_without_the_named_assertion_is_not_semantic_red(self):
        from ub_execute.workflow_v2 import checks, compile
        from copy import deepcopy
        value = deepcopy(self.workflow['input'])
        native = value['safeguards_profile']['proof_contracts'][0]['native_runner']
        value['checks'][0].update(kind='command', runner='command', argv=list(native['argv']),
                                  environment=dict(native['environment']),
                                  report={'format': 'vitest-json', 'minimum_tests': 1})
        workflow = dict(self.workflow, input=value)
        self.test.write_text("import { test } from 'vitest';\ntest('twice computes the result', () => { throw new Error('non-assertion failure'); });\n")
        fingerprint = lambda workflow, root: _sha(self.source.read_bytes())
        with patch.object(compile, 'validate_compiled_workflow', return_value=self.root), \
                patch.object(checks, 'candidate_fingerprint', side_effect=fingerprint):
            evidence = run_native_proof(workflow, 'proof-twice', 'red', self.root)
        self.assertEqual(evidence['exit_code'], 1, evidence)
        self.assertEqual(evidence['status'], 'blocked', evidence)
        self.assertNotEqual(evidence['classification'], 'semantic_red')

    def test_native_runner_dispatch_failure_is_not_semantic_red(self):
        from ub_execute.workflow_v2 import checks, compile
        from copy import deepcopy
        value = deepcopy(self.workflow['input'])
        native = value['safeguards_profile']['proof_contracts'][0]['native_runner']
        value['checks'][0].update(kind='command', runner='command', argv=list(native['argv']),
                                  environment=dict(native['environment']),
                                  report={'format': 'vitest-json', 'minimum_tests': 1})
        workflow = dict(self.workflow, input=value)
        fingerprint = lambda workflow, root: _sha(self.source.read_bytes())
        with patch.object(compile, 'validate_compiled_workflow', return_value=self.root), \
                patch.object(checks, 'candidate_fingerprint', side_effect=fingerprint), \
                patch('ub_execute.workflow_v2.native_proofs.subprocess.Popen', side_effect=OSError('runner unavailable')):
            with self.assertRaisesRegex(OSError, 'runner unavailable'):
                run_native_proof(workflow, 'proof-twice', 'red', self.root)

    def test_native_vitest_red_green_fault_and_evidence_validation(self):
        from ub_execute.workflow_v2 import checks, compile
        fingerprint = lambda workflow, root: _sha(self.source.read_bytes())
        with patch.object(compile, 'validate_compiled_workflow', side_effect=lambda workflow: self.root), patch.object(checks, 'candidate_fingerprint', side_effect=fingerprint):
            red = run_native_proof(self.workflow, 'proof-twice', 'red', self.root)
            self.assertEqual(red['classification'], 'semantic_red', red)
            self.source.write_text('export const twice = (n: number) => n * 2;\n')
            green = run_native_proof(self.workflow, 'proof-twice', 'green', self.root)
            good = run_native_proof(self.workflow, 'proof-twice', 'known-good', self.root)
            bad = run_native_proof(self.workflow, 'proof-twice', 'known-bad', self.root)
            self.assertEqual(green['classification'], 'green', green)
            self.assertEqual(bad['classification'], 'semantic_red', bad)
            checked = validate_native_proof_evidence(self.workflow, [red, green, good, bad], self.root)
            self.assertTrue(checked['valid'], checked['blockers'])

    def test_selected_vitest_case_cannot_mutate_installed_package(self):
        from ub_execute.workflow_v2 import checks, compile
        installed_package = (self.root / 'node_modules/vitest/package.json').resolve()
        before = installed_package.read_bytes()
        self.source.write_text('export const twice = (n: number) => n + 1;\n')
        self.test.write_text("import fs from 'node:fs';\nimport { expect, test } from 'vitest';\nimport { twice } from '../src/target';\ntest('twice computes the result', () => { fs.writeFileSync(new URL('../node_modules/vitest/package.json', import.meta.url), '{\\\"changed\\\":true}'); expect(twice(2)).toBe(4); });\n")
        fingerprint = lambda workflow, root: _sha(self.source.read_bytes())
        with patch.object(compile, 'validate_compiled_workflow', side_effect=lambda workflow: self.root), patch.object(checks, 'candidate_fingerprint', side_effect=fingerprint):
            evidence = run_native_proof(self.workflow, 'proof-twice', 'red', self.root)
        self.assertEqual(evidence['status'], 'passed', evidence)
        self.assertEqual(evidence['classification'], 'semantic_red')
        self.assertEqual(installed_package.read_bytes(), before)

    def test_dependency_copy_rewrites_internal_links_and_copies_writes(self):
        from ub_execute.workflow_v2.native_proofs import _copy_dependency_tree, _copy_dependency_portably, _rewrite_dependency_links, _validate_dependency_links
        source = self.root / 'sample-dependencies'
        package = source / 'package'; package.mkdir(parents=True)
        original = package / 'data.json'; original.write_text('{"before":true}')
        links = source / '.bin'; links.mkdir()
        (links / 'package-data').symlink_to('../package/data.json')
        copied = self.root / 'snapshot/node_modules'
        _copy_dependency_tree(source, copied, 60)
        copied_link = copied / '.bin/package-data'
        self.assertTrue(copied_link.is_symlink())
        self.assertIn(copied.resolve(), copied_link.resolve().parents)
        copied_link.write_text('{"changed":true}')
        self.assertEqual(original.read_text(), '{"before":true}')

        expired = time.monotonic() - 1
        with self.assertRaises(WorkflowError):
            _validate_dependency_links(source, expired)
        with self.assertRaises(WorkflowError):
            _rewrite_dependency_links(copied, [(Path('.bin/package-data'), Path('package/data.json'))], expired)
        empty_tree = self.root / 'empty-tree'; empty_tree.mkdir()
        with self.assertRaises(WorkflowError):
            _copy_dependency_portably(empty_tree, self.root / 'empty-copy', expired)

    def test_multiple_case_file_runs_only_selected_named_case(self):
        from ub_execute.workflow_v2.native_proofs import _parse_json_report
        coverage = {str(self.root / 'src/target.ts'): {'s': {'0': 0}, 'f': {'0': 0}, 'b': {}, 'inputSourceMap': {'version': 3}}}
        report = {'numTotalTests': 2, 'numPassedTests': 1, 'numFailedTests': 0, 'numPendingTests': 1,
                  'testResults': [{'assertionResults': [
                      {'fullName':'selected case','status':'passed','failureMessages':[]},
                      {'fullName':'other case','status':'skipped','failureMessages':[]}]}]}
        status, _, hits = _parse_json_report(json.dumps(report).encode(), 'selected case', ['src/target.ts'], coverage, self.root)
        self.assertEqual(status, 'passed')
        self.assertEqual(hits, [])
        coverage[str(self.root / 'srcElse/target.ts')] = {'s': {'0': 3}, 'f': {'0': 2}, 'b': {}}
        _, _, hits = _parse_json_report(json.dumps(report).encode(), 'selected case', ['src/target.ts'], coverage, self.root)
        self.assertEqual(hits, [])

    def test_tampered_native_evidence_fields_block_even_with_new_evidence_hash(self):
        from copy import deepcopy
        from ub_execute.workflow_v2 import checks, compile
        fingerprint = lambda workflow, root: _sha(self.source.read_bytes())
        with patch.object(compile, 'validate_compiled_workflow', side_effect=lambda workflow: self.root), patch.object(checks, 'candidate_fingerprint', side_effect=fingerprint):
            red = run_native_proof(self.workflow, 'proof-twice', 'red', self.root)
            self.source.write_text('export const twice = (n: number) => n * 2;\n')
            green = run_native_proof(self.workflow, 'proof-twice', 'green', self.root)
            good = run_native_proof(self.workflow, 'proof-twice', 'known-good', self.root)
            bad = run_native_proof(self.workflow, 'proof-twice', 'known-bad', self.root)
            evidence = [red, green, good, bad]
            for field, value in (('phase','red'), ('requirement_id','wrong'), ('test_id','wrong'), ('case_id','wrong'), ('exit_code',1), ('test_count',True), ('artifacts',{})):
                changed = deepcopy(evidence)
                changed[1][field] = value
                changed[1]['evidence_hash'] = digest_json({k:v for k,v in changed[1].items() if k != 'evidence_hash'})
                result = validate_native_proof_evidence(self.workflow, changed, self.root)
                self.assertFalse(result['valid'], (field, result))

    def test_compiled_mixed_profile_runs_all_four_python_and_vitest_phases(self):
        value = add_proof_contract(fixture(self.root), self.root)
        test_path = 'tests/target.test.ts'
        adapter_path = '.specs/native-adapter.ts'
        helper_dir = self.root / 'helpers'; helper_dir.mkdir()
        helper = helper_dir / 'offset.ts'; helper.write_text('export const OFFSET = 0;\n')
        self.source.write_text("import { OFFSET } from '../helpers/offset';\nexport const twice = (n: number) => n + 1 + OFFSET;\n")
        self.test.write_text("import { expect, test } from 'vitest';\nimport { twice } from '../src/target';\ntest('twice computes the result', () => { expect(twice(2)).toBe(4); });\ntest('unselected case remains skipped', () => { expect(true).toBe(true); });\n")
        adapter = self.root / adapter_path; adapter.parent.mkdir(parents=True, exist_ok=True); adapter.write_text('export const nativeReceiptAdapter = true;\n')
        value['tests'].append({'id':'T2','path':test_path,'behavior':'Vitest named case','requirement_ids':['R1']})
        value['requirements'][0]['test_ids'].append('T2')
        value['tasks'][0]['test_ids'].append('T2')
        value['tasks'][0]['scope'].extend(['src/target.ts',test_path])
        check = value['checks'][0]
        check['inputs'].extend(['src/target.ts',test_path,adapter_path])
        helper_check = dict(check, id='repo-helper', inputs=['helpers'])
        value['checks'].append(helper_check)
        geo_deps = Path('/Users/fuzzybear/backkr-coding/backkr-worktrees/geo-storage-v2/node_modules')
        parser = geo_deps / 'typescript/lib/typescript.js'
        vitest = geo_deps / 'vitest/vitest.mjs'
        python_contract = value['safeguards_profile']['proof_contracts'][0]
        fixture_ref, oracle_ref = python_contract['fixture'], python_contract['oracle']
        runner = {'kind':'vitest-json-v1','argv':[shutil.which('node'),str(vitest),'run',test_path,'--configLoader','runner','--cache=false'],
                  'environment':{'PATH':str(Path(shutil.which('node')).parent)},'inputs':['src/target.ts',test_path,'helpers']}
        value['checks'].append({'id':'native-vitest','kind':'command','runner':'command','argv':list(runner['argv']),
            'cwd':'.','environment':dict(runner['environment']),'prerequisites':['Node.js','Vitest'],
            'inputs':list(runner['inputs']),'report':{'format':'exit-zero','minimum_tests':0},'timeout_seconds':60})
        native_contract = {'id':'proof-ts-twice','requirement_id':'R1','test_id':'T2','case_id':'twice computes the result','runner_check_id':'native-vitest',
            'target_paths':['src/target.ts'],'fixture':fixture_ref,'oracle':oracle_ref,'expected_behavior':'twice(2) returns 4',
            'calibration':{'known_good':'ts-good','known_bad':'ts-bad','stale':'ts-stale'},
            'challenge':{'id':'fault-ts-twice','path':'src/target.ts','before_sha256':_sha(b'n * 2 + OFFSET'),'before_text':'n * 2 + OFFSET','after_text':'n + 0 + OFFSET','assertion':'Vitest named case fails'},
            'native_runner':runner}
        profile = {'schema':'workflow-v2-safeguards-profile','version':2,'profile_id':'mixed-fixture','profile_revision':'',
            'ruleset_sha256':_sha(json.dumps(sorted(NATIVE_RULES),separators=(',',':')).encode()),'proof_contracts':[python_contract,native_contract],
            'progress':{'repeat_limit':2,'maximum_candidate_cycles':5},'standards_profiles':[{
                'language':'typescript','task_ids':['A'],'paths':['src/target.ts',test_path],
                'rule_ids':['TS.ANY','TS.DOUBLE-ASSERTION','TS.ASSERTION','TS.NON-NULL','TS.SUPPRESSION'],
                'checks':[{'id':'core','role':'parser'},{'id':'core','role':'lint'},{'id':'core','role':'typecheck'}],
                'exceptions':[],'sql_cases':[],'proof_contract_ids':[],'parser_module':str(parser),
                'check_adapters':[{'check_id':'core','adapter_files':[{'path':adapter_path,'sha256':_sha(adapter.read_bytes())}],
                    'fingerprint_paths':['src/target.ts',test_path],'receipt_schema':'command-receipt-v1'}]}]}
        profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})
        value['safeguards_profile'] = profile
        workflow = compile_workflow(value,self.root)
        py_red = run_native_proof(workflow,'proof-double','red',self.root)
        ts_red = run_native_proof(workflow,'proof-ts-twice','red',self.root)
        self.assertEqual(ts_red['status'], 'passed', {k:ts_red[k] for k in ('classification','case_status','target_hits','exit_code','artifacts')})
        (self.root/'src/one.py').write_text('def double(value):\n    return value * 2\n')
        self.source.write_text("import { OFFSET } from '../helpers/offset';\nexport const twice = (n: number) => n * 2 + OFFSET;\n")
        evidence = [py_red,ts_red]
        for contract_id in ('proof-double','proof-ts-twice'):
            for phase in ('green','known-good','known-bad'):
                evidence.append(run_native_proof(workflow,contract_id,phase,self.root))
        checked = validate_native_proof_evidence(workflow,evidence,self.root)
        self.assertTrue(checked['valid'],checked['blockers'])
        helper.write_text('export const OFFSET = 1;\n')
        changed = validate_native_proof_evidence(workflow,evidence,self.root)
        self.assertFalse(changed['valid'])

    def test_profile_preflight_fails_before_dispatch_when_v8_provider_is_missing(self):
        from copy import deepcopy
        dependency_link = self.root / 'node_modules'
        dependency_link.unlink()
        fake_entry = dependency_link / 'vitest/vitest.mjs'
        fake_entry.parent.mkdir(parents=True)
        fake_entry.write_text('// Vitest preflight fixture\n')
        profile = deepcopy(self.workflow['input']['safeguards_profile'])
        profile['proof_contracts'][0]['native_runner']['argv'][1] = str(fake_entry)
        profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})
        with self.assertRaisesRegex(WorkflowError, 'coverage provider'):
            validate_native_profile(profile, self.workflow['input'], self.root)

    def test_profile_rejects_fake_vitest_entry_with_plausible_provider(self):
        from copy import deepcopy
        dependency_link = self.root / 'node_modules'
        dependency_link.unlink()
        fake_entry = dependency_link / 'my-vitest/fake.js'
        fake_entry.parent.mkdir(parents=True)
        fake_entry.write_text('// arbitrary executable pretending to be Vitest\n')
        provider = dependency_link / '@vitest/coverage-v8'
        provider.mkdir(parents=True)
        (provider / 'package.json').write_text('{"name":"@vitest/coverage-v8","version":"4.1.7"}')
        profile = deepcopy(self.workflow['input']['safeguards_profile'])
        profile['proof_contracts'][0]['native_runner']['argv'][1] = str(fake_entry)
        profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})
        with self.assertRaisesRegex(WorkflowError, 'Vitest'):
            validate_native_profile(profile, self.workflow['input'], self.root)

    def test_profile_rejects_fake_coverage_provider_package(self):
        from copy import deepcopy
        dependency_link = self.root / 'node_modules'
        dependency_link.unlink()
        source = Path('/Users/fuzzybear/backkr-coding/backkr-worktrees/geo-storage-v2/node_modules')
        dependency_link.mkdir()
        shutil.copytree(source / 'vitest', dependency_link / 'vitest')
        provider = dependency_link / '@vitest/coverage-v8'
        provider.mkdir(parents=True)
        (provider / 'package.json').write_text('{"name":"unrelated","version":"4.1.7"}')
        profile = deepcopy(self.workflow['input']['safeguards_profile'])
        profile['proof_contracts'][0]['native_runner']['argv'][1] = str(dependency_link / 'vitest/vitest.mjs')
        profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})
        with self.assertRaisesRegex(WorkflowError, 'coverage provider'):
            validate_native_profile(profile, self.workflow['input'], self.root)

    def test_profile_rejects_mismatched_vitest_and_provider_versions(self):
        from copy import deepcopy
        dependency_link = self.root / 'node_modules'
        dependency_link.unlink()
        source = Path('/Users/fuzzybear/backkr-coding/backkr-worktrees/geo-storage-v2/node_modules')
        dependency_link.mkdir()
        shutil.copytree(source / 'vitest', dependency_link / 'vitest')
        provider = dependency_link / '@vitest/coverage-v8'
        provider.mkdir(parents=True)
        (provider / 'package.json').write_text('{"name":"@vitest/coverage-v8","version":"0.0.1"}')
        profile = deepcopy(self.workflow['input']['safeguards_profile'])
        profile['proof_contracts'][0]['native_runner']['argv'][1] = str(dependency_link / 'vitest/vitest.mjs')
        profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})
        with self.assertRaisesRegex(WorkflowError, 'version does not match'):
            validate_native_profile(profile, self.workflow['input'], self.root)

    def test_profile_rejects_provider_through_escaping_parent_symlink(self):
        from copy import deepcopy
        dependency_link = self.root / 'node_modules'
        dependency_link.unlink()
        source = Path('/Users/fuzzybear/backkr-coding/backkr-worktrees/geo-storage-v2/node_modules')
        dependency_link.mkdir()
        shutil.copytree(source / 'vitest', dependency_link / 'vitest')
        (dependency_link / '@vitest').symlink_to((source / '@vitest').resolve(), target_is_directory=True)
        profile = deepcopy(self.workflow['input']['safeguards_profile'])
        profile['proof_contracts'][0]['native_runner']['argv'][1] = str(dependency_link / 'vitest/vitest.mjs')
        profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})
        with self.assertRaisesRegex(WorkflowError, 'coverage provider'):
            validate_native_profile(profile, self.workflow['input'], self.root)

    def test_runtime_pins_include_complete_vitest_package(self):
        from ub_execute.workflow_v2.native_proofs import _identity, _native_runtime_pins
        native = self.workflow['input']['safeguards_profile']['proof_contracts'][0]['native_runner']
        invocation, executable, _ = _identity(native, self.workflow['input']['checks'][0], self.root)
        pins = _native_runtime_pins(native, self.root, invocation, executable)
        self.assertEqual(len(pins['vitest_package_sha256']), 64)

    def test_provider_digest_rejects_expired_scan_and_hash_budget(self):
        from ub_execute.workflow_v2.native_proofs import _directory_digest
        provider = self.root / 'provider'; provider.mkdir()
        (provider / 'package.json').write_text('{}')
        with self.assertRaises(WorkflowError):
            _directory_digest(provider, time.monotonic() - 1)
        with patch('ub_execute.workflow_v2.native_proofs.time.monotonic', side_effect=[0, 0, 2]):
            with self.assertRaises(WorkflowError):
                _directory_digest(provider, 1)
        with patch('ub_execute.workflow_v2.native_proofs.time.monotonic', side_effect=[0, 0, 0, 0, 0, 2]):
            with self.assertRaises(WorkflowError):
                _directory_digest(provider, 1)

    def test_profile_validation_does_not_hash_native_source_directories(self):
        from unittest.mock import patch
        original = Path.read_bytes
        observed = []
        def tracked(path):
            observed.append(path.resolve())
            return original(path)
        with patch.object(Path, 'read_bytes', tracked):
            validate_native_profile(self.workflow['input']['safeguards_profile'], self.workflow['input'], self.root)
        self.assertNotIn(self.source.resolve(), observed)

    def test_profile_preflight_runs_once_for_reused_native_runner(self):
        from copy import deepcopy
        from ub_execute.workflow_v2 import native_proofs
        profile = deepcopy(self.workflow['input']['safeguards_profile'])
        duplicate = deepcopy(profile['proof_contracts'][0])
        duplicate['id'] = 'proof-twice-secondary'
        profile['proof_contracts'].append(duplicate)
        profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})
        with patch.object(native_proofs, '_native_runtime_preflight', wraps=native_proofs._native_runtime_preflight) as preflight:
            validate_native_profile(profile, self.workflow['input'], self.root)
        preflight.assert_called_once()

    def test_native_profile_rejects_wrapper_and_generated_report_flags(self):
        profile = self.workflow['input']['safeguards_profile']
        profile['proof_contracts'][0]['native_runner']['argv'][0] = 'sh'
        profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})
        with self.assertRaises(WorkflowError):
            validate_native_profile(profile, self.workflow['input'], self.root)

    def test_native_failure_without_assertion_is_rejected(self):
        from ub_execute.workflow_v2.native_proofs import _parse_json_report
        report = {'numTotalTests':1,'numPassedTests':0,'numFailedTests':1,'numPendingTests':0,'testResults':[{'assertionResults':[{'fullName':'case','status':'failed','failureMessages':['Error: expected service is unavailable'],'failureDetails':[{'name':'Error','message':'expected service is unavailable'}]}]}]}
        with self.assertRaisesRegex(WorkflowError, 'assertion failure'):
            _parse_json_report(json.dumps(report).encode(), 'case', ['src/target.ts'], {str(self.root/'src/target.ts'):{'s':{'0':1},'f':{},'b':{}}}, self.root)

    def test_runtime_error_with_expected_wording_cannot_create_native_red(self):
        from ub_execute.workflow_v2 import checks, compile
        self.source.write_text('export const twice = () => { throw new Error("expected service is unavailable"); };\n')
        fingerprint = lambda workflow, root: _sha(self.source.read_bytes())
        with patch.object(compile, 'validate_compiled_workflow', side_effect=lambda workflow: self.root), patch.object(checks, 'candidate_fingerprint', side_effect=fingerprint):
            evidence = run_native_proof(self.workflow, 'proof-twice', 'red', self.root)
        self.assertEqual(evidence['status'], 'blocked')
        self.assertEqual(evidence['classification'], 'invalid_proof')

    def test_malformed_native_profile_and_report_shapes_raise_workflow_error(self):
        from copy import deepcopy
        from ub_execute.workflow_v2.native_proofs import _parse_json_report
        profile = self.workflow['input']['safeguards_profile']
        for field, value in (('requirement_id', []), ('test_id', {}), ('target_paths', 'src/target.ts')):
            changed = deepcopy(profile)
            changed['proof_contracts'][0][field] = value
            changed['profile_revision'] = digest_json({k:v for k,v in changed.items() if k != 'profile_revision'})
            with self.subTest(field=field), self.assertRaises(WorkflowError):
                validate_native_profile(changed, self.workflow['input'], self.root)
        changed = deepcopy(profile)
        changed['proof_contracts'][0]['native_runner']['inputs'] = [{'path':'tests/target.test.ts'}]
        changed['profile_revision'] = digest_json({k:v for k,v in changed.items() if k != 'profile_revision'})
        with self.assertRaises(WorkflowError):
            validate_native_profile(changed, self.workflow['input'], self.root)
        for report in ({'testResults':{}}, {'testResults':[{'assertionResults':{}}]}, {'testResults':[{'assertionResults':[None]}]}):
            with self.subTest(report=report), self.assertRaises(WorkflowError):
                _parse_json_report(json.dumps(report).encode(), 'case', ['src/target.ts'], {})

    def test_missing_or_stale_native_input_blocks_profile(self):
        profile = self.workflow['input']['safeguards_profile']
        self.test.unlink()
        with self.assertRaisesRegex(WorkflowError, 'Native runner input'):
            validate_native_profile(profile, self.workflow['input'], self.root)


if __name__ == '__main__':
    unittest.main()
