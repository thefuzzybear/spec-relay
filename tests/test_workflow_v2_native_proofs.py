import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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
        self.test.write_text("import { expect, test } from 'vitest';\nimport { twice } from '../src/target';\ntest('twice computes the result', () => { expect(twice(2)).toBe(4); });\n")
        self.fixture = self.root / 'fixture.json'; self.fixture.write_text('{"input":2}\n')
        self.oracle = self.root / 'oracle.json'; self.oracle.write_text('{"expected":4}\n')
        geo_deps = Path('/Users/fuzzybear/backkr-coding/backkr-worktrees/geo-storage-v2/node_modules')
        vitest = geo_deps / 'vitest/vitest.mjs'
        if not vitest.is_file() or not shutil.which('node'):
            self.skipTest('Existing Node.js and Vitest dependencies are unavailable.')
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

    def test_native_profile_rejects_wrapper_and_generated_report_flags(self):
        profile = self.workflow['input']['safeguards_profile']
        profile['proof_contracts'][0]['native_runner']['argv'][0] = 'sh'
        profile['profile_revision'] = digest_json({k:v for k,v in profile.items() if k != 'profile_revision'})
        with self.assertRaises(WorkflowError):
            validate_native_profile(profile, self.workflow['input'], self.root)

    def test_native_failure_without_assertion_is_rejected(self):
        from ub_execute.workflow_v2.native_proofs import _parse_json_report
        report = {'numTotalTests':1,'numPendingTests':0,'testResults':[{'assertionResults':[{'fullName':'case','status':'failed','failureMessages':['Cannot find module']}]}]}
        with self.assertRaisesRegex(WorkflowError, 'assertion failure'):
            _parse_json_report(json.dumps(report).encode(), 'case', ['src/target.ts'], {})

    def test_missing_or_stale_native_input_blocks_profile(self):
        profile = self.workflow['input']['safeguards_profile']
        self.test.unlink()
        with self.assertRaisesRegex(WorkflowError, 'Native runner input'):
            validate_native_profile(profile, self.workflow['input'], self.root)


if __name__ == '__main__':
    unittest.main()
