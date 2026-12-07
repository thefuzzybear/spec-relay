"""Exercise a literal dynamic-route target through the real Vitest adapter."""
from unittest.mock import patch

import unittest
import test_workflow_v2_native_proofs as native_fixture
from ub_execute.workflow_v2 import checks, compile
from ub_execute.workflow_v2.native_proofs import run_native_proof
from ub_execute.workflow_v2.contracts import digest_json


class LiteralNativeProofTests(unittest.TestCase):
    def setUp(self):
        self.fixture = native_fixture.NativeProofTests(methodName="test_native_vitest_red_green_fault_and_evidence_validation")
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
    def test_vitest_coverage_includes_dynamic_route_target(self):
        self.root, self.test, self.workflow = self.fixture.root, self.fixture.test, self.fixture.workflow
        target = self.root / 'src/[id]/target.ts'
        target.parent.mkdir(parents=True)
        target.write_text('export const twice = (n: number) => n * 2;\n')
        self.source = target
        self.test = self.root / 'tests/[id]/target.test.ts'
        self.test.parent.mkdir(parents=True)
        self.test.write_text("import { expect, test } from 'vitest';\nimport { twice } from '../../src/[id]/target';\ntest('twice computes the result', () => { expect(twice(2)).toBe(4); });\n")
        source = 'src/[id]/target.ts'
        workflow = self.workflow['input']
        test = 'tests/[id]/target.test.ts'
        workflow['tasks'][0]['scope'] = [source, test]
        workflow['tests'][0]['path'] = test
        workflow['checks'][0]['inputs'] = [test, source]
        contract = workflow['safeguards_profile']['proof_contracts'][0]
        contract['target_paths'] = [source]
        contract['challenge']['path'] = source
        contract['native_runner']['inputs'] = [test, source]
        contract['native_runner']['argv'][3] = test
        profile = workflow['safeguards_profile']
        profile['profile_revision'] = digest_json({k: v for k, v in profile.items() if k != 'profile_revision'})
        fingerprint = lambda workflow, root: native_fixture._sha(self.source.read_bytes())
        with patch.object(compile, 'validate_compiled_workflow', side_effect=lambda workflow: self.root), \
                patch.object(checks, 'candidate_fingerprint', side_effect=fingerprint):
            result = run_native_proof(self.workflow, 'proof-twice', 'green', self.root)
        self.assertEqual(result['classification'], 'green', result)
        self.assertTrue(result['target_hits'], result)
