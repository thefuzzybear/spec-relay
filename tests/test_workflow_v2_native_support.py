"""Bound support-file checks for the native proof runner."""
import hashlib
import shutil
import subprocess
import unittest
from pathlib import Path
import tempfile
from contextlib import ExitStack
from unittest.mock import patch

from ub_execute.workflow_v2 import checks, compile
from ub_execute.workflow_v2.contracts import WorkflowError
from ub_execute.workflow_v2.native_proofs import run_native_proof, run_native_proof_bound, validate_native_proof_evidence
from ub_execute.workflow_v2.native_support import validate_support_files, verify_support_binding


class NativeSupportTests(unittest.TestCase):
    def setUp(self):
        from test_workflow_v2_native_proofs import NativeProofTests
        self.base = NativeProofTests()
        self.base.setUp()
        self.root = self.base.root
        self.workflow = self.base.workflow
        self.source = self.base.source
        self.test = self.base.test
        self.config = self.root / 'vitest.config.ts'
        self.setup_config = self.root / 'tests/setup-config.ts'
        self.setup_file = self.root / 'tests/setup.ts'
        self.config.write_text("import setup from './tests/setup-config.ts';\nexport default { test: setup };\n")
        self.setup_config.write_text("export default { setupFiles: ['./tests/setup.ts'] };\n")
        self.setup_file.write_text("globalThis.__nativeSupportLoaded = true;\n")
        self.test.write_text("import { expect, test } from 'vitest';\nimport { twice } from '../src/target';\ntest('twice computes the result', () => { const value = twice(2); expect(value).toBe(4); expect(globalThis.__nativeSupportLoaded).toBe(true); });\n")
        subprocess.run(['git', 'init', '-q'], cwd=self.root, check=True)
        subprocess.run(['git', 'config', 'user.name', 'Native Support Test'], cwd=self.root, check=True)
        subprocess.run(['git', 'config', 'user.email', 'native-support@example.invalid'], cwd=self.root, check=True)
        subprocess.run(['git', 'add', 'vitest.config.ts', 'tests/setup-config.ts', 'tests/setup.ts'], cwd=self.root, check=True)
        self._commit('Add Vitest support fixture')
        self.support_inputs = ['vitest.config.ts', 'tests/setup-config.ts', 'tests/setup.ts']

    def tearDown(self):
        self.base.tearDown()

    def _fingerprint_patch(self):
        return patch.object(checks, 'candidate_fingerprint', side_effect=lambda workflow, root: hashlib.sha256(self.source.read_bytes()).hexdigest())

    def _commit(self, message):
        subprocess.run(['git', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null',
                        'commit', '-qm', message], cwd=self.root, check=True)

    def _native_patches(self):
        stack = ExitStack()
        stack.enter_context(patch.object(compile, 'validate_compiled_workflow', return_value=self.root))
        stack.enter_context(self._fingerprint_patch())
        return stack

    def test_support_files_must_be_tracked_regular_safe_and_disjoint(self):
        validate_support_files(self.workflow, self.root, self.support_inputs)
        with self.assertRaises(WorkflowError):
            validate_support_files(self.workflow, self.root, ['not-tracked.ts'])
        with self.assertRaises(WorkflowError):
            validate_support_files(self.workflow, self.root, ['../outside.ts'])
        with self.assertRaises(WorkflowError):
            validate_support_files(self.workflow, self.root, ['src/target.ts'])
        secret = self.root / '.env.local'
        secret.write_text('secret=hidden\n')
        subprocess.run(['git', 'add', '.env.local'], cwd=self.root, check=True)
        self._commit('Add rejected private fixture')
        with self.assertRaises(WorkflowError):
            validate_support_files(self.workflow, self.root, ['.env.local'])

    def test_frozen_support_binding_reads_snapshot_after_workspace_changes(self):
        recorded = validate_support_files(self.workflow, self.root, self.support_inputs)
        with tempfile.TemporaryDirectory() as temporary:
            frozen_root = Path(temporary) / 'frozen'
            for relative in self.support_inputs:
                target = frozen_root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(self.root / relative, target)
            frozen_workflow = {'repository_root': str(self.root), 'input': self.workflow['input'],
                'frozen_source': {'snapshot': {'source': {'commit': recorded['source_commit']}}}}
            self.setup_file.write_text('globalThis.__nativeSupportLoaded = false;\n')
            subprocess.run(['git', 'add', 'tests/setup.ts'], cwd=self.root, check=True)
            self._commit('Change support file after frozen snapshot')
            self.assertTrue(verify_support_binding(frozen_workflow, frozen_root,
                                                   recorded['source_commit'], recorded['files']))

    def test_evidence_verifier_caps_total_support_bytes(self):
        left = self.root / 'support-left.ts'
        right = self.root / 'support-right.ts'
        left_bytes = b'a' * (4 * 1024 * 1024 + 1)
        right_bytes = b'b' * (4 * 1024 * 1024 + 1)
        left.write_bytes(left_bytes)
        right.write_bytes(right_bytes)
        subprocess.run(['git', 'add', 'support-left.ts', 'support-right.ts'], cwd=self.root, check=True)
        self._commit('Add over-limit support fixture')
        hashes = {'support-left.ts': hashlib.sha256(left_bytes).hexdigest(),
                  'support-right.ts': hashlib.sha256(right_bytes).hexdigest()}
        self.assertFalse(verify_support_binding(self.workflow, self.root,
                                                subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=self.root,
                                                    check=True, stdout=subprocess.PIPE).stdout.decode().strip(), hashes))

    def test_support_change_invalidates_evidence_and_legacy_fields_stay_unchanged(self):
        with self._native_patches():
            legacy = run_native_proof(self.workflow, 'proof-twice', 'red', self.root)
            self.assertNotIn('support_inputs', legacy)
            bound = run_native_proof_bound(self.workflow, 'proof-twice', 'red', self.root, self.support_inputs)
            self.assertEqual(bound['support_inputs'], bound['support_inputs_after'])
            self.assertTrue(verify_support_binding(self.workflow, self.root,
                            bound['support_source_commit'], bound['support_inputs']))
            self.setup_file.write_text('globalThis.__nativeSupportLoaded = false;\n')
            self.assertFalse(verify_support_binding(self.workflow, self.root,
                             bound['support_source_commit'], bound['support_inputs']))
            checked = validate_native_proof_evidence(self.workflow, [bound], self.root)
        self.assertFalse(checked['valid'])

    def test_vitest_setup_config_support_runs_four_bound_phases(self):
        with self._native_patches():
            red = run_native_proof_bound(self.workflow, 'proof-twice', 'red', self.root, self.support_inputs)
            self.source.write_text('export const twice = (n: number) => n * 2;\n')
            subprocess.run(['git', 'add', 'src/target.ts'], cwd=self.root, check=True)
            self._commit('Fix candidate source between proof phases')
            green = run_native_proof_bound(self.workflow, 'proof-twice', 'green', self.root, self.support_inputs)
            known_good = run_native_proof_bound(self.workflow, 'proof-twice', 'known-good', self.root, self.support_inputs)
            known_bad = run_native_proof_bound(self.workflow, 'proof-twice', 'known-bad', self.root, self.support_inputs)
            self.assertEqual(red['classification'], 'semantic_red', red)
            self.assertEqual(green['classification'], 'green', green)
            self.assertEqual(known_good['classification'], 'green', known_good)
            self.assertEqual(known_bad['classification'], 'semantic_red', known_bad)
            checked = validate_native_proof_evidence(self.workflow, [red, green, known_good, known_bad], self.root)
        self.assertTrue(checked['valid'], checked['blockers'])


if __name__ == '__main__':
    unittest.main()
