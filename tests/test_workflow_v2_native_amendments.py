import copy
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2 import WorkflowError, compile_workflow, digest_json
from ub_execute.workflow_v2.contracts import canonical_bytes, sha256
from ub_execute.workflow_v2.defaults import _publish_private_artifact
from ub_execute.workflow_v2.native_proofs import NATIVE_RULES
from ub_execute.workflow_v2.native_amendments import (
    adopt_native_amendment, prepare_native_amendment, validate_contract_amendment,
)
from ub_execute.workflow_v2.state import _head, _read, workflow_status


class NativeContractAmendmentTests(unittest.TestCase):
    def test_rejects_assertion_oracle_and_challenge_changes(self):
        original = {"proof_contracts": [{
            "id": "p1", "case_id": "old case", "expected_behavior": "same", "target_paths": ["test.ts", "src/client.ts"],
            "fixture": {"sha256": "a"}, "oracle": {"sha256": "b"},
            "challenge": {"before_text": "x", "after_text": "y"},
            "native_runner": {"argv": ["node", "vitest", "run", "test.ts"], "inputs": ["test.ts"]},
        }]}
        for path, value in (("expected_behavior", "changed"), ("oracle", {"sha256": "c"}),
                            ("challenge", {"before_text": "z", "after_text": "y"})):
            amended = copy.deepcopy(original)
            amended["proof_contracts"][0][path] = value
            with self.subTest(path=path), self.assertRaises(WorkflowError):
                validate_contract_amendment(original, amended)

    def test_allows_only_selector_setup_and_input_binding_changes(self):
        original = {"proof_contracts": [{
            "id": "p1", "case_id": "old case", "expected_behavior": "same", "target_paths": ["test.ts", "src/client.ts"],
            "fixture": {"sha256": "a"}, "oracle": {"sha256": "b"},
            "challenge": {"before_text": "x", "after_text": "y"},
            "native_runner": {"argv": ["node", "vitest", "run", "test.ts"], "inputs": ["test.ts"]},
        }]}
        amended = copy.deepcopy(original)
        amended["proof_contracts"][0]["case_id"] = "correct case"
        amended["proof_contracts"][0]["native_runner"]["argv"].extend(
            ["--config", "scripts/security/dynamic/vitest.config.mts"])
        amended["proof_contracts"][0]["native_runner"]["inputs"].append("src/client.ts")
        validate_contract_amendment(original, amended,
                                     config_path="scripts/security/dynamic/vitest.config.mts")

    def test_rejects_unapproved_runner_command_changes(self):
        original = {"proof_contracts": [{"id": "p1", "case_id": "old",
                     "native_runner": {"argv": ["node", "vitest", "run", "test.ts"], "inputs": ["test.ts"]}}]}
        amended = copy.deepcopy(original)
        amended["proof_contracts"][0]["native_runner"]["argv"].append("--passWithNoTests")
        with self.assertRaises(WorkflowError):
            validate_contract_amendment(original, amended)


class NativeAmendmentJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.state = self.root / '.state/journal.jsonl'
        self.value, self.profile, self.base = self._workflow()
        self._write_history_with_adopted_profile()

    def _workflow(self):
        value = fixture(self.root)
        node = shutil.which('node')
        deps = Path('/Users/fuzzybear/backkr-coding/backkr-worktrees/geo-storage-v2/node_modules')
        vitest = deps / 'vitest/vitest.mjs'
        parser = deps / 'typescript/lib/typescript.js'
        if not node or not vitest.is_file() or not parser.is_file():
            self.skipTest('The existing Node.js and Vitest tools are unavailable.')
        (self.root / 'node_modules').symlink_to(deps, target_is_directory=True)
        source = self.root / 'src/target.ts'
        source.write_text('export const twice = (n: number) => n + 1;\n')
        test_path = self.root / 'tests/target.test.ts'
        test_path.write_text("import { expect, test } from 'vitest'; import { twice } from '../src/target'; test('twice computes the result', () => { expect(twice(2)).toBe(4); });\n")
        support = self.root / 'support'
        support.mkdir()
        config = support / 'vitest.config.mts'
        config.write_text('export default {};\n')
        for name in ('runner', 'adapter', 'transport', 'resolver'):
            (support / f'{name}.ts').write_text(f'export const {name} = true;\n')
        value['tests'][0]['path'] = 'tests/target.test.ts'
        value['tasks'][0]['scope'] = ['src/target.ts', 'tests/target.test.ts']
        value['checks'][0]['inputs'] = ['src/target.ts', 'tests/target.test.ts']
        fixture_file = self.root / 'proof-fixture.json'
        oracle_file = self.root / 'proof-oracle.json'
        fixture_file.write_text('{"input":2}\n')
        oracle_file.write_text('{"expected":4}\n')
        digest = lambda path: sha256(path.read_bytes())
        argv = [node, str(vitest), 'run', 'tests/target.test.ts', '--configLoader', 'runner', '--cache=false']
        runner = {'kind': 'vitest-json-v1', 'argv': argv,
                  'environment': {'PATH': str(Path(node).parent)},
                  'inputs': ['tests/target.test.ts', 'src/target.ts']}
        contract = {'id': 'proof-native', 'requirement_id': 'R1', 'test_id': 'T1',
                    'case_id': 'stale selector', 'runner_check_id': 'core',
                    'target_paths': ['src/target.ts'],
                    'fixture': {'path': 'proof-fixture.json', 'sha256': digest(fixture_file), 'independent_source': 'fixture'},
                    'oracle': {'path': 'proof-oracle.json', 'sha256': digest(oracle_file), 'independent_source': 'oracle'},
                    'expected_behavior': 'twice(2) returns 4',
                    'calibration': {'known_good': 'green', 'known_bad': 'red', 'stale': 'old'},
                    'challenge': {'id': 'fault-twice', 'path': 'src/target.ts',
                                  'before_sha256': sha256(b'n * 2'), 'before_text': 'n * 2',
                                  'after_text': 'n + 0', 'assertion': 'The named test fails.'},
                    'native_runner': runner}
        standards = {'language': 'typescript', 'task_ids': ['A'],
                     'paths': ['src/target.ts', 'tests/target.test.ts'],
                     'rule_ids': ['TS.ANY', 'TS.DOUBLE-ASSERTION', 'TS.ASSERTION', 'TS.NON-NULL', 'TS.SUPPRESSION'],
                     'checks': [{'id': 'core', 'role': role} for role in ('parser', 'lint', 'typecheck')],
                     'exceptions': [], 'sql_cases': [], 'proof_contract_ids': [],
                     'parser_module': str(parser),
                     'check_adapters': [{'check_id': 'core',
                         'adapter_files': [{'path': 'src/target.ts', 'sha256': digest(source)}],
                         'fingerprint_paths': ['src/target.ts', 'tests/target.test.ts'],
                         'receipt_schema': 'command-receipt-v1'}]}
        profile = {'schema': 'workflow-v2-safeguards-profile', 'version': 2,
                   'profile_id': 'amendment-fixture', 'profile_revision': '',
                   'ruleset_sha256': sha256(json.dumps(sorted(NATIVE_RULES), separators=(',', ':')).encode()),
                   'proof_contracts': [contract],
                   'progress': {'repeat_limit': 2, 'maximum_candidate_cycles': 5},
                   'standards_profiles': [standards]}
        profile['profile_revision'] = digest_json({key: val for key, val in profile.items() if key != 'profile_revision'})
        base = compile_workflow(value, self.root)
        return value, profile, base

    def _append(self, event, records, key):
        body = {'sequence': len(records) + 1, 'previous_hash': _head(records),
                'workflow_hash': self.base['workflow_hash'], 'idempotency_key': key,
                'payload_hash': digest_json(event), 'event': event}
        record = {**body, 'record_hash': digest_json(body)}
        self.state.parent.mkdir(parents=True, exist_ok=True)
        with self.state.open('ab') as stream:
            stream.write(canonical_bytes(record) + b'\n')
        records.append(record)

    def _write_history_with_adopted_profile(self):
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        subprocess.run(['git', '-C', str(self.root), 'config', 'user.email', 'fixture@example.invalid'], check=True)
        subprocess.run(['git', '-C', str(self.root), 'config', 'user.name', 'fixture'], check=True)
        subprocess.run(['git', '-C', str(self.root), 'add', '-A'], check=True)
        subprocess.run(['git', '-C', str(self.root), '-c', 'commit.gpgsign=false',
                        '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'Fixture'], check=True)
        records = []
        old_candidate = 'f' * 64
        for index in range(4):
            self._append({'type': 'candidate', 'candidate_hash': old_candidate, 'owner_agent_id': 'owner-original'}, records, f'candidate-{index}')
            self._append({'type': 'repair', 'owner_agent_id': 'owner-original',
                          'finding_ids': [f'finding-{index}'], 'candidate_hash': old_candidate}, records, f'repair-{index}')
        overlay = {'schema': 'workflow-v2-defaults-overlay', 'version': 1,
                   'base_workflow_hash': self.base['workflow_hash'], 'task_id': 'A',
                   'safeguards_profile': self.profile, 'retrieval_receipt': {}}
        raw = canonical_bytes(overlay)
        digest = sha256(raw)
        ref = {'path': f'.state/workflow-v2-defaults/{digest}.json', 'sha256': digest}
        _publish_private_artifact(self.root, raw, digest)
        event = {'type': 'adopt_defaults', 'version': 1,
                 'base_workflow_hash': self.base['workflow_hash'], 'artifact_ref': ref,
                 'task_id': 'A', 'owner_agent_id': 'owner-original',
                 'candidate_hash': old_candidate, 'expected_head': _head(records)}
        self._append(event, records, 'adopt-profile')

    def _request(self):
        from ub_execute.workflow_v2.defaults import effective_state_workflow
        records = _read(self.state, self.base['workflow_hash'])
        active = effective_state_workflow(self.base, records, self.root)
        old = active['input']['safeguards_profile']
        new = copy.deepcopy(old)
        new['proof_contracts'][0]['case_id'] = 'twice computes the result'
        new['proof_contracts'][0]['native_runner']['argv'].extend(['--config', 'support/vitest.config.mts'])
        new['profile_revision'] = digest_json({key: val for key, val in new.items() if key != 'profile_revision'})
        support = []
        for path in ['support/vitest.config.mts', 'support/runner.ts', 'support/adapter.ts', 'support/transport.ts', 'support/resolver.ts']:
            support.append({'path': path, 'sha256': sha256((self.root / path).read_bytes())})
        from ub_execute.workflow_v2.native_support import validate_support_files
        effective_input = copy.deepcopy(self.value)
        effective_input['safeguards_profile'] = new
        effective = compile_workflow(effective_input, self.root)
        source_commit = validate_support_files(effective, self.root, [item['path'] for item in support])['source_commit']
        test_sources = {'tests/target.test.ts': sha256((self.root / 'tests/target.test.ts').read_bytes())}
        changes = {'old': old, 'new': new, 'support_inputs': support,
                   'config_path': 'support/vitest.config.mts', 'source_commit': source_commit,
                   'test_sources': test_sources}
        review = {'schema': 'workflow-v2-native-amendment-review', 'version': 1,
                  'reviewer_id': 'independent-reviewer', 'base_workflow_hash': self.base['workflow_hash'],
                  'expected_head': _head(records), 'owner_agent_id': 'owner-original',
                  'old_profile_sha256': digest_json(old), 'new_profile_sha256': digest_json(new),
                  'changes_sha256': digest_json(changes), 'support_inputs': support,
                  'config_path': 'support/vitest.config.mts', 'source_commit': source_commit,
                  'test_sources': test_sources, 'approved': True, 'finding_ids': []}
        raw = canonical_bytes(review)
        digest = sha256(raw)
        review_ref = {'path': f'.state/workflow-v2-defaults/{digest}.json', 'sha256': digest}
        _publish_private_artifact(self.root, raw, digest)
        return {'reason': 'Correct the native selector and bind the tracked test config.',
                'approval': {'approved': True, 'approver_id': 'coordinator', 'statement': 'Approved bounded maintenance.'},
                'amended_profile': new, 'review_ref': review_ref, 'support_inputs': support,
                'config_path': 'support/vitest.config.mts'}

    def test_adoption_appends_once_and_preserves_original_owner_and_budgets(self):
        proposal = prepare_native_amendment(self.value, self.root, self.state, self._request())
        before = self.state.read_bytes()
        records_before = _read(self.state, self.base['workflow_hash'])
        result = adopt_native_amendment(self.value, self.root, self.state, proposal['artifact_ref'],
                                        proposal['expected_head'], 'amend-key', 'owner-original')
        records = _read(self.state, self.base['workflow_hash'])
        self.assertEqual(result['sequence'], 10)
        self.assertEqual(self.state.read_bytes().splitlines()[:len(before.splitlines())], before.splitlines())
        self.assertEqual(sum(row['event']['type'] == 'candidate' for row in records), 4)
        self.assertEqual(sum(row['event']['type'] == 'repair' for row in records), 4)
        self.assertEqual(records[-1]['event']['type'], 'amend_native_contracts')
        self.assertEqual(records[-1]['event']['owner_agent_id'], 'owner-original')
        self.assertEqual(records_before[-1]['record_hash'], proposal['expected_head'])
        from ub_execute.workflow_v2.defaults import effective_state_workflow
        effective = effective_state_workflow(self.base, records, self.root)
        self.assertEqual(digest_json(effective['input']['safeguards_profile']), proposal['new_profile_sha256'])
        self.assertEqual(effective['input']['safeguards_profile']['proof_contracts'][0]['case_id'],
                         'twice computes the result')
        status = workflow_status(self.base, self.state)
        self.assertEqual(status['owner_agent_id'], 'owner-original')
        self.assertEqual(status['recorded_candidate'], 'f' * 64)
        self.assertFalse(status['evidence_freshness']['candidate_current'])
        self.assertEqual(status['evidence_freshness']['safeguards']['candidate_cycles'], 4)
        repeated = adopt_native_amendment(self.value, self.root, self.state, proposal['artifact_ref'],
                                          proposal['expected_head'], 'amend-key', 'owner-original')
        self.assertEqual(repeated['head'], result['head'])
        with self.assertRaises(WorkflowError):
            adopt_native_amendment(self.value, self.root, self.state, proposal['artifact_ref'],
                                   proposal['expected_head'], 'amend-key', 'foreign-owner')

    def test_rejects_stale_head_and_foreign_owner(self):
        proposal = prepare_native_amendment(self.value, self.root, self.state, self._request())
        records = _read(self.state, self.base['workflow_hash'])
        with self.assertRaises(WorkflowError):
            adopt_native_amendment(self.value, self.root, self.state, proposal['artifact_ref'],
                                   proposal['expected_head'], 'foreign-key', 'foreign-owner')
        self._append({'type': 'progress_outcome', 'candidate_hash': 'f' * 64,
                      'outcome': {'input_fingerprint': 'a' * 64, 'candidate_hash': 'f' * 64,
                                  'runner_id': 'core', 'environment_fingerprint': 'b' * 64,
                                  'classification': 'tool', 'test_id': 'T1', 'finding_ids': ['later'],
                                  'strategy_fingerprint': 'c' * 64, 'evidence_sha256': 'd' * 64}},
                     records, 'later-event')
        with self.assertRaisesRegex(WorkflowError, 'stale'):
            adopt_native_amendment(self.value, self.root, self.state, proposal['artifact_ref'],
                                   proposal['expected_head'], 'stale-key', 'owner-original')

    def test_test_and_support_mutation_after_review_blocks_adoption(self):
        proposal = prepare_native_amendment(self.value, self.root, self.state, self._request())
        (self.root / 'tests/target.test.ts').write_text('changed assertion bytes\n')
        with self.assertRaisesRegex(WorkflowError, 'test source changed'):
            adopt_native_amendment(self.value, self.root, self.state, proposal['artifact_ref'],
                                   proposal['expected_head'], 'changed-test', 'owner-original')

    def test_raw_profile_workflow_keeps_non_adopted_status_semantics(self):
        value = copy.deepcopy(self.value)
        value['safeguards_profile'] = self.profile
        workflow = compile_workflow(value, self.root)
        status = workflow_status(workflow, self.root / '.state/raw-profile-journal.jsonl')
        self.assertNotIn('retrieval_pass', status['required_gates'])
        self.assertEqual(status['owner_agent_id'], None)
        self.assertEqual(status['evidence_freshness']['safeguards']['candidate_cycles'], 0)

    def test_frozen_amendment_metadata_must_match_journal_event(self):
        from ub_execute.workflow_v2.frozen_workflow import validate_frozen_workflow
        value = copy.deepcopy(self.value)
        value['safeguards_profile'] = self.profile
        effective = compile_workflow(value, self.root)
        amended_profile = copy.deepcopy(self.profile)
        amended_profile['proof_contracts'][0]['case_id'] = 'amended selector'
        amended_profile['profile_revision'] = digest_json(
            {key: item for key, item in amended_profile.items() if key != 'profile_revision'})
        effective['input']['safeguards_profile'] = amended_profile
        effective['workflow_hash'] = digest_json(effective['input'])
        event_ref = {'path': '.state/workflow-v2-native-amendments/event.json', 'sha256': 'a' * 64}
        effective['native_amendment'] = {'artifact_ref': {'path': '.state/other.json', 'sha256': 'b' * 64}}
        journal_rel = '.state/journal.jsonl'
        journal = self.root / journal_rel
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text('{}\n', encoding='utf-8')
        snapshot = {'workspace': str(self.root), 'record_bindings': {
            'base_workflow': {key: item for key, item in effective.items() if key != 'native_amendment'},
            'base_compiled_sha256': digest_json(
                {key: item for key, item in effective.items() if key != 'native_amendment'}),
            'journal_relative': journal_rel}}
        effective['frozen_source'] = {'schema': 'workflow-v2-frozen-read-view', 'version': 1,
            'snapshot': snapshot, 'base_compiled_sha256': snapshot['record_bindings']['base_compiled_sha256'],
            'journal_relative': journal_rel}
        records = [{'event': {'type': 'amend_native_contracts', 'artifact_ref': event_ref}}]
        with patch('ub_execute.workflow_v2.snapshot_execution.validate_snapshot', return_value=True), \
                patch('ub_execute.workflow_v2.state._read', return_value=records), \
                patch('ub_execute.workflow_v2.defaults._reference', return_value={
                    'amended_profile': amended_profile}):
            with self.assertRaisesRegex(WorkflowError, 'does not match the child journal'):
                validate_frozen_workflow(effective)

    def test_context_refresh_after_amendment_keeps_profile_and_reaches_dense_receipt_gate(self):
        proposal = prepare_native_amendment(self.value, self.root, self.state, self._request())
        adopt_native_amendment(self.value, self.root, self.state, proposal['artifact_ref'],
                               proposal['expected_head'], 'amend-key', 'owner-original')
        records = _read(self.state, self.base['workflow_hash'])
        from ub_execute.workflow_v2.defaults import _publish_private_artifact
        from ub_execute.workflow_v2.state import record_transition
        from ub_execute.workflow_v2.defaults import effective_state_workflow
        active = effective_state_workflow(self.base, records, self.root)
        artifact = {'schema': 'workflow-v2-defaults-overlay', 'version': 1,
                    'base_workflow_hash': self.base['workflow_hash'], 'task_id': 'A',
                    'safeguards_profile': active['input']['safeguards_profile'],
                    'retrieval_receipt': {'semantic_state': 'unqualified', 'dense_used': True}}
        raw = canonical_bytes(artifact)
        digest = sha256(raw)
        ref = {'path': f'.state/workflow-v2-defaults/{digest}.json', 'sha256': digest}
        _publish_private_artifact(self.root, raw, digest)
        event = {'type': 'refresh_context', 'version': 1,
                 'base_workflow_hash': self.base['workflow_hash'], 'artifact_ref': ref,
                 'owner_agent_id': 'owner-original', 'expected_head': _head(records)}
        with self.assertRaisesRegex(WorkflowError, 'current dense retrieval evidence'):
            record_transition(self.base, self.state, event['expected_head'], 'refresh-key', event)

    def test_support_mutation_after_review_blocks_adoption(self):
        proposal = prepare_native_amendment(self.value, self.root, self.state, self._request())
        (self.root / 'support/vitest.config.mts').write_text('export default { test: {} };\n')
        with self.assertRaises(WorkflowError):
            adopt_native_amendment(self.value, self.root, self.state, proposal['artifact_ref'],
                                   proposal['expected_head'], 'changed-support', 'owner-original')

    def test_artifact_cannot_omit_prior_evidence_from_invalidation_manifest(self):
        proposal = prepare_native_amendment(self.value, self.root, self.state, self._request())
        records = _read(self.state, self.base['workflow_hash'])
        self._append({'type': 'check', 'evidence': {}}, records, 'prior-check')
        from ub_execute.workflow_v2.defaults import _reference
        from ub_execute.workflow_v2.native_amendments import _validate_amendment_artifact
        artifact = _reference(self.root, proposal['artifact_ref'], 'Native amendment')
        event = {'artifact_ref': proposal['artifact_ref'],
                 'base_workflow_hash': artifact['base_workflow_hash'],
                 'expected_head': artifact['expected_head'], 'owner_agent_id': artifact['owner_agent_id'],
                 'old_profile_sha256': artifact['original_profile_sha256'],
                 'new_profile_sha256': artifact['amended_profile_sha256'],
                 'old_contracts_sha256': artifact['original_contracts_sha256'],
                 'new_contracts_sha256': artifact['amended_contracts_sha256'],
                 'affected_evidence_sha256': digest_json(artifact['affected_evidence'])}
        with self.assertRaisesRegex(WorkflowError, 'complete prior evidence'):
            _validate_amendment_artifact(self.base, self.root, event, records)

    def test_effective_metadata_and_all_proof_phases_require_reviewed_support(self):
        proposal = prepare_native_amendment(self.value, self.root, self.state, self._request())
        adopt_native_amendment(self.value, self.root, self.state, proposal['artifact_ref'],
                               proposal['expected_head'], 'amend-key', 'owner-original')
        records = _read(self.state, self.base['workflow_hash'])
        from ub_execute.workflow_v2.defaults import effective_state_workflow
        from ub_execute.workflow_v2.native_amendments import validate_effective_amendment_metadata
        from ub_execute.workflow_v2.native_proofs import run_native_proof, run_native_proof_bound
        effective = effective_state_workflow(self.base, records, self.root)
        tampered = copy.deepcopy(effective)
        tampered['native_amendment']['support_inputs'] = []
        with self.assertRaises(WorkflowError):
            validate_effective_amendment_metadata(tampered, self.root)
        tampered = copy.deepcopy(effective)
        tampered['native_amendment']['unexpected'] = True
        with self.assertRaises(WorkflowError):
            validate_effective_amendment_metadata(tampered, self.root)
        support = [item['path'] for item in effective['native_amendment']['support_inputs']]
        for phase in ('red', 'green', 'known-good', 'known-bad'):
            with self.subTest(phase=phase), self.assertRaises(WorkflowError):
                run_native_proof(effective, 'proof-native', phase, self.root)
            with self.subTest(phase=phase, missing='support'), self.assertRaises(WorkflowError):
                run_native_proof_bound(effective, 'proof-native', phase, self.root,
                                       support_inputs=support[:-1])

    def test_rejects_new_runner_inputs_outside_owned_targets(self):
        original = {"proof_contracts": [{"id": "p1", "case_id": "old",
                     "target_paths": ["test.ts"],
                     "native_runner": {"argv": ["node", "vitest", "run", "test.ts"], "inputs": ["test.ts"]}}]}
        amended = copy.deepcopy(original)
        amended["proof_contracts"][0]["native_runner"]["inputs"].append("src/unreviewed.ts")
        with self.assertRaises(WorkflowError):
            validate_contract_amendment(original, amended)
