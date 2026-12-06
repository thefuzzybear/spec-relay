import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract, sha
from ub_execute.workflow_v2 import candidate_fingerprint, compile_workflow, record_transition, run_check, workflow_status
from ub_execute.workflow_v2.contracts import canonical_bytes, digest_json
from ub_execute.workflow_v2.defaults import ARTIFACT_SCHEMA, _reference, adopt_workflow, effective_state_workflow, prepare_workflow
from ub_execute.workflow_v2.state import _read


class WorkflowDefaultsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.value = add_proof_contract(fixture(self.root), self.root)
        self.profile = self.value.pop('safeguards_profile')
        self.workflow = compile_workflow(self.value, self.root)
        self.state = self.root / '.state' / 'run.jsonl'
        self.candidate = candidate_fingerprint(self.workflow, self.root)
        record_transition(self.workflow, self.state, None, 'candidate-1', {
            'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': 'owner-1'})

    def tearDown(self):
        self.temp.cleanup()

    def _proposal(self):
        # Bind both supporting artifacts to already fingerprinted task inputs.
        test_path = self.root / 'tests/test_one.py'
        source_hash = sha(test_path.read_bytes())
        profile = self.profile
        contract = profile['proof_contracts'][0]
        contract['fixture'] = {'path': 'tests/test_one.py', 'sha256': source_hash, 'independent_source': 'approved test fixture'}
        contract['oracle'] = {'path': 'tests/test_one.py', 'sha256': source_hash, 'independent_source': 'approved independent oracle'}
        profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
        profile_path = self.root / 'retrieval-profile.json'
        profile_path.write_text('{}', encoding='utf-8')
        parser_path = self.root / 'parser-cache'
        parser_path.mkdir(exist_ok=True)
        receipt = {'semantic_state': 'unqualified', 'dense_used': True, 'profile_path': str(profile_path),
                   'profile_file_sha256': sha(profile_path.read_bytes()), 'profile_sha256': 'a' * 64,
                   'parser_cache_dir': str(parser_path), 'parser_identities': ['fixture-parser-v1'],
                   'generation_sha256': 'b' * 64, 'query_sha256': 'c' * 64, 'result_ids': ['chunk-1'],
                   'scoped_paths': ['src/one.py'], 'unindexed_paths': []}
        artifact = {'schema': ARTIFACT_SCHEMA, 'version': 1, 'base_workflow_hash': self.workflow['workflow_hash'],
                    'task_id': 'A', 'safeguards_profile': profile, 'retrieval_receipt': receipt}
        raw = canonical_bytes(artifact)
        digest = sha(raw)
        target = self.root / '.state/workflow-v2-defaults' / f'{digest}.json'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(0o600)
        return {'path': target.relative_to(self.root).as_posix(), 'sha256': digest}

    def _adopt_with_valid_readiness(self, *args, **kwargs):
        with patch('ub_execute.workflow_v2.defaults._retrieval_receipt_current', return_value=True):
            return adopt_workflow(*args, **kwargs)

    def test_adoption_appends_same_journal_and_preserves_base_identity(self):
        ref = self._proposal()
        old_bytes = self.state.read_bytes()
        head = workflow_status(self.workflow, self.state)['head']
        result = self._adopt_with_valid_readiness(self.value, self.root, 'A', self.state, proposal_ref=ref,
                                                  expected_head=head, idempotency_key='adopt-1', owner_agent_id='owner-1')
        rows = _read(self.state, self.workflow['workflow_hash'])
        self.assertEqual(len(rows), 2)
        self.assertEqual(self.state.read_bytes().splitlines()[0] + b'\n', old_bytes)
        self.assertEqual(rows[-1]['event']['type'], 'adopt_defaults')
        self.assertEqual(rows[-1]['workflow_hash'], self.workflow['workflow_hash'])
        self.assertEqual(result['sequence'], 2)
        effective = effective_state_workflow(self.workflow, rows, self.root)
        self.assertEqual(effective['input']['safeguards_profile']['profile_id'], 'test-profile')
        status = workflow_status(self.workflow, self.state)
        self.assertEqual(status['owner_agent_id'], 'owner-1')
        self.assertFalse(status['required_gates']['proofs_pass'])
        self.assertFalse(status['required_gates']['standards_pass'])

    def test_non_owner_and_stale_head_cannot_adopt(self):
        ref = self._proposal()
        head = workflow_status(self.workflow, self.state)['head']
        with self.assertRaises(Exception):
            self._adopt_with_valid_readiness(self.value, self.root, 'A', self.state, proposal_ref=ref,
                                             expected_head=head, idempotency_key='wrong-owner', owner_agent_id='owner-2')
        with self.assertRaises(Exception):
            self._adopt_with_valid_readiness(self.value, self.root, 'A', self.state, proposal_ref=ref,
                                             expected_head='0' * 64, idempotency_key='stale-head', owner_agent_id='owner-1')

    def test_tampered_content_addressed_overlay_fails_status(self):
        ref = self._proposal()
        target = self.root / ref['path']
        target.write_bytes(target.read_bytes() + b' ')
        with self.assertRaises(Exception):
            _reference(self.root, ref)

    def test_unadopted_workflow_keeps_legacy_status_shape_and_gates(self):
        status = workflow_status(self.workflow, self.state)
        self.assertNotIn('retrieval_pass', status['required_gates'])
        self.assertNotIn('safeguards', status['evidence_freshness'])

    def test_new_run_can_adopt_before_first_candidate_and_binds_first_owner(self):
        empty_state = self.root / '.state' / 'new-run.jsonl'
        ref = self._proposal()
        self._adopt_with_valid_readiness(self.value, str(self.root), 'A', str(empty_state), proposal_ref=ref,
                                         expected_head=None, idempotency_key='adopt-before-candidate', owner_agent_id='new-owner')
        status = workflow_status(self.workflow, empty_state)
        self.assertEqual(status['owner_agent_id'], 'new-owner')
        self.assertIsNone(status['recorded_candidate'])
        effective = effective_state_workflow(self.workflow, _read(empty_state, self.workflow['workflow_hash']), self.root)
        candidate = candidate_fingerprint(effective, self.root)
        record_transition(self.workflow, empty_state, status['head'], 'first-candidate',
                          {'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'new-owner'})
        self.assertEqual(workflow_status(self.workflow, empty_state)['owner_agent_id'], 'new-owner')

    def test_setup_reports_missing_defaults_as_blockers(self):
        result = prepare_workflow(self.value, str(self.root), 'A', str(self.state), profile_path=None)
        self.assertEqual(result['status'], 'blocked')
        self.assertIsNone(result['proposal_ref'])
        blocker_ids = {item['id'] for item in result['blocking_needs']}
        self.assertIn('safeguards_profile', blocker_ids)
        self.assertIn('embedding_profile', blocker_ids)

    def test_invalid_local_retrieval_receipt_blocks_readiness(self):
        from ub_execute.workflow_v2.defaults import _index_state_dir, _retrieval_receipt_current
        self.assertFalse(_retrieval_receipt_current({}, self.root))
        receipt = {'semantic_state': 'unqualified', 'dense_used': True, 'profile_path': '/missing/profile.json',
                   'profile_file_sha256': '0' * 64, 'profile_sha256': 'a' * 64,
                   'parser_cache_dir': '/missing/parser', 'parser_identities': [], 'generation_sha256': 'b' * 64,
                   'query_sha256': 'c' * 64, 'result_ids': ['not-indexed'], 'scoped_paths': [], 'unindexed_paths': [],
                   'index_state_dir': str(_index_state_dir(self.root, 'a' * 64, 'A'))}
        self.assertFalse(_retrieval_receipt_current(receipt, self.root))

    def test_readiness_checks_real_index_links_profile_and_source_freshness(self):
        import json
        from ub_execute.workflow_v2.code_context import _database, _parser_identity
        from ub_execute.workflow_v2.defaults import _index_state_dir, _retrieval_receipt_current
        source = self.root / 'src/one.py'
        source_sha = sha(source.read_bytes())
        profile_path = self.root / 'retrieval-profile.json'
        profile_path.write_text('{}', encoding='utf-8')
        parser_path = self.root / 'parser-cache'
        parser_path.mkdir(exist_ok=True)
        resolved_root = self.root.resolve()
        state_dir = _index_state_dir(resolved_root, 'a' * 64, 'A')
        state_dir.mkdir(parents=True, exist_ok=True)
        generation = '1' * 64
        profile_sha = '2' * 64
        parser_identity = _parser_identity('python', str(parser_path))
        metadata = {'profile_sha256': profile_sha, 'parser_identities': [parser_identity],
                    'embedding_snapshot_sha256': '3' * 64,
                    'files': [{'path': 'src/one.py', 'source_sha256': source_sha, 'language': 'python'}]}
        connection = _database(state_dir / 'code-context.sqlite3')
        connection.execute('INSERT INTO generations VALUES(?,?)', (generation, json.dumps(metadata)))
        connection.execute('INSERT INTO active_generation VALUES(1,?)', (generation,))
        connection.execute('INSERT INTO embedding_cache VALUES(?,?,?,?,?)',
                            ('cache-1', profile_sha, '4' * 64, 'src/one.py', '[0.1]'))
        connection.execute('INSERT INTO chunk_embedding VALUES(?,?,?)', (generation, 'chunk-1', 'cache-1'))
        connection.commit()
        connection.close()
        receipt = {'semantic_state': 'unqualified', 'dense_used': True, 'profile_path': str(profile_path),
                   'profile_file_sha256': sha(profile_path.read_bytes()), 'profile_sha256': profile_sha,
                   'parser_cache_dir': str(parser_path), 'parser_identities': [parser_identity],
                   'generation_sha256': generation, 'query_sha256': '5' * 64, 'result_ids': ['chunk-1'],
                   'scoped_paths': ['src/one.py'], 'unindexed_paths': [], 'index_state_dir': str(state_dir)}
        self.assertTrue(_retrieval_receipt_current(receipt, resolved_root))
        receipt['result_ids'] = ['absent-chunk']
        self.assertFalse(_retrieval_receipt_current(receipt, resolved_root))
        receipt['result_ids'] = ['chunk-1']
        profile_path.write_text('{"changed":true}', encoding='utf-8')
        self.assertFalse(_retrieval_receipt_current(receipt, resolved_root))
        profile_path.write_text('{}', encoding='utf-8')
        source.write_text('def changed(value):\n    return value\n', encoding='utf-8')
        self.assertFalse(_retrieval_receipt_current(receipt, resolved_root))

    def test_index_state_namespace_isolated_by_workflow_and_task(self):
        from ub_execute.workflow_v2.defaults import _index_state_dir
        first = _index_state_dir(self.root, 'a' * 64, 'A')
        same = _index_state_dir(self.root, 'a' * 64, 'A')
        other_task = _index_state_dir(self.root, 'a' * 64, 'B')
        other_workflow = _index_state_dir(self.root, 'b' * 64, 'A')
        self.assertEqual(first, same)
        self.assertNotEqual(first, other_task)
        self.assertNotEqual(first, other_workflow)

    def test_repeated_failed_checks_block_candidate_transition_without_manual_outcome(self):
        from ub_execute.workflow_v2.defaults import effective_state_workflow
        state = self.root / '.state' / 'repeat-run.jsonl'
        ref = self._proposal()
        self._adopt_with_valid_readiness(self.value, str(self.root), 'A', str(state), proposal_ref=ref,
                                         expected_head=None, idempotency_key='adopt', owner_agent_id='owner-1')
        records = _read(state, self.workflow['workflow_hash'])
        effective = effective_state_workflow(self.workflow, records, self.root)
        current = candidate_fingerprint(effective, self.root)
        result = record_transition(self.workflow, state, workflow_status(self.workflow, state)['head'], 'candidate-1',
                                   {'type': 'candidate', 'candidate_hash': current, 'owner_agent_id': 'owner-1'})
        for cycle in (1, 2):
            evidence = run_check(effective, 'core', str(self.root), log_dir=self.root / f'logs-{cycle}')
            self.assertEqual(evidence['status'], 'blocked')
            result = record_transition(self.workflow, state, result['head'], f'failed-check-{cycle}',
                                       {'type': 'check', 'evidence': evidence})
            result = record_transition(self.workflow, state, result['head'], f'repair-{cycle}',
                                       {'type': 'repair', 'owner_agent_id': 'owner-1',
                                        'finding_ids': ['CHECK-core'], 'candidate_hash': current})
            (self.root / 'src/one.py').write_text(f'def double(value):\n    return value + {cycle + 2}\n', encoding='utf-8')
            next_candidate = candidate_fingerprint(effective, self.root)
            if cycle == 1:
                result = record_transition(self.workflow, state, result['head'], 'candidate-2',
                                           {'type': 'candidate', 'candidate_hash': next_candidate, 'owner_agent_id': 'owner-1'})
                current = next_candidate
        (self.root / 'src/one.py').write_text('def double(value):\n    return value + 5\n', encoding='utf-8')
        next_candidate = candidate_fingerprint(effective, self.root)
        with self.assertRaises(Exception):
            record_transition(self.workflow, state, result['head'], 'candidate-3',
                              {'type': 'candidate', 'candidate_hash': next_candidate, 'owner_agent_id': 'owner-1'})

    def test_context_refresh_keeps_profile_and_does_not_create_a_candidate_or_repair(self):
        ref = self._proposal()
        head = workflow_status(self.workflow, self.state)['head']
        first_adoption = self._adopt_with_valid_readiness(self.value, str(self.root), 'A', str(self.state), proposal_ref=ref,
                                                          expected_head=head, idempotency_key='adopt-1', owner_agent_id='owner-1')
        rows_before = _read(self.state, self.workflow['workflow_hash'])
        overlay = _reference(self.root, ref)
        overlay['retrieval_receipt']['generation_sha256'] = 'd' * 64
        overlay['retrieval_receipt']['result_ids'] = ['chunk-next']
        raw = canonical_bytes(overlay)
        digest = sha(raw)
        target = self.root / '.state/workflow-v2-defaults' / f'{digest}.json'
        target.write_bytes(raw)
        target.chmod(0o600)
        status = workflow_status(self.workflow, self.state)
        self.assertEqual(status['next_permitted_action'], 'refresh_context')
        refreshed = self._adopt_with_valid_readiness(self.value, str(self.root), 'A', str(self.state),
                                                     proposal_ref={'path': target.relative_to(self.root).as_posix(), 'sha256': digest},
                                                     expected_head=status['head'], idempotency_key='refresh-1', owner_agent_id='owner-1')
        rows_after = _read(self.state, self.workflow['workflow_hash'])
        self.assertEqual(refreshed['event']['type'], 'refresh_context')
        self.assertEqual(sum(row['event'].get('type') == 'candidate' for row in rows_before),
                         sum(row['event'].get('type') == 'candidate' for row in rows_after))
        self.assertEqual(sum(row['event'].get('type') == 'repair' for row in rows_before),
                         sum(row['event'].get('type') == 'repair' for row in rows_after))
        effective = effective_state_workflow(self.workflow, rows_after, self.root)
        self.assertEqual(effective['input']['safeguards_profile'], self.profile)
        retry = self._adopt_with_valid_readiness(self.value, str(self.root), 'A', str(self.state), proposal_ref=ref,
                                                 expected_head=head, idempotency_key='adopt-1', owner_agent_id='owner-1')
        self.assertEqual((retry['sequence'], retry['head']), (first_adoption['sequence'], first_adoption['head']))
        refresh_retry = self._adopt_with_valid_readiness(self.value, str(self.root), 'A', str(self.state),
                                                        proposal_ref={'path': target.relative_to(self.root).as_posix(), 'sha256': digest},
                                                        expected_head=status['head'], idempotency_key='refresh-1', owner_agent_id='owner-1')
        self.assertEqual((refresh_retry['sequence'], refresh_retry['head']), (refreshed['sequence'], refreshed['head']))
        with self.assertRaises(Exception):
            self._adopt_with_valid_readiness(self.value, str(self.root), 'A', str(self.state), proposal_ref=ref,
                                             expected_head=status['head'], idempotency_key='adopt-1', owner_agent_id='owner-1')



if __name__ == '__main__':
    unittest.main()
