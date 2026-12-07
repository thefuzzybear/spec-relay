import tempfile
import unittest
import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract, sha
from ub_execute.workflow_v2 import candidate_fingerprint, compile_workflow, record_transition, run_check, workflow_status
from ub_execute.workflow_v2.contracts import WorkflowError, canonical_bytes, digest_json
from ub_execute.workflow_v2.defaults import (ARTIFACT_SCHEMA, _index_state_dir, _publish_private_artifact, _reference, _task_query,
                                              adopt_workflow, effective_state_workflow, prepare_workflow)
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

    def test_safeguards_requirements_exposes_exact_vitest_command_candidate(self):
        from ub_execute.workflow_v2.defaults import _safeguards_requirements
        value = self.value
        value['tests'][0]['path'] = 'tests/example.test.ts'
        value['tasks'][0]['scope'] = ['src/example.ts', 'tests/example.test.ts']
        check = {'id': 'vitest', 'kind': 'command', 'runner': 'command', 'cwd': '.',
                 'argv': ['node', 'node_modules/vitest/vitest.mjs', 'run', 'tests/example.test.ts'],
                 'inputs': ['src/example.ts', 'tests/example.test.ts'],
                 'report': {'format': 'exit-zero', 'minimum_tests': 0}}
        value['checks'] = [check]
        result = _safeguards_requirements({'input': value}, value['tasks'][0])
        self.assertEqual(result[0]['eligible_check_ids'], ['vitest'])
        check['argv'] = ['node', '-e', 'process.exit(0)']
        result = _safeguards_requirements({'input': value}, value['tasks'][0])
        self.assertEqual(result[0]['eligible_check_ids'], [])

    def test_prepare_selects_scoped_files_from_large_tracked_inventory(self):
        from types import SimpleNamespace
        import ub_execute.workflow_v2.code_context as code_context
        names = [f'src/unrelated_{number}.ts' for number in range(4100)]
        names += ['src/one.py', 'tests/test_one.py']
        payload = ('\0'.join(names) + '\0').encode()
        profile_path = self.root / 'retrieval-profile.json'
        profile_path.write_text('{}', encoding='utf-8')
        parser_path = self.root / 'parser-cache'
        parser_path.mkdir()
        with patch.object(code_context.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=payload)), \
                patch.object(code_context, 'code_index', return_value={'semantic_state': 'unavailable'}) as index:
            prepared = prepare_workflow(self.value, str(self.root), 'A', str(self.state),
                profile_path=str(profile_path), parser_cache_dir=str(parser_path))
        self.assertEqual(prepared['status'], 'blocked')
        self.assertIn('safeguards_profile', {item['id'] for item in prepared['blocking_needs']})
        self.assertEqual(index.call_args.kwargs['paths'], ['src/one.py', 'tests/test_one.py'])

    def _proposal(self):
        # Bind both supporting artifacts to already fingerprinted task inputs.
        test_path = self.root / 'tests/test_one.py'
        source_hash = sha(test_path.read_bytes())
        profile = self.profile
        contract = profile['proof_contracts'][0]
        contract['fixture'] = {'path': 'tests/test_one.py', 'sha256': source_hash, 'independent_source': 'approved test fixture'}
        contract['oracle'] = {'path': 'tests/test_one.py', 'sha256': source_hash, 'independent_source': 'approved independent oracle'}
        profile['standards_profiles'] = [{
            'language': 'python', 'task_ids': ['A'], 'paths': ['src/one.py', 'tests/test_one.py'],
            'rule_ids': ['PY.CAST', 'PY.ANY', 'PY.SUPPRESSION'],
            'checks': [{'id': 'core', 'role': 'unit'}], 'exceptions': [], 'sql_cases': [], 'proof_contract_ids': [],
        }]
        profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
        profile_path = self.root / 'retrieval-profile.json'
        profile_path.write_text('{}', encoding='utf-8')
        parser_path = self.root / 'parser-cache'
        parser_path.mkdir(exist_ok=True)
        receipt = {'semantic_state': 'unqualified', 'dense_used': True, 'profile_path': str(profile_path),
                   'profile_file_sha256': sha(profile_path.read_bytes()), 'profile_sha256': 'a' * 64,
                   'parser_cache_dir': str(parser_path), 'parser_identities': ['fixture-parser-v1'],
                   'generation_sha256': 'b' * 64, 'query_sha256': sha(_task_query(self.workflow, 'A').encode('utf-8')),
                   'result_ids': ['chunk-1'], 'scoped_paths': ['src/one.py'], 'unindexed_paths': [],
                   'index_state_dir': str(_index_state_dir(self.root, self.workflow['workflow_hash'], 'A'))}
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

    def test_atomic_artifact_publication_recovers_from_interrupted_write(self):
        raw = canonical_bytes({'schema': 'test', 'value': 'complete'})
        digest = sha(raw)
        with patch('ub_execute.workflow_v2.defaults.os.fsync', side_effect=OSError('simulated interruption')):
            with self.assertRaises(Exception):
                _publish_private_artifact(self.root, raw, digest)
        artifact_dir = self.root / '.state/workflow-v2-defaults'
        self.assertFalse((artifact_dir / f'{digest}.json').exists())
        self.assertEqual(list(artifact_dir.glob('*.tmp')), [])
        reference = _publish_private_artifact(self.root, raw, digest)
        self.assertEqual(_reference(self.root, reference)['value'], 'complete')

    def test_artifact_publication_never_removes_a_temp_file_it_did_not_create(self):
        raw = canonical_bytes({'schema': 'test', 'value': 'complete'})
        digest = sha(raw)
        artifact_dir = self.root / '.state/workflow-v2-defaults'
        artifact_dir.mkdir(parents=True)
        foreign_temp = artifact_dir / f'.{digest}.{os.getpid()}.fixed.tmp'
        foreign_temp.write_text('foreign', encoding='utf-8')
        with patch('ub_execute.workflow_v2.defaults.secrets.token_hex', return_value='fixed'):
            with self.assertRaises(Exception):
                _publish_private_artifact(self.root, raw, digest)
        self.assertEqual(foreign_temp.read_text(encoding='utf-8'), 'foreign')

    def test_concurrent_artifact_publication_is_no_clobber_and_complete(self):
        raw = canonical_bytes({'schema': 'test', 'value': 'complete'})
        digest = sha(raw)
        with ThreadPoolExecutor(max_workers=8) as pool:
            refs = list(pool.map(lambda _: _publish_private_artifact(self.root, raw, digest), range(8)))
        self.assertTrue(all(reference == refs[0] for reference in refs))
        self.assertEqual(_reference(self.root, refs[0])['value'], 'complete')
        self.assertEqual(list((self.root / '.state/workflow-v2-defaults').glob('*.tmp')), [])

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
                    'files': [{'path': 'src/one.py', 'source_sha256': source_sha, 'language': 'python',
                               'parser_state': 'parsed'}], 'unsupported_chunks': []}
        connection = _database(state_dir / 'code-context.sqlite3')
        connection.execute('INSERT INTO generations VALUES(?,?)', (generation, json.dumps(metadata)))
        connection.execute('INSERT INTO active_generation VALUES(1,?)', (generation,))
        connection.execute('INSERT INTO embedding_cache VALUES(?,?,?,?,?)',
                            ('cache-1', profile_sha, '4' * 64, 'src/one.py', '[0.1]'))
        connection.execute('INSERT INTO chunks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                            (generation, 'chunk-1', 'src/one.py', 'one', 'one', 'python', 'source',
                             0, 6, 1, 1, source_sha, '4' * 64, 'fixture-parser-v1', '6' * 64))
        connection.execute('INSERT INTO chunk_embedding VALUES(?,?,?)', (generation, 'chunk-1', 'cache-1'))
        connection.commit()
        connection.close()
        receipt = {'semantic_state': 'unqualified', 'dense_used': True, 'profile_path': str(profile_path),
                   'profile_file_sha256': sha(profile_path.read_bytes()), 'profile_sha256': profile_sha,
                   'parser_cache_dir': str(parser_path), 'parser_identities': [parser_identity],
                   'generation_sha256': generation,
                   'query_sha256': sha(_task_query(self.workflow, 'A').encode('utf-8')), 'result_ids': ['chunk-1'],
                   'scoped_paths': ['src/one.py'], 'unindexed_paths': [], 'index_state_dir': str(state_dir)}
        self.assertFalse(_retrieval_receipt_current(receipt, resolved_root, expected_query=_task_query(self.workflow, 'A')))
        with patch('ub_execute.workflow_v2.code_context._profile', return_value=(type('Profile', (), {'sha256': profile_sha})(), None, 'configured')):
            self.assertTrue(_retrieval_receipt_current(receipt, resolved_root, expected_query=_task_query(self.workflow, 'A')))
            self.assertFalse(_retrieval_receipt_current(receipt, resolved_root, expected_query='Task B: another task'))
            with patch('ub_execute.workflow_v2.code_context._profile', return_value=(type('Profile', (), {'sha256': 'f' * 64})(), None, 'configured')):
                self.assertFalse(_retrieval_receipt_current(receipt, resolved_root))
        receipt['result_ids'] = ['absent-chunk']
        with patch('ub_execute.workflow_v2.code_context._profile', return_value=(type('Profile', (), {'sha256': profile_sha})(), None, 'configured')):
            self.assertFalse(_retrieval_receipt_current(receipt, resolved_root))
        receipt['result_ids'] = ['chunk-1']
        connection = _database(state_dir / 'code-context.sqlite3')
        connection.execute('DELETE FROM chunks WHERE chunk_id=?', ('chunk-1',))
        connection.commit()
        connection.close()
        with patch('ub_execute.workflow_v2.code_context._profile', return_value=(type('Profile', (), {'sha256': profile_sha})(), None, 'configured')):
            self.assertFalse(_retrieval_receipt_current(receipt, resolved_root))
        connection = _database(state_dir / 'code-context.sqlite3')
        connection.execute('INSERT INTO chunks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                           (generation, 'chunk-1', 'src/one.py', 'one', 'one', 'python', 'source',
                            0, 6, 1, 1, source_sha, '4' * 64, 'fixture-parser-v1', '6' * 64))
        connection.commit()
        connection.close()
        connection = _database(state_dir / 'code-context.sqlite3')
        connection.execute('DROP TABLE chunks')
        connection.commit()
        connection.close()
        with patch('ub_execute.workflow_v2.code_context._profile', return_value=(type('Profile', (), {'sha256': profile_sha})(), None, 'configured')):
            self.assertFalse(_retrieval_receipt_current(receipt, resolved_root))
        receipt['result_ids'] = ['chunk-1']
        profile_path.write_text('{"changed":true}', encoding='utf-8')
        with patch('ub_execute.workflow_v2.code_context._profile', return_value=(type('Profile', (), {'sha256': profile_sha})(), None, 'configured')):
            self.assertFalse(_retrieval_receipt_current(receipt, resolved_root))
        profile_path.write_text('{}', encoding='utf-8')
        source.write_text('def changed(value):\n    return value\n', encoding='utf-8')
        with patch('ub_execute.workflow_v2.code_context._profile', return_value=(type('Profile', (), {'sha256': profile_sha})(), None, 'configured')):
            self.assertFalse(_retrieval_receipt_current(receipt, resolved_root))

    def test_index_state_namespace_isolated_by_workflow_and_task(self):
        from ub_execute.workflow_v2.defaults import _index_state_dir, _parser_coverage, _retrieval_candidates
        first = _index_state_dir(self.root, 'a' * 64, 'A')
        same = _index_state_dir(self.root, 'a' * 64, 'A')
        other_task = _index_state_dir(self.root, 'a' * 64, 'B')
        other_workflow = _index_state_dir(self.root, 'b' * 64, 'A')
        self.assertEqual(first, same)
        self.assertNotEqual(first, other_task)
        self.assertNotEqual(first, other_workflow)
        task = {'scope': ['src/owned.py', 'docs/owned.md']}
        self.assertEqual(_retrieval_candidates(task, ['src/extra.py']),
                         {'src/owned.py', 'docs/owned.md', 'src/extra.py'})
        coverage, issues = _parser_coverage({
            'files': [{'path': 'src/one.py', 'source_sha256': 'a' * 64,
                       'language': 'python', 'parser_state': 'partial-unsupported-chunks'}],
            'unsupported_chunks': [{'path': 'src/one.py', 'start_line': 8, 'end_line': 12,
                                    'status': 'unsupported-oversize-syntax-node'}]},
            ['src/one.py'])
        self.assertFalse(issues)
        self.assertEqual(coverage[0]['unsupported_spans'], [
            {'start_line': 8, 'end_line': 12, 'status': 'unsupported-oversize-syntax-node'}])

    def test_multitask_legacy_workflow_compiles_but_defaults_cannot_adopt(self):
        import copy
        from ub_execute.workflow_v2.defaults import _overlay_from_event
        multi_value = copy.deepcopy(self.value)
        (self.root / 'src/two.py').write_text('def other():\n    return None\n', encoding='utf-8')
        second_task = copy.deepcopy(multi_value['tasks'][0])
        second_task['id'] = 'B'
        second_task['description'] = 'Other.'
        second_task['scope'] = ['src/two.py']
        multi_value['tasks'].append(second_task)
        multi = compile_workflow(multi_value, self.root)
        self.assertEqual(len(multi['input']['tasks']), 2)
        report = prepare_workflow(multi_value, str(self.root), 'A', str(self.root / '.state/multi.json'),
                                  safeguards_profile=self.profile)
        self.assertEqual(report['status'], 'blocked')
        self.assertIn('single_task_defaults', {item['id'] for item in report['blocking_needs']})
        with self.assertRaises(WorkflowError):
            adopt_workflow(multi_value, str(self.root), 'A', str(self.root / '.state/multi.json'),
                           proposal_ref={'path': '.state/workflow-v2-defaults/' + '0' * 64 + '.json',
                                         'sha256': '0' * 64}, expected_head=None,
                           idempotency_key='multi-adopt', owner_agent_id='owner-1')
        event = {'type': 'adopt_defaults', 'version': 1, 'base_workflow_hash': multi['workflow_hash'],
                 'artifact_ref': {'path': '.state/workflow-v2-defaults/' + '0' * 64 + '.json', 'sha256': '0' * 64},
                 'task_id': 'A', 'owner_agent_id': 'owner-1', 'candidate_hash': None, 'expected_head': None}
        with self.assertRaises(WorkflowError):
            _overlay_from_event(multi, event, self.root)
        multi_state = self.root / '.state/multi-direct.jsonl'
        candidate = candidate_fingerprint(multi, self.root)
        candidate_ack = record_transition(multi, multi_state, None, 'multi-candidate',
                                          {'type': 'candidate', 'candidate_hash': candidate,
                                           'owner_agent_id': 'owner-1'})
        event['candidate_hash'] = candidate
        event['expected_head'] = candidate_ack['head']
        with self.assertRaisesRegex(Exception, 'exactly one task'):
            record_transition(multi, multi_state, candidate_ack['head'], 'multi-adopt-direct', event)

    def test_missing_scoped_language_profile_blocks_preparation_and_direct_adoption(self):
        import copy
        value = copy.deepcopy(self.value)
        (self.root / 'src/two.ts').write_text('export const value = 1;\n', encoding='utf-8')
        value['tasks'][0]['scope'].append('src/two.ts')
        base = compile_workflow(value, self.root)
        profile = copy.deepcopy(self.profile)
        profile['standards_profiles'] = [{
            'language': 'python', 'task_ids': ['A'], 'paths': ['src/one.py', 'tests/test_one.py'],
            'rule_ids': ['PY.CAST', 'PY.ANY', 'PY.SUPPRESSION'],
            'checks': [{'id': 'core', 'role': 'unit'}], 'exceptions': [], 'sql_cases': [], 'proof_contract_ids': [],
        }]
        profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
        prepared = prepare_workflow(value, str(self.root), 'A', str(self.root / '.state/missing-language.json'),
                                   safeguards_profile=profile)
        self.assertEqual(prepared['status'], 'blocked')
        blocker = next(item for item in prepared['blocking_needs'] if item['id'] == 'standards_profiles')
        self.assertIn('typescript', blocker['reason'])
        self.assertIsNone(prepared['task_packet'])
        self.assertIsNone(prepared['proposal_ref'])

        receipt = {'semantic_state': 'unqualified', 'dense_used': True}
        artifact = {'schema': ARTIFACT_SCHEMA, 'version': 1, 'base_workflow_hash': base['workflow_hash'],
                    'task_id': 'A', 'safeguards_profile': profile, 'retrieval_receipt': receipt}
        raw = canonical_bytes(artifact)
        digest = sha(raw)
        artifact_path = self.root / '.state/workflow-v2-defaults' / f'{digest}.json'
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        artifact_path.write_bytes(raw)
        artifact_path.chmod(0o600)
        reference = {'path': artifact_path.relative_to(self.root).as_posix(), 'sha256': digest}
        journal = self.root / '.state/missing-language.jsonl'
        candidate = candidate_fingerprint(base, self.root)
        candidate_ack = record_transition(base, journal, None, 'missing-language-candidate',
                                          {'type': 'candidate', 'candidate_hash': candidate,
                                           'owner_agent_id': 'owner-1'})
        event = {'type': 'adopt_defaults', 'version': 1, 'base_workflow_hash': base['workflow_hash'],
                 'artifact_ref': reference, 'task_id': 'A', 'owner_agent_id': 'owner-1',
                 'candidate_hash': candidate, 'expected_head': candidate_ack['head']}
        with self.assertRaisesRegex(Exception, 'task standards profiles.*typescript'):
            record_transition(base, journal, candidate_ack['head'], 'missing-language-adopt', event)

    def test_mixed_index_parser_failure_blocks_prepare_and_adoption(self):
        from ub_execute.workflow_v2.code_context import _database
        value = self.value
        (self.root / 'src/two.ts').write_text('export const value = 1;\n', encoding='utf-8')
        profile = self._proposal()
        artifact = _reference(self.root, profile)
        guard_profile = artifact['safeguards_profile']
        profile_path = self.root / 'retrieval-profile.json'
        parser_path = self.root / 'parser-cache'
        profile_path.write_text('{}', encoding='utf-8')
        parser_path.mkdir(exist_ok=True)
        tracked = {'src/one.py', 'tests/test_one.py', 'src/two.ts'}
        files = [
            {'path': 'src/one.py', 'source_sha256': sha((self.root / 'src/one.py').read_bytes()),
             'language': 'python', 'parser_state': 'parsed'},
            {'path': 'tests/test_one.py', 'source_sha256': sha((self.root / 'tests/test_one.py').read_bytes()),
             'language': 'python', 'parser_state': 'parsed'},
            {'path': 'src/two.ts', 'source_sha256': sha((self.root / 'src/two.ts').read_bytes()),
             'language': 'typescript', 'parser_state': 'parser-unavailable'},
        ]
        indexed = {'semantic_state': 'unqualified', 'profile_sha256': 'a' * 64,
                   'generation_sha256': 'b' * 64, 'parser_identities': ['fixture-parser', 'parser-unavailable'],
                   'files': files, 'unsupported_chunks': []}
        search = {'semantic_state': 'unqualified', 'dense_used': True,
                  'hits': [{'chunk_id': 'python-hit', 'text': 'Python function result'}]}
        with patch('ub_execute.workflow_v2.code_context._tracked_inventory', return_value=tracked), \
                patch('ub_execute.workflow_v2.code_context.code_index', return_value=indexed), \
                patch('ub_execute.workflow_v2.code_context.search_code', return_value=search) as search_code, \
                patch('ub_execute.workflow_v2.code_context._profile', return_value=(
                    type('Profile', (), {'sha256': 'a' * 64, 'max_result_count': 5, 'max_result_chars': 6000})(), None, 'configured')):
            prepared = prepare_workflow(value, str(self.root), 'A', str(self.state), safeguards_profile=guard_profile,
                                        profile_path=str(profile_path), parser_cache_dir=str(parser_path), paths=['src/two.ts'])
        self.assertEqual(prepared['status'], 'blocked')
        self.assertIsNone(prepared['proposal_ref'])
        self.assertIsNone(prepared['task_packet'])
        parser_blocker = next(item for item in prepared['blocking_needs'] if item['id'] == 'source_parser')
        self.assertIn('src/two.ts', parser_blocker['reason'])
        search_code.assert_not_called()

        partial_index = dict(indexed, parser_identities=['fixture-parser', 'fixture-ts-parser'],
                             files=[dict(item, parser_state='partial-unsupported-chunks')
                                    if item['path'] == 'src/two.ts' else item for item in files],
                             unsupported_chunks=[{'path': 'src/two.ts', 'start_line': 4, 'end_line': 9,
                                                  'status': 'unsupported-oversize-syntax-node'}])
        with patch('ub_execute.workflow_v2.code_context._tracked_inventory', return_value=tracked), \
                patch('ub_execute.workflow_v2.code_context.code_index', return_value=partial_index), \
                patch('ub_execute.workflow_v2.code_context.search_code', return_value=search), \
                patch('ub_execute.workflow_v2.code_context._profile', return_value=(
                    type('Profile', (), {'sha256': 'a' * 64, 'max_result_count': 5, 'max_result_chars': 6000})(), None, 'configured')):
            partial_prepared = prepare_workflow(value, str(self.root), 'A', str(self.state),
                                                safeguards_profile=guard_profile, profile_path=str(profile_path),
                                                parser_cache_dir=str(parser_path), paths=['src/two.ts'])
        self.assertEqual(partial_prepared['status'], 'ready')
        partial = next(item for item in partial_prepared['discovery_context']['parser_coverage']
                       if item['path'] == 'src/two.ts')
        self.assertEqual(partial['unsupported_spans'], [
            {'start_line': 4, 'end_line': 9, 'status': 'unsupported-oversize-syntax-node'}])

        base = self.workflow
        state_dir = _index_state_dir(self.root.resolve(), base['workflow_hash'], 'A')
        state_dir.mkdir(parents=True, exist_ok=True)
        generation = 'c' * 64
        parser_identities = ['fixture-python-parser', 'parser-unavailable']
        metadata = {'profile_sha256': 'a' * 64, 'parser_identities': parser_identities,
                    'embedding_snapshot_sha256': 'd' * 64, 'files': files, 'unsupported_chunks': []}
        connection = _database(state_dir / 'code-context.sqlite3')
        import json
        connection.execute('INSERT INTO generations VALUES(?,?)', (generation, json.dumps(metadata)))
        connection.execute('INSERT INTO active_generation VALUES(1,?)', (generation,))
        connection.commit()
        connection.close()
        receipt = {'semantic_state': 'unqualified', 'dense_used': True, 'profile_path': str(profile_path),
                   'profile_file_sha256': sha(profile_path.read_bytes()), 'profile_sha256': 'a' * 64,
                   'parser_cache_dir': str(parser_path), 'parser_identities': parser_identities,
                   'generation_sha256': generation, 'query_sha256': sha(_task_query(base, 'A').encode()),
                   'result_ids': ['python-hit'], 'scoped_paths': sorted(tracked), 'unindexed_paths': [],
                   'index_state_dir': str(state_dir)}
        forged = {'schema': ARTIFACT_SCHEMA, 'version': 1, 'base_workflow_hash': base['workflow_hash'],
                  'task_id': 'A', 'safeguards_profile': guard_profile, 'retrieval_receipt': receipt}
        raw = canonical_bytes(forged)
        digest = sha(raw)
        artifact_path = self.root / '.state/workflow-v2-defaults' / f'{digest}.json'
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        artifact_path.write_bytes(raw)
        artifact_path.chmod(0o600)
        ref = {'path': artifact_path.relative_to(self.root).as_posix(), 'sha256': digest}
        records = _read(self.state, base['workflow_hash'])
        head = records[-1]['record_hash']
        adoption_event = {'type': 'adopt_defaults', 'version': 1, 'base_workflow_hash': base['workflow_hash'],
                          'artifact_ref': ref, 'task_id': 'A', 'owner_agent_id': 'owner-1',
                          'candidate_hash': self.candidate, 'expected_head': head}
        with patch('ub_execute.workflow_v2.code_context._profile', return_value=(
                type('Profile', (), {'sha256': 'a' * 64})(), None, 'configured')), \
                patch('ub_execute.workflow_v2.code_context._parser_identity',
                      side_effect=lambda language, _: 'fixture-python-parser' if language == 'python' else 'parser-unavailable'):
            with self.assertRaisesRegex(Exception, 'valid local retrieval evidence'):
                record_transition(base, self.state, head, 'reject-unparsed-ts', adoption_event)

    def test_adopted_candidate_can_pass_all_gates_and_record_terra_through_base_api(self):
        from test_workflow_v2_proofs import add_proof_contract
        from ub_execute.workflow_v2.proofs import run_python_proof
        from ub_execute.workflow_v2.standards import check_standards
        value = add_proof_contract(fixture(self.root), self.root)
        profile = value['safeguards_profile']
        profile['standards_profiles'] = [{
            'language': 'python', 'task_ids': ['A'], 'paths': ['src/one.py', 'tests/test_one.py'],
            'rule_ids': ['PY.CAST', 'PY.ANY', 'PY.SUPPRESSION'],
            'checks': [{'id': 'core', 'role': 'unit'}], 'exceptions': [], 'sql_cases': [], 'proof_contract_ids': [],
        }]
        profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
        base = compile_workflow(value, self.root)
        state = self.root / '.state/adopted-terra.jsonl'
        candidate = candidate_fingerprint(base, self.root)
        ack = record_transition(base, state, None, 'initial-candidate',
                                {'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'owner-1'})

        receipt = {'semantic_state': 'unqualified', 'dense_used': True,
                   'query_sha256': sha(_task_query(base, 'A').encode())}
        artifact = {'schema': ARTIFACT_SCHEMA, 'version': 1, 'base_workflow_hash': base['workflow_hash'],
                    'task_id': 'A', 'safeguards_profile': profile, 'retrieval_receipt': receipt}
        raw = canonical_bytes(artifact)
        artifact_hash = sha(raw)
        artifact_path = self.root / '.state/workflow-v2-defaults' / f'{artifact_hash}.json'
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        artifact_path.write_bytes(raw)
        artifact_path.chmod(0o600)
        proposal_ref = {'path': artifact_path.relative_to(self.root).as_posix(), 'sha256': artifact_hash}

        def bind_review(kind, role, agent):
            event = {'type': kind, 'candidate_hash': candidate, 'agent_id': agent, 'passed': True,
                     'requested_model': 'gpt-6-luna' if kind == 'luna_review' else 'gpt-6.1-terra',
                     'reported_model': None, 'report_source': 'agent', 'cost': 'unknown',
                     'finding_ids': []}
            if kind == 'luna_review':
                event['role'] = role
            report_role = role or 'terra_adversarial'
            report = {'schema': 'workflow-v2-review-report', 'version': 1, 'candidate_hash': candidate,
                      'role': report_role, 'agent_id': agent, 'passed': True,
                      'requested_model': event['requested_model'], 'reported_model': None,
                      'report_source': 'agent', 'cost': 'unknown', 'finding_ids': []}
            reports = self.root / '.state/reports'
            reports.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = reports / f'{kind}-{role or "terra"}.json'
            report_bytes = canonical_bytes(report)
            path.write_bytes(report_bytes)
            path.chmod(0o600)
            event['report_ref'] = {'path': path.relative_to(self.root).as_posix(), 'sha256': sha(report_bytes)}
            return event

        with patch('ub_execute.workflow_v2.defaults._retrieval_receipt_current', return_value=True):
            adopted = adopt_workflow(value, str(self.root), 'A', str(state), proposal_ref=proposal_ref,
                                     expected_head=ack['head'], idempotency_key='adopt', owner_agent_id='owner-1')
            effective = effective_state_workflow(base, _read(state, base['workflow_hash']), self.root)
            repair = {'type': 'repair', 'owner_agent_id': 'owner-1', 'finding_ids': ['PROFILE-ADOPTED'],
                      'candidate_hash': candidate}
            ack = record_transition(base, state, adopted['head'], 'adoption-refresh-repair', repair)
            red = run_python_proof(effective, 'proof-double', 'red', self.root)
            self.assertEqual(red['status'], 'passed')
            ack = record_transition(base, state, ack['head'], 'proof-red',
                                    {'type': 'proof_evidence', 'evidence': red})

            (self.root / 'src/one.py').write_text('def double(value):\n    return value * 2\n', encoding='utf-8')
            candidate = candidate_fingerprint(effective, self.root)
            ack = record_transition(base, state, ack['head'], 'refreshed-candidate',
                                    {'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'owner-1'})
            check = run_check(effective, 'core', str(self.root), log_dir=self.root / 'logs')
            self.assertEqual(check['status'], 'passed')
            ack = record_transition(base, state, ack['head'], 'check', {'type': 'check', 'evidence': check})

            for phase in ('green', 'known-good', 'known-bad'):
                evidence = run_python_proof(effective, 'proof-double', phase, self.root)
                self.assertEqual(evidence['status'], 'passed', phase)
                ack = record_transition(base, state, ack['head'], f'proof-{phase}',
                                        {'type': 'proof_evidence', 'evidence': evidence})

            for role in base['input']['routing']['luna_review_roles']:
                event = bind_review('luna_review', role, 'luna-' + role)
                ack = record_transition(base, state, ack['head'], 'review-' + role, event)
            terra = bind_review('terra_review', None, 'terra-agent')
            with self.assertRaisesRegex(WorkflowError, 'safeguards'):
                record_transition(base, state, ack['head'], 'terra-before-standards', terra)

            report = check_standards(effective, 'A', str(self.root), [check], candidate_cycle=2)
            self.assertEqual(report['status'], 'passed', report['findings'])
            ack = record_transition(base, state, ack['head'], 'standards',
                                    {'type': 'standards_evidence', 'report': report})
            ack = record_transition(base, state, ack['head'], 'terra-after-gates', terra)
            status = workflow_status(base, state)
        self.assertTrue(status['required_gates']['proofs_pass'])
        self.assertTrue(status['required_gates']['standards_pass'])
        self.assertTrue(status['required_gates']['required_checks_pass'])
        self.assertTrue(status['required_gates']['five_luna_reviews_pass'])
        self.assertTrue(status['required_gates']['terra_review_pass'])
        self.assertTrue(status['required_gates']['retrieval_pass'])
        self.assertTrue(status['complete'])

    def test_adopted_failed_checks_use_synthesized_progress_recovery_before_next_candidate(self):
        from ub_execute.workflow_v2.defaults import effective_state_workflow
        from ub_execute.workflow_v2.progress import outcome_fingerprint
        from ub_execute.workflow_v2.state import (_adopted_progress_results, _check_progress_history,
                                                  _progress_history)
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
        records = _read(state, self.workflow['workflow_hash'])
        self.assertFalse(any(row['event'].get('type') == 'progress_outcome' for row in records))
        check_history = _check_progress_history(effective, records)
        synthesized = [event for event in check_history if event.get('type') == 'progress_outcome']
        self.assertEqual(len(synthesized), 2)
        legacy_history = _progress_history(effective, records, include_check_failures=False)
        self.assertFalse(any(event.get('type') == 'progress_outcome' for event in legacy_history))

        def manual_outcome(evidence_sha, *, runner='manual-runner', findings=None, strategy='manual-strategy',
                           environment='manual-env', inputs='manual-input'):
            outcome = {'input_fingerprint': inputs, 'candidate_hash': next_candidate, 'runner_id': runner,
                       'environment_fingerprint': environment, 'classification': 'tool', 'test_id': 'T1',
                       'finding_ids': findings or ['MANUAL-FINDING'],
                       'strategy_fingerprint': strategy, 'evidence_sha256': evidence_sha}
            return {'type': 'progress_outcome', 'candidate_hash': next_candidate, 'outcome': outcome}

        blocked_evidence = [row['event']['evidence'] for row in records if row['event'].get('type') == 'check']
        linked_hash = blocked_evidence[0]['evidence_hash']
        linked_copy = dict(synthesized[0]['outcome'], candidate_hash=next_candidate)
        duplicate_event = {'type': 'progress_outcome', 'candidate_hash': next_candidate, 'outcome': linked_copy}
        result = record_transition(self.workflow, state, result['head'], 'correct-linked-duplicate', duplicate_event)
        forged = manual_outcome(linked_hash, runner='forged-runner', findings=['INVENTED-FINDING'],
                                environment='invented-env', inputs='invented-contract')
        result = record_transition(self.workflow, state, result['head'], 'forged-linked-outcome', forged)
        for suffix in ('1', '2'):
            noise = manual_outcome(f'manual-evidence-{suffix}')
            result = record_transition(self.workflow, state, result['head'], f'manual-noise-{suffix}', noise)

        records = _read(state, self.workflow['workflow_hash'])
        combined_history = _progress_history(effective, records, include_check_failures=True)
        projected_outcomes = [event for event in combined_history if event.get('type') == 'progress_outcome']
        self.assertEqual(sum(event['outcome']['evidence_sha256'] == linked_hash for event in projected_outcomes), 1)
        self.assertFalse(any(event['outcome']['runner_id'] == 'forged-runner' for event in projected_outcomes))
        self.assertEqual(len([event for event in _check_progress_history(effective, records)
                              if event.get('type') == 'progress_outcome']), 2)
        results = _adopted_progress_results(effective, records, 2, self.root)
        self.assertFalse(results['combined']['clear'])
        self.assertFalse(results['check']['clear'])
        check_fingerprint = outcome_fingerprint(synthesized[-1]['outcome'])
        manual_fingerprint = outcome_fingerprint(projected_outcomes[-1]['outcome'])
        self.assertNotEqual(check_fingerprint, manual_fingerprint)
        with self.assertRaises(Exception):
            record_transition(self.workflow, state, result['head'], 'candidate-3',
                              {'type': 'candidate', 'candidate_hash': next_candidate, 'owner_agent_id': 'owner-1'})

        def make_recovery(fingerprint, source_outcome, agent_id, strategy_fingerprint, key):
            diagnosis = {'schema': 'workflow-v2-progress-diagnosis', 'version': 1,
                         'outcome_fingerprint': fingerprint, 'candidate_hash': next_candidate,
                         'agent_id': agent_id, 'role': 'intent_requirements', 'classification': 'tool',
                         'finding_ids': source_outcome['finding_ids'], 'decision': 'change_strategy'}
            path = self.root / '.state' / f'{key}-diagnosis.json'
            raw = canonical_bytes(diagnosis)
            path.write_bytes(raw)
            path.chmod(0o600)
            return {'type': 'progress_recovery', 'candidate_hash': next_candidate,
                    'outcome_fingerprint': fingerprint,
                    'diagnosis_ref': {'path': path.relative_to(self.root).as_posix(), 'sha256': sha(raw)},
                    'strategy_fingerprint': strategy_fingerprint, 'discriminating_test_id': 'T1'}

        check_strategy = digest_json({'strategy': 'use focused invariant check'})
        invalid_owner = make_recovery(check_fingerprint, synthesized[-1]['outcome'], 'owner-1',
                                      check_strategy, 'same-owner-recovery')
        with self.assertRaises(Exception):
            record_transition(self.workflow, state, result['head'], 'same-owner-recovery', invalid_owner)
        invalid_strategy = make_recovery(check_fingerprint, synthesized[-1]['outcome'], 'independent-reviewer',
                                         synthesized[-1]['outcome']['strategy_fingerprint'],
                                         'unchanged-strategy-recovery')
        with self.assertRaises(Exception):
            record_transition(self.workflow, state, result['head'], 'unchanged-strategy-recovery', invalid_strategy)

        check_recovery = make_recovery(check_fingerprint, synthesized[-1]['outcome'], 'independent-reviewer',
                                       check_strategy, 'check-recovery')
        result = record_transition(self.workflow, state, result['head'], 'check-recovery', check_recovery)
        with patch('ub_execute.workflow_v2.defaults._retrieval_receipt_current', return_value=True):
            status = workflow_status(self.workflow, state)
        self.assertFalse(status['required_gates']['progress_clear'])
        with self.assertRaises(Exception):
            record_transition(self.workflow, state, result['head'], 'candidate-before-manual-recovery',
                              {'type': 'candidate', 'candidate_hash': next_candidate, 'owner_agent_id': 'owner-1'})

        manual_strategy = digest_json({'strategy': 'replace manual search with targeted repro'})
        manual_recovery = make_recovery(manual_fingerprint, projected_outcomes[-1]['outcome'],
                                        'independent-reviewer', manual_strategy, 'manual-recovery')
        result = record_transition(self.workflow, state, result['head'], 'manual-recovery', manual_recovery)
        with patch('ub_execute.workflow_v2.defaults._retrieval_receipt_current', return_value=True):
            status = workflow_status(self.workflow, state)
        self.assertTrue(status['required_gates']['progress_clear'])
        refreshed = candidate_fingerprint(effective, self.root)
        result = record_transition(self.workflow, state, result['head'], 'candidate-after-recovery',
                                   {'type': 'candidate', 'candidate_hash': refreshed, 'owner_agent_id': 'owner-1'})
        self.assertEqual(_read(state, self.workflow['workflow_hash'])[-1]['event']['type'], 'candidate')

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
