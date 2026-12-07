"""Compatibility and transport checks for the default V2 entry points."""
import json
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract
from ub_execute.workflow_v2 import WorkflowError
from ub_execute.runtime import Runtime
from ub_execute.tools import call, catalog
from ub_execute.mcp import serve


class DefaultsTransportTests(unittest.TestCase):
    def setUp(self):
        self.runtime_directory = tempfile.TemporaryDirectory()
        self.runtime = Runtime(self.runtime_directory.name)

    def tearDown(self):
        self.runtime_directory.cleanup()

    def test_all_previous_tool_descriptors_remain_identical(self):
        expected = json.loads((Path(__file__).parent / 'fixtures/workflow_v2_pre_defaults_catalog.json').read_text())
        current = catalog()
        self.assertEqual(current[:len(expected)], expected)
        self.assertEqual([item['name'] for item in current[len(expected):]], [
            'workflow_v2_prepare', 'workflow_v2_adopt', 'workflow_v2_native_proof_run',
            'workflow_v2_package_compile','workflow_v2_parent_status','workflow_v2_parent_action',
            'workflow_v2_frozen_status', 'workflow_v2_read_source_span', 'workflow_v2_native_proof_bound',
            'workflow_v2_recovery_authorize', 'workflow_v2_run_check_streams',
            'task_cleanup_enable', 'task_cleanup_status', 'task_cleanup_sweep',
            'workflow_v2_context_prepare', 'workflow_v2_bounded_call', 'workflow_v2_artifact_read',
            'workflow_v2_usage_record', 'workflow_v2_usage_report',
            'workflow_v2_native_amendment_prepare', 'workflow_v2_native_amendment_adopt'])
        current[0]['inputSchema']['properties'].clear()
        self.assertEqual(catalog()[:len(expected)], expected)

    def test_prepare_defaults_do_not_silently_accept_missing_capabilities(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            value = fixture(root)
            runtime = Runtime(str(root / '.state/runtime'))
            state = root / '.state/journal.jsonl'
            with patch.dict(os.environ, {'SPEC_RELAY_V2_PROFILE_PATH': '', 'SPEC_RELAY_V2_PARSER_CACHE': ''}):
                result = call(runtime, 'workflow_v2_prepare', {
                    'workflow_input': value, 'repository_root': str(root),
                    'task_id': 'A', 'state_path': str(state)})
            self.assertEqual(result['status'], 'blocked')
            self.assertTrue(result['blocking_needs'])
            self.assertFalse(state.exists())
            self.assertNotIn('safeguards_profile', value)

    def test_new_tools_route_to_the_separate_implementations(self):
        runtime = self.runtime
        args = {'workflow_input': {}, 'repository_root': '/caller', 'task_id': 'A', 'state_path': '/caller/state'}
        with patch('ub_execute.workflow_v2.defaults.prepare_workflow', return_value={'sentinel': 'prepare'}) as prepare:
            self.assertEqual(call(runtime, 'workflow_v2_prepare', args), {'sentinel': 'prepare'})
            prepare.assert_called_once_with(**args)
        args.update(proposal_ref={'path': 'proposal.json', 'sha256': 'a' * 64}, expected_head=None,
                    idempotency_key='adopt-once', owner_agent_id='owner')
        with patch('ub_execute.workflow_v2.defaults.adopt_workflow', return_value={'sentinel': 'adopt'}) as adopt:
            self.assertEqual(call(runtime, 'workflow_v2_adopt', args), {'sentinel': 'adopt'})
            adopt.assert_called_once_with(**args)

    def test_source_span_tool_is_read_only_and_uses_exact_native_arguments(self):
        descriptor = next(item for item in catalog() if item['name'] == 'workflow_v2_read_source_span')
        self.assertTrue(descriptor['annotations']['readOnlyHint'])
        self.assertEqual(descriptor['inputSchema']['required'], [
            'root', 'path', 'start_line', 'end_line', 'expected_source_sha256'])
        args = {'root': '/repo', 'path': 'src/example.ts', 'start_line': 2, 'end_line': 3,
                'expected_source_sha256': 'a' * 64}
        receipt = {'schema': 'workflow-v2-source-span-receipt', 'discovery_only': True}
        with patch('ub_execute.workflow_v2.context_coverage.read_source_span', return_value=receipt) as reader:
            self.assertEqual(call(self.runtime, 'workflow_v2_read_source_span', args), receipt)
            reader.assert_called_once_with('/repo', 'src/example.ts', 2, 3, 'a' * 64)

    def test_cli_help_preserves_commands_and_exposes_default_adoption(self):
        project = Path(__file__).resolve().parents[1]
        result = subprocess.run([sys.executable, '-m', 'ub_execute.workflow_v2', '--help'], cwd=project,
                                env=dict(os.environ, PYTHONPATH=str(project / 'src'), PYTHONDONTWRITEBYTECODE='1'),
                                capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        for command in ['compile', 'status', 'transition', 'run-check', 'run-check-streams', 'proof-run', 'code-index',
                        'search-code', 'get-code-chunk', 'prepare', 'adopt', 'native-proof-run', 'source-span']:
            self.assertIn(command, result.stdout.decode())

    def test_source_span_cli_returns_digest_bound_receipt(self):
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            source = root / 'src' / 'sample.ts'
            source.parent.mkdir()
            content = 'const first = 1;\nconst second = 2;\n'
            source.write_text(content, encoding='utf-8')
            import hashlib
            result = subprocess.run([
                sys.executable, '-m', 'ub_execute.workflow_v2', 'source-span', '--root', str(root),
                '--path', 'src/sample.ts', '--start-line', '2', '--end-line', '2',
                '--expected-source-sha256', hashlib.sha256(content.encode()).hexdigest()],
                cwd=project, env=dict(os.environ, PYTHONPATH=str(project / 'src'), PYTHONDONTWRITEBYTECODE='1'),
                capture_output=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            receipt = json.loads(result.stdout)
            self.assertEqual(receipt['path'], 'src/sample.ts')
            self.assertEqual(receipt['text'], 'const second = 2;\n')
            self.assertTrue(receipt['discovery_only'])

    def test_explicit_v2_server_guides_defaults_without_changing_legacy_initialization(self):
        request = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
                              'params': {'protocolVersion': '2025-11-25'}}) + '\n'
        legacy, enhanced = io.StringIO(), io.StringIO()
        serve(self.runtime, io.StringIO(request), legacy)
        serve(self.runtime, io.StringIO(request), enhanced, workflow_v2_defaults=True)
        old = json.loads(legacy.getvalue())['result']
        new = json.loads(enhanced.getvalue())['result']
        self.assertEqual(old['serverInfo']['name'], 'ub-execute')
        self.assertEqual(new['serverInfo']['name'], 'spec-relay-v2')
        self.assertIn('workflow_v2_prepare', new['instructions'])
        self.assertIn('workflow_v2_adopt', new['instructions'])
        self.assertNotIn('workflow_v2_prepare', old['instructions'])

    def test_prepare_cannot_publish_a_proposal_through_an_external_directory_symlink(self):
        from ub_execute.workflow_v2.defaults import prepare_workflow
        with tempfile.TemporaryDirectory() as caller, tempfile.TemporaryDirectory() as external:
            root = Path(caller).resolve()
            value = add_proof_contract(fixture(root), root)
            profile = value.pop('safeguards_profile')
            profile['standards_profiles'] = [{
                'language': 'python', 'task_ids': ['A'], 'paths': ['src/one.py', 'tests/test_one.py'],
                'rule_ids': ['PY.CAST', 'PY.ANY', 'PY.SUPPRESSION'],
                'checks': [{'id': 'core', 'role': 'unit'}], 'exceptions': [], 'sql_cases': [], 'proof_contract_ids': [],
            }]
            from ub_execute.workflow_v2.contracts import digest_json
            profile['profile_revision'] = digest_json({key: item for key, item in profile.items() if key != 'profile_revision'})
            (root / '.state/workflow-v2-defaults').symlink_to(external, target_is_directory=True)
            config = root / '.state/model-profile.json'
            config.write_text('{}')
            parser_cache = root / '.state/parsers'
            parser_cache.mkdir()
            index = {'semantic_state': 'unqualified', 'profile_sha256': 'profile',
                     'generation_sha256': 'b' * 64, 'parser_identities': [],
                     'files': [{'path': 'src/one.py', 'source_sha256': 'a' * 64, 'language': 'python',
                                'parser_state': 'parsed'}], 'unsupported_chunks': []}
            search = {'semantic_state': 'unqualified', 'dense_used': True,
                      'hits': [{'chunk_id': 'chunk', 'text': 'def double(value): return value + 1'}]}
            with patch('ub_execute.workflow_v2.code_context._tracked_paths', return_value=({'src/one.py'}, [])), \
                    patch('ub_execute.workflow_v2.code_context.code_index', return_value=index), \
                    patch('ub_execute.workflow_v2.code_context.search_code', return_value=search), \
                    patch('ub_execute.workflow_v2.code_context._profile', return_value=(
                        SimpleNamespace(sha256='profile', max_result_count=5, max_result_chars=6000), None, 'configured')):
                with self.assertRaises(WorkflowError):
                    prepare_workflow(value, str(root), 'A', str(root / '.state/run.jsonl'),
                                     safeguards_profile=profile, profile_path=str(config), parser_cache_dir=str(parser_cache))
            self.assertEqual(list(Path(external).iterdir()), [])


if __name__ == '__main__':
    unittest.main()
