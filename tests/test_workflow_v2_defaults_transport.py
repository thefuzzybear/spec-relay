"""Compatibility and transport checks for the default V2 entry points."""
import json
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_workflow_v2_contracts import fixture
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
            'workflow_v2_prepare', 'workflow_v2_adopt', 'workflow_v2_native_proof_run'])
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

    def test_cli_help_preserves_commands_and_exposes_default_adoption(self):
        project = Path(__file__).resolve().parents[1]
        result = subprocess.run([sys.executable, '-m', 'ub_execute.workflow_v2', '--help'], cwd=project,
                                env=dict(os.environ, PYTHONPATH=str(project / 'src'), PYTHONDONTWRITEBYTECODE='1'),
                                capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        for command in ['compile', 'status', 'transition', 'run-check', 'proof-run', 'code-index',
                        'search-code', 'get-code-chunk', 'prepare', 'adopt', 'native-proof-run']:
            self.assertIn(command, result.stdout.decode())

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


if __name__ == '__main__':
    unittest.main()
