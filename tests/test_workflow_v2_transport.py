"""Exercise the new context handoff through the actual stdio MCP server."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract
from ub_execute.workflow_v2 import (WorkflowError, candidate_fingerprint, canonical_bytes, check_standards,
                                    compile_workflow, record_transition, run_check,
                                    run_python_proof, workflow_status)
from ub_execute.workflow_v2.contracts import digest_json, sha256


class WorkflowTransportTests(unittest.TestCase):
    def test_sql_fixture_source_changes_invalidate_the_candidate(self):
        with tempfile.TemporaryDirectory(prefix='relay-sql-freshness-') as temporary:
            root = Path(temporary)
            value = add_proof_contract(fixture(root), root)
            files = {'visible.sql': 'SELECT tenant FROM rows WHERE tenant = ?;',
                     'schema.sql': 'CREATE TABLE rows(tenant INTEGER);',
                     'data.sql': 'INSERT INTO rows VALUES (1);'}
            for name, text in files.items():
                (root / name).write_text(text)
            value['tasks'][0]['scope'].append('visible.sql')
            value['checks'][0]['inputs'].append('visible.sql')
            profile = value['safeguards_profile']
            profile['standards_profiles'] = [{
                'language': 'sql', 'task_ids': ['A'], 'paths': ['visible.sql'],
                'rule_ids': ['SQL.BOUND-PARAMS', 'SQL.AUTHZ-POSITIVE', 'SQL.AUTHZ-NEGATIVE',
                             'SQL.QUERY-COUNT', 'SQL.BOUNDS', 'SQL.PLAN'],
                'checks': [{'id': 'core', 'role': role} for role in
                           ('authorization_positive', 'authorization_negative', 'query_count', 'bounds', 'plan')],
                'exceptions': [], 'proof_contract_ids': ['proof-double'],
                'sql_cases': [{'id': 'tenant', 'query_path': 'visible.sql', 'schema_path': 'schema.sql',
                               'data_path': 'data.sql', 'params_positive': [1], 'expected_positive': [[1]],
                               'params_negative': [2], 'expected_negative': [], 'max_rows': 1,
                               'max_fixture_rows': 2, 'require_plan': True}],
            }]
            profile['profile_revision'] = digest_json({key: item for key, item in profile.items()
                                                       if key != 'profile_revision'})
            workflow = compile_workflow(value, root)
            before = candidate_fingerprint(workflow, root)
            (root / 'data.sql').write_text('INSERT INTO rows VALUES (2);')
            self.assertNotEqual(candidate_fingerprint(workflow, root), before)

    def test_new_command_report_format_requires_the_opt_in_profile(self):
        with tempfile.TemporaryDirectory(prefix='relay-legacy-validation-') as temporary:
            root = Path(temporary)
            value = fixture(root)
            check = value['checks'][0]
            check.update(kind='command', runner='command', argv=['python3', '--version'])
            check['report'] = {'format': 'exit-zero', 'minimum_tests': 0}
            with self.assertRaisesRegex(WorkflowError, '^Unsupported report format for check kind$'):
                compile_workflow(value, root)

    def test_guarded_flow_completes_with_test_review_artifacts_then_source_drift_blocks(self):
        # Review identities here are unit-test fixtures, not live agent attestations.
        with tempfile.TemporaryDirectory(prefix='relay-guarded-flow-') as temporary:
            root = Path(temporary)
            value = add_proof_contract(fixture(root), root)
            profile = value['safeguards_profile']
            profile['standards_profiles'] = [{
                'language': 'python', 'task_ids': ['A'], 'paths': ['src/one.py', 'tests/test_one.py'],
                'rule_ids': ['PY.CAST', 'PY.ANY', 'PY.SUPPRESSION'],
                'checks': [{'id': 'core', 'role': 'unit'}], 'exceptions': [],
                'sql_cases': [], 'proof_contract_ids': [],
            }]
            profile['profile_revision'] = digest_json({key: item for key, item in profile.items()
                                                       if key != 'profile_revision'})
            workflow = compile_workflow(value, root)
            state = root / 'journal.jsonl'
            head = None

            def record(key, event):
                nonlocal head
                head = record_transition(workflow, state, head, key, event)['head']

            record('red-candidate', {'type': 'candidate', 'candidate_hash': candidate_fingerprint(workflow, root),
                                     'owner_agent_id': 'test-owner'})
            record('red-proof', {'type': 'proof_evidence',
                                 'evidence': run_python_proof(workflow, 'proof-double', 'red', root)})
            record('repair-red', {'type': 'repair', 'owner_agent_id': 'test-owner',
                                  'finding_ids': ['double-result-is-incorrect'],
                                  'candidate_hash': candidate_fingerprint(workflow, root)})
            (root / 'src/one.py').write_text('def double(value):\n    return value * 2\n')
            self.assertEqual(compile_workflow(value, root)['workflow_hash'], workflow['workflow_hash'])
            candidate = candidate_fingerprint(workflow, root)
            record('green-candidate', {'type': 'candidate', 'candidate_hash': candidate,
                                       'owner_agent_id': 'test-owner'})
            for phase in ('green', 'known-good', 'known-bad'):
                record(phase, {'type': 'proof_evidence',
                               'evidence': run_python_proof(workflow, 'proof-double', phase, root)})
            check = run_check(workflow, 'core', root)
            record('unit-check', {'type': 'check', 'evidence': check})
            report = check_standards(workflow, 'A', root, [check], candidate_cycle=2)
            self.assertEqual(report['status'], 'passed', report)
            record('standards', {'type': 'standards_evidence', 'report': report})
            status = workflow_status(workflow, state)
            for gate in ('proofs_pass', 'standards_pass', 'progress_clear', 'required_checks_pass'):
                self.assertTrue(status['required_gates'][gate], status['blockers'])
            self.assertFalse(status['complete'])
            reviews = [(role, 'luna_review', workflow['input']['routing']['luna_review_model'])
                       for role in workflow['input']['routing']['luna_review_roles']]
            reviews.append(('terra_adversarial', 'terra_review',
                            workflow['input']['routing']['terra_adversarial_model']))
            for role, kind, model in reviews:
                event = {'type': kind, 'candidate_hash': candidate, 'agent_id': 'test-' + role,
                         'passed': True, 'requested_model': model, 'reported_model': None,
                         'report_source': 'agent', 'cost': 'unknown', 'finding_ids': []}
                if kind == 'luna_review':
                    event['role'] = role
                artifact = {'schema': 'workflow-v2-review-report', 'version': 1, 'role': role,
                            **{key: item for key, item in event.items() if key not in {'type', 'role'}}}
                artifact_path = root / (role + '.json')
                raw = canonical_bytes(artifact)
                artifact_path.write_bytes(raw)
                artifact_path.chmod(0o600)
                event['report_ref'] = {'path': artifact_path.name, 'sha256': sha256(raw)}
                record(role, event)
            self.assertTrue(workflow_status(workflow, state)['complete'])
            before = state.read_bytes()
            (root / 'src/one.py').write_text('def double(value):\n    return value + 1\n')
            self.assertFalse(workflow_status(workflow, state)['complete'])
            self.assertEqual(state.read_bytes(), before)

    def test_real_server_returns_guarded_task_and_preserves_existing_catalog(self):
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix='relay-transport-') as temporary:
            root = Path(temporary)
            value = add_proof_contract(fixture(root), root)
            requests = [
                {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
                 'params': {'protocolVersion': '2025-11-25'}},
                {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
                {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'},
                {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call',
                 'params': {'name': 'workflow_v2_context', 'arguments': {
                     'workflow_input': value, 'repository_root': str(root), 'task_id': 'A',
                     'state_path': str(root / 'journal.jsonl'),
                 }}},
                {'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call',
                 'params': {'name': 'workflow_v2_progress_check',
                            'arguments': {'candidate_cycles': 'invalid'}}},
            ]
            environment = dict(os.environ, PYTHONDONTWRITEBYTECODE='1',
                               PYTHONPATH=str(project / 'src') + os.pathsep + str(project / 'tests'))
            process = subprocess.run(
                [sys.executable, '-m', 'ub_execute', '--state', str(root / 'mcp-state'), 'serve'],
                cwd=project, env=environment, input=''.join(json.dumps(item) + '\n' for item in requests),
                text=True, capture_output=True, timeout=30, check=False,
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            replies = {item['id']: item for item in map(json.loads, process.stdout.splitlines())}
            self.assertEqual(set(replies), {1, 2, 3, 4})
            self.assertEqual(replies[1]['result']['protocolVersion'], '2025-11-25')
            legacy = json.loads((project / 'tests/fixtures/workflow_v2_legacy_catalog.json').read_text())
            tools = replies[2]['result']['tools']
            self.assertEqual(tools[:len(legacy)], legacy)
            self.assertIn('workflow_v2_context', {item['name'] for item in tools[len(legacy):]})
            result = replies[3]['result']
            self.assertFalse(result.get('isError'), result)
            context = json.loads(result['content'][0]['text'])
            self.assertEqual(context['task_packet']['task']['id'], 'A')
            self.assertIn('proofs_pass', context['status']['required_gates'])
            self.assertFalse(context['status']['complete'])
            self.assertTrue(context['status']['blockers'])
            self.assertTrue(replies[4]['result']['isError'])
            self.assertFalse((root / 'journal.jsonl').exists())


if __name__ == '__main__':
    unittest.main()
