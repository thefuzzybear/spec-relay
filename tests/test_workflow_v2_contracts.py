import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from ub_execute.workflow_v2 import WorkflowError, compile_workflow
from ub_execute.workflow_v2.contracts import canonical_bytes, strict_loads


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fixture(root):
    files = {
        '.specs/spec.md': b'approved specification\n',
        'context.md': b'mandatory context\n',
        'src/one.py': b'print(1)\n',
        'tests/test_one.py': b'assert True\n',
    }
    for name, body in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    sha = lambda name: digest(files[name])
    approval = {'schema': 'delegation-plan-review', 'version': 1, 'decision': 'approved', 'reviewed_artifacts': {'spec': {'path': '.specs/spec.md', 'sha256': sha('.specs/spec.md')}}}
    approval_bytes = json.dumps(approval, sort_keys=True, separators=(',', ':')).encode()
    approval_path = root / '.state/approval.json'
    approval_path.parent.mkdir(parents=True, exist_ok=True)
    approval_path.write_bytes(approval_bytes)
    return {
        'schema': 'spec-relay-workflow-v2-input', 'version': 2, 'workflow_id': 'demo',
        'repository': {'root': str(root.resolve()), 'base_revision': 'abc123'},
        'spec': {'path': '.specs/spec.md', 'sha256': sha('.specs/spec.md'), 'approval_ref': 'sha256:' + digest(approval_bytes)},
        'context': [{'id': 'ctx', 'path': 'context.md', 'sha256': sha('context.md'), 'required': True}],
        'requirements': [{'id': 'R1', 'statement': 'Do the work.', 'test_ids': ['T1'], 'task_ids': ['A']}],
        'tests': [{'id': 'T1', 'path': 'tests/test_one.py', 'behavior': 'Check it.', 'requirement_ids': ['R1']}],
        'tasks': [{'id': 'A', 'description': 'Implement it.', 'requirement_ids': ['R1'], 'test_ids': ['T1'], 'depends_on': [], 'scope': ['src/one.py', 'tests/test_one.py'], 'retry_limit': 3, 'resource_ceiling': {'parallel_implementation_owners': 1, 'review_roles': 6, 'max_command_timeout_seconds': 300}}],
        'routing': {'context_curator': 'gpt-6-luna', 'implementation_owner': 'gpt-6-luna',
            'luna_review_model': 'gpt-6-luna', 'luna_review_roles': ['intent_requirements', 'components_workflows', 'data_evidence', 'security_governance', 'implementation_resilience'],
            'terra_adversarial_model': 'gpt-6.1-terra', 'terra_after': ['required_checks_pass', 'five_luna_reviews_pass']},
        'checks': [{'id': 'core', 'kind': 'unittest', 'argv': ['python3', '-m', 'unittest', 'test_one'], 'cwd': '.',
            'environment': {'PYTHONPATH': 'tests'}, 'prerequisites': ['Python 3'], 'inputs': ['src/one.py', 'tests/test_one.py'],
            'report': {'format': 'unittest-text', 'minimum_tests': 1}, 'timeout_seconds': 30, 'runner': 'unittest'}],
        'walkthrough': {'required': False, 'reason': 'No UI.'},
        'constraints': ['Use stdlib only.'],
        'canonicalization': {'profile': 'workflow-v2-canonical-json-v1', 'encoding': 'UTF-8', 'object_keys': 'sorted-unicode',
            'whitespace': 'none', 'unicode': 'unescaped', 'reject': ['duplicate-keys', 'floats', 'non-finite-numbers', 'non-json-values'], 'digest': 'sha256'}
    }


class WorkflowContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.value = fixture(self.root)

    def tearDown(self):
        self.temp.cleanup()

    def test_compiles_minimal_valid_input_and_binds_context(self):
        result = compile_workflow(self.value, self.root)
        self.assertEqual(result['workflow_id'], 'demo')
        self.assertEqual(result['context_contents'][0]['content'], 'mandatory context\n')
        self.assertEqual(len(result['workflow_hash']), 64)

    def test_rejects_wrong_repository_root(self):
        with self.assertRaises(WorkflowError):
            compile_workflow(self.value, self.root / 'wrong')

    def test_rejects_unknown_key_and_schema_version(self):
        value = dict(self.value, surprise=True)
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)
        value = dict(self.value, version=99)
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)

    def test_rejects_nonreciprocal_links(self):
        value = fixture(self.root)
        value['requirements'].append({'id': 'R2', 'statement': 'Other.', 'test_ids': ['T1'], 'task_ids': ['A']})
        value['tests'][0]['requirement_ids'] = ['R2']
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)
    def test_rejects_malformed_check_types_and_escaping_context_symlink(self):
        value = fixture(self.root)
        value['checks'][0]['kind'] = []
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)
        value = fixture(self.root)
        value['checks'][0]['argv'] = ['python3\x00']
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)
        outside = self.root.parent / 'outside-context.md'
        outside.write_text('outside')
        link = self.root / 'context-link.md'
        link.symlink_to(outside)
        value = fixture(self.root)
        value['context'][0]['path'] = 'context-link.md'
        value['context'][0]['sha256'] = digest(b'outside')
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)

    def test_rejects_broken_links_and_duplicate_ids(self):
        value = fixture(self.root)
        value['requirements'][0]['test_ids'] = ['missing']
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)
        value = fixture(self.root)
        value['tests'].append(dict(value['tests'][0]))
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)

    def test_rejects_bad_scope_and_dependency_cycle(self):
        value = fixture(self.root)
        value['tasks'][0]['scope'] = ['../secret']
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)
        value = fixture(self.root)
        value['tasks'][0]['depends_on'] = ['A']
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)

    def test_rejects_duplicate_file_ownership_missing_context_and_pending_approval(self):
        value = fixture(self.root)
        value['tasks'].append({'id': 'B', 'description': 'Other.', 'requirement_ids': ['R1'], 'test_ids': ['T1'], 'depends_on': [], 'scope': ['src/one.py']})
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)
        value = fixture(self.root)
        value['context'][0]['sha256'] = '0' * 64
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)
        value = fixture(self.root)
        value['spec']['approval_ref'] = 'pending-independent-spec-review'
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)

    def test_rejects_credential_args_and_unsafe_check_ids(self):
        for argv in (['python3', '--api-key=example-secret'], ['python3', '--password', 'example-secret']):
            value = fixture(self.root)
            value['checks'][0]['argv'] = argv
            with self.assertRaises(WorkflowError):
                compile_workflow(value, self.root)
        value = fixture(self.root)
        value['checks'][0]['id'] = '../../escape'
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)

    def test_rejects_common_credential_environment_names(self):
        names = ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'PRIVATE_KEY',
                 'SESSION_KEY', 'ACCESS_TOKEN', 'CLIENT_SECRET', 'GITHUB_TOKEN', 'GOOGLE_APPLICATION_CREDENTIALS')
        for name in names:
            with self.subTest(name=name):
                value = fixture(self.root)
                value['checks'][0]['environment'][name] = 'dummy-credential-value'
                with self.assertRaises(WorkflowError):
                    compile_workflow(value, self.root)

    def test_schema_primitive_type_matrix_raises_workflow_error(self):
        mutations = [
            (('schema',), None), (('version',), 2.0), (('workflow_id',), []),
            (('repository',), None), (('repository', 'root'), None), (('repository', 'base_revision'), 7),
            (('spec',), []), (('spec', 'path'), None), (('spec', 'sha256'), 3), (('spec', 'approval_ref'), {}),
            (('context',), {}), (('context', 0, 'id'), 9), (('context', 0, 'path'), None),
            (('context', 0, 'sha256'), False), (('context', 0, 'required'), 1),
            (('requirements',), None), (('requirements', 0, 'statement'), []),
            (('requirements', 0, 'test_ids'), None), (('requirements', 0, 'task_ids'), {}),
            (('tests',), {}), (('tests', 0, 'path'), None), (('tests', 0, 'behavior'), 1),
            (('tests', 0, 'requirement_ids'), None), (('tasks',), None),
            (('tasks', 0, 'description'), {}), (('tasks', 0, 'requirement_ids'), None),
            (('tasks', 0, 'test_ids'), {}), (('tasks', 0, 'depends_on'), None),
            (('tasks', 0, 'scope'), None), (('tasks', 0, 'retry_limit'), True),
            (('tasks', 0, 'resource_ceiling'), None),
            (('routing',), None), (('routing', 'context_curator'), []),
            (('routing', 'luna_review_roles'), None), (('routing', 'terra_after'), {}),
            (('checks',), None), (('checks', 0, 'id'), None), (('checks', 0, 'kind'), []),
            (('checks', 0, 'runner'), None), (('checks', 0, 'argv'), {}),
            (('checks', 0, 'cwd'), None), (('checks', 0, 'environment'), []),
            (('checks', 0, 'prerequisites'), None), (('checks', 0, 'inputs'), {}),
            (('checks', 0, 'report'), None), (('checks', 0, 'timeout_seconds'), '30'),
            (('checks', 0, 'report', 'minimum_tests'), True),
            (('walkthrough',), None), (('walkthrough', 'required'), 'false'),
            (('walkthrough', 'reason'), None), (('constraints',), 'stdlib'),
            (('canonicalization',), None),
        ]
        for path, replacement in mutations:
            with self.subTest(path=path, replacement_type=type(replacement).__name__):
                value = fixture(self.root)
                target = value
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = replacement
                with self.assertRaises(WorkflowError):
                    compile_workflow(value, self.root)

    def test_bad_repository_root_and_cli_input_return_workflow_error(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from ub_execute.workflow_v2.__main__ import main
        value = fixture(self.root)
        value['repository']['root'] = None
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)
        source = self.root / 'malformed.json'
        source.write_bytes(canonical_bytes(value))
        error = StringIO()
        with redirect_stderr(error):
            result = main(['compile', '--input', str(source), '--repo-root', str(self.root)])
        self.assertEqual(result, 2)
        self.assertNotIn('Traceback', error.getvalue())

    def test_non_object_approval_frame_is_a_workflow_error(self):
        value = fixture(self.root)
        raw = b'null'
        approval = self.root / '.state/approval.json'
        approval.write_bytes(raw)
        value['spec']['approval_ref'] = 'sha256:' + digest(raw)
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)
        value = fixture(self.root)
        raw = b'{"decision":"approved","reviewed_artifacts":{"spec":{"path":".specs/spec.md","sha256":"' + digest(b'approved specification\n').encode() + b'"},"schema":"delegation-plan-review","version":true}'
        approval.write_bytes(raw)
        value['spec']['approval_ref'] = 'sha256:' + digest(raw)
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)

    def test_rejects_nul_in_every_repository_path_field(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from ub_execute.workflow_v2.__main__ import main
        fields = [
            (('spec', 'path'), '.specs/spec.md\x00'),
            (('context', 0, 'path'), 'context.md\x00'),
            (('tests', 0, 'path'), 'tests/test_one.py\x00'),
            (('tasks', 0, 'scope', 0), 'src/one.py\x00'),
            (('checks', 0, 'inputs', 0), 'src/one.py\x00'),
            (('checks', 0, 'cwd'), 'src\x00'),
        ]
        for path, replacement in fields:
            with self.subTest(path=path):
                value = fixture(self.root)
                target = value
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = replacement
                with self.assertRaises(WorkflowError):
                    compile_workflow(value, self.root)
        error = StringIO()
        with redirect_stderr(error):
            result = main(['compile', '--input', str(self.root / 'bad\x00.json'), '--repo-root', str(self.root)])
        self.assertEqual(result, 2)
        self.assertNotIn('Traceback', error.getvalue())

    def test_approval_schema_list_and_object_return_cli_error(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from ub_execute.workflow_v2.__main__ import main
        for schema in ([], {}):
            with self.subTest(schema_type=type(schema).__name__):
                value = fixture(self.root)
                approval = {'schema': schema, 'version': 1, 'decision': 'approved',
                            'reviewed_artifacts': {'spec': {'path': '.specs/spec.md', 'sha256': value['spec']['sha256']}}}
                raw = canonical_bytes(approval)
                (self.root / '.state/approval.json').write_bytes(raw)
                value['spec']['approval_ref'] = 'sha256:' + digest(raw)
                with self.assertRaises(WorkflowError):
                    compile_workflow(value, self.root)
                source = self.root / 'malformed-approval.json'
                source.write_bytes(canonical_bytes(value))
                error = StringIO()
                with redirect_stderr(error):
                    result = main(['compile', '--input', str(source), '--repo-root', str(self.root)])
                self.assertEqual(result, 2)
                self.assertNotIn('Traceback', error.getvalue())

    def test_preserves_nonsecret_key_environment_values(self):
        value = fixture(self.root)
        value['checks'][0]['environment']['CACHE_KEY'] = 'worker-cache-key'
        result = compile_workflow(value, self.root)
        self.assertEqual(result['input']['checks'][0]['environment']['CACHE_KEY'], 'worker-cache-key')
        from ub_execute.workflow_v2 import build_task_packet, candidate_fingerprint
        packet = build_task_packet(result, 'A', candidate_fingerprint(result, self.root))
        self.assertEqual(packet['checks'][0]['environment']['CACHE_KEY'], 'worker-cache-key')

    def test_public_packet_revalidates_self_hashed_compiled_input(self):
        from copy import deepcopy
        from ub_execute.workflow_v2 import build_task_packet, digest_json
        compiled = compile_workflow(self.value, self.root)
        forged = deepcopy(compiled)
        forged['input']['tasks'][0]['retry_limit'] = 99
        forged['workflow_hash'] = digest_json(forged['input'])
        with self.assertRaises(WorkflowError):
            build_task_packet(forged, 'A', '0' * 64)

    def test_rejects_shell_command_and_missing_prerequisite(self):
        value = fixture(self.root)
        value['checks'][0]['argv'] = 'python -m unittest'
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)
        value = fixture(self.root)
        value['checks'][0]['prerequisites'] = []
        with self.assertRaises(WorkflowError):
            compile_workflow(value, self.root)

    def test_canonical_json_rejects_duplicate_keys_float_and_non_json_values(self):
        for raw in ['{"a":1,"a":2}', '{"a":1.5}', '{"a":NaN}']:
            with self.assertRaises(WorkflowError):
                strict_loads(raw)
        with self.assertRaises(WorkflowError):
            canonical_bytes({'a': object()})
        self.assertEqual(canonical_bytes({'z': 'é', 'a': 1}), '{"a":1,"z":"é"}'.encode())


if __name__ == '__main__':
    unittest.main()
