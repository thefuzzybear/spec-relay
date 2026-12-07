"""Exercise a complete adopted child through an immutable source view."""
from dataclasses import asdict
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_workflow_v2_contracts import fixture
from test_workflow_v2_proofs import add_proof_contract
from ub_execute.workflow_v2 import (
    candidate_fingerprint, compile_workflow, record_transition, run_check,
    run_python_proof, workflow_status,
)
from ub_execute.workflow_v2.contracts import canonical_bytes, digest_json, sha256, WorkflowError
from ub_execute.workflow_v2.defaults import (
    adopt_workflow, effective_state_workflow, prepare_workflow,
)
from ub_execute.workflow_v2.frozen_workflow import bind_frozen_workflow, frozen_status
from ub_execute.workflow_v2.parent_status_verifier import FrozenV2StatusVerifier
from ub_execute.workflow_v2.snapshot_execution import capture_snapshot
from ub_execute.workflow_v2.state import _read


def _sha(value):
    return hashlib.sha256(value).hexdigest()


class SyntheticEmbeddingTransport:
    """Return fixture vectors. This is not a model or model qualification."""
    def __init__(self, profile):
        self.profile = profile

    def embed_batch(self, texts, *, prefix, max_tokens, timeout_ms, cancellation):
        vector = [0.0] * self.profile.dimension
        vector[0] = 1.0
        return [vector[:] for _ in texts]


class FrozenAdoptionIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve() / 'repo'
        self.root.mkdir()
        value = add_proof_contract(fixture(self.root), self.root)
        self.profile = value['safeguards_profile']
        self.profile['standards_profiles'] = [{
            'language': 'python', 'task_ids': ['A'], 'paths': ['src/one.py', 'tests/test_one.py'],
            'rule_ids': ['PY.CAST', 'PY.ANY', 'PY.SUPPRESSION'],
            'checks': [{'id': 'core', 'role': 'unit'}], 'exceptions': [], 'sql_cases': [],
            'proof_contract_ids': [],
        }]
        self.profile['profile_revision'] = digest_json(
            {key: item for key, item in self.profile.items() if key != 'profile_revision'})
        value['walkthrough'] = {'required': True, 'reason': 'The fixture requires an explicit acceptance walkthrough.'}
        self.value = value
        self.workflow = compile_workflow(value, self.root)
        self.state = self.root / '.state/original-child.jsonl'
        self.git('init', '-q')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'user.name', 'fixture')
        self.git('add', '.specs/spec.md', 'context.md', 'src', 'tests', 'proof-fixture.json', 'proof-oracle.json')
        self.git('-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null',
                 'commit', '-qm', 'Initial synthetic child source')

        self.profile_path = self.root / '.state/retrieval-profile.json'
        self.parser_cache = self.root / '.state/parser-cache'

    def _configure_synthetic_embedding(self):
        # The optional RFC8785 package is absent from this base test runtime.
        # This test-only shim supports the ASCII/integer profile fixture only.
        import sys
        import types
        rfc8785 = types.ModuleType('rfc8785')
        rfc8785.dumps = lambda value: json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False,
        ).encode('utf-8')
        sys.modules['rfc8785'] = rfc8785
        from ub_execute.context_bundle.local_engine_authority import MODEL_ID
        from ub_execute.context_bundle.retrieval import RetrievalProfileV1
        self.embedding_profile = RetrievalProfileV1(
            profile_id='unit-synthetic-gemma-profile', model_id=MODEL_ID,
            checkpoint_sha256='a' * 64, tokenizer_sha256='b' * 64,
            inference_sha256='c' * 64, normalization_id='l2_unit_v1',
            dimension=768, document_prefix='fixture-document: ',
            code_query_prefix='fixture-code-query: ', document_query_prefix='fixture-query: ',
            chunking_policy_sha256='d' * 64,
        )
        self.embedding_client = SyntheticEmbeddingTransport(self.embedding_profile)
        self.profile_path.parent.mkdir(parents=True, exist_ok=True)
        self.profile_path.write_text(json.dumps({
            'profile': asdict(self.embedding_profile),
            'user_managed_mlx': {'wire_model_id': 'unit-synthetic-transport'},
        }, sort_keys=True))
        self.parser_cache.mkdir(parents=True)

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args],
                                       text=True, stderr=subprocess.PIPE)

    def _prepare(self):
        import ub_execute.workflow_v2.code_context as code_context
        with patch.object(code_context, '_profile',
                          return_value=(self.embedding_profile, self.embedding_client, 'unit-synthetic-transport')):
            return prepare_workflow(
                self.value, str(self.root), 'A', str(self.state),
                safeguards_profile=self.profile, profile_path=str(self.profile_path),
                parser_cache_dir=str(self.parser_cache),
            )

    def _record_review(self, base, candidate, head, kind, role, agent):
        is_luna = kind == 'luna_review'
        event = {
            'type': kind, 'candidate_hash': candidate, 'agent_id': agent, 'passed': True,
            'requested_model': (base['input']['routing']['luna_review_model'] if is_luna
                                else base['input']['routing']['terra_adversarial_model']),
            'reported_model': None, 'report_source': 'host', 'cost': 'unknown', 'finding_ids': [],
        }
        report_role = role if is_luna else 'terra_adversarial'
        if is_luna:
            event['role'] = role
        report = {
            'schema': 'workflow-v2-review-report', 'version': 1, 'candidate_hash': candidate,
            'role': report_role, 'agent_id': agent, 'passed': True,
            'requested_model': event['requested_model'], 'reported_model': None,
            'report_source': 'host', 'cost': 'unknown', 'finding_ids': [],
        }
        path = self.root / '.state/reports' / f'{report_role}.json'
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        raw = canonical_bytes(report)
        path.write_bytes(raw)
        path.chmod(0o600)
        event['report_ref'] = {'path': path.relative_to(self.root).as_posix(), 'sha256': sha256(raw)}
        return record_transition(base, self.state, head, f'review-{report_role}', event)['head']

    def _approved_parent_package(self, value):
        from ub_execute.workflow_v2.execution_package import _artifact_hashes, compile_execution_package

        package_dir = self.root / '.specs/approved-execution'
        package_dir.mkdir(parents=True)
        spec = {'requirements': [{'id': 'R1', 'behavior': 'Return the doubled integer.',
                                  'acceptance': ['Two returns four.']}], 'decisions': []}
        tasks = {'tasks': [{'id': 'A', 'requirementIds': ['R1'], 'acceptanceRefs': ['R1-AC01'],
                            'dependencies': [], 'targetFiles': [{'path': 'src/one.py'}],
                            'testFiles': [{'path': 'tests/test_one.py'}]}]}
        artifact_values = {'spec.json': spec, 'tasks.json': tasks, 'context.json': {},
                           'context_manifest.json': {}, 'traceability_matrix.json': {}}
        for name, artifact_value in artifact_values.items():
            (package_dir / name).write_text(json.dumps(artifact_value, sort_keys=True), encoding='utf-8')
        spec_path = '.specs/approved-execution/spec.json'
        spec_hash = sha256((package_dir / 'spec.json').read_bytes())
        approval = {'schema': 'delegation-plan-review', 'version': 1, 'decision': 'approved',
                    'authority': 'user',
                    'reviewed_artifacts': {'spec': {'path': spec_path, 'sha256': spec_hash}}}
        approval_raw = canonical_bytes(approval)
        approval_path = self.root / '.state/approval.json'
        approval_path.write_bytes(approval_raw)
        value['spec'] = {'path': spec_path, 'sha256': spec_hash,
                         'approval_ref': 'sha256:' + sha256(approval_raw)}
        value['requirements'][0]['statement'] = spec['requirements'][0]['behavior']

        # The approved package and child projection share one baseline commit.
        self.git('add', '.specs/approved-execution', '.state/parser-cache/.fixture-cache')
        self.git('-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null',
                 'commit', '-qm', 'Approved unit execution package')
        baseline_sha = self.git('rev-parse', 'HEAD').strip()
        self.git('branch', 'parent-integration', baseline_sha)
        value['repository']['base_revision'] = baseline_sha
        self.value = value
        child_root = getattr(self, 'cleanup_child_root', self.root)
        if child_root != self.root:
            subprocess.run(['git','-C',str(child_root),'merge','--ff-only',baseline_sha],check=True,capture_output=True)
            value['repository']['root'] = str(child_root)
        workflow = compile_workflow(self.value, child_root)
        self.workflow = workflow
        package_hashes = _artifact_hashes(package_dir)
        approval['reviewed_artifacts']['package'] = {
            '.specs/approved-execution/' + name: {'sha256': digest, 'bytes': (package_dir / name).stat().st_size}
            for name, digest in package_hashes.items()
        }
        policy = {'schema': 'bog-forge-execution-policy', 'version': 1,
                  'integration_ref': 'refs/heads/parent-integration',
                  'budgets': {'A': {'max_attempts': 3, 'max_calls': 32}}}
        baseline = {'repository_root': str(self.root), 'git_sha': baseline_sha}
        projection = {'schema': 'bog-forge-v2-task-projections', 'version': 1,
                      'spec_sha256': spec_hash,
                      'task_pack_sha256': sha256((package_dir / 'tasks.json').read_bytes()),
                      'inputs': {'A': self.value}}
        receipt = {'schema': 'bog-forge-host-authority-receipt-v1', 'authority': 'user',
                   'basis': 'current_request',
                   'source_locator': 'Unit test fixture; synthetic approval, not a user approval.',
                   'approved_package_sha256': digest_json(package_hashes),
                   'approved_policy_sha256': digest_json(policy),
                   'approved_baseline_sha256': digest_json(baseline)}
        return compile_execution_package(
            str(package_dir), str(self.root), projections=projection, approval=approval, policy=policy,
            baseline=baseline, authority_receipt=receipt,
            parent_capabilities={'status': 'validated', 'runtime_sha256': 'e' * 64,
                                 'projection_set_sha256': digest_json(projection)}), baseline_sha

    def test_real_v2_gates_survive_adoption_source_edits_and_snapshot_tampering(self):
        if os.environ.get('FROZEN_ADOPTION_TEST_CHILD') != '1':
            project = Path(__file__).resolve().parents[1]
            env = dict(os.environ, FROZEN_ADOPTION_TEST_CHILD='1',
                       PYTHONPATH=str(project / 'src') + os.pathsep + str(project / 'tests'))
            result = subprocess.run(
                [sys.executable, '-m', 'unittest',
                 'test_workflow_v2_frozen_adoption.FrozenAdoptionIntegrationTests.test_real_v2_gates_survive_adoption_source_edits_and_snapshot_tampering'],
                cwd=project, env=env, capture_output=True, text=True, timeout=120, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return
        self._configure_synthetic_embedding()
        base_candidate = candidate_fingerprint(self.workflow, self.root)
        ack = record_transition(self.workflow, self.state, None, 'initial-candidate', {
            'type': 'candidate', 'candidate_hash': base_candidate, 'owner_agent_id': 'test-owner',
        })
        prepared = self._prepare()
        self.assertEqual(prepared['status'], 'ready', prepared['blocking_needs'])
        adopted = adopt_workflow(
            self.value, str(self.root), 'A', str(self.state), proposal_ref=prepared['proposal_ref'],
            expected_head=ack['head'], idempotency_key='adopt-initial', owner_agent_id='test-owner',
        )

        records = _read(self.state, self.workflow['workflow_hash'])
        effective = effective_state_workflow(self.workflow, records, self.root)
        adopted_candidate = candidate_fingerprint(effective, self.root)
        red = run_python_proof(effective, 'proof-double', 'red', self.root)
        self.assertEqual(red['status'], 'passed')
        head = record_transition(self.workflow, self.state, adopted['head'], 'proof-red', {
            'type': 'proof_evidence', 'evidence': red,
        })['head']
        head = record_transition(self.workflow, self.state, head, 'repair-red', {
            'type': 'repair', 'owner_agent_id': 'test-owner', 'finding_ids': ['double-result'],
            'candidate_hash': adopted_candidate,
        })['head']

        source = self.root / 'src/one.py'
        source.write_text('def double(value):\n    return value * 2\n', encoding='utf-8')
        refresh = self._prepare()
        self.assertEqual(refresh['status'], 'ready', refresh['blocking_needs'])
        expected_head = workflow_status(self.workflow, self.state)['head']
        refreshed = adopt_workflow(
            self.value, str(self.root), 'A', str(self.state), proposal_ref=refresh['proposal_ref'],
            expected_head=expected_head, idempotency_key='refresh-after-source-edit', owner_agent_id='test-owner',
        )
        records = _read(self.state, self.workflow['workflow_hash'])
        effective = effective_state_workflow(self.workflow, records, self.root)
        candidate = candidate_fingerprint(effective, self.root)
        head = record_transition(self.workflow, self.state, refreshed['head'], 'green-candidate', {
            'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'test-owner',
        })['head']

        check = run_check(effective, 'core', str(self.root), log_dir=self.root / '.state/check-logs')
        self.assertEqual(check['status'], 'passed', check)
        head = record_transition(self.workflow, self.state, head, 'unit-check', {
            'type': 'check', 'evidence': check,
        })['head']
        for phase in ('green', 'known-good', 'known-bad'):
            evidence = run_python_proof(effective, 'proof-double', phase, self.root)
            self.assertEqual(evidence['status'], 'passed', phase)
            head = record_transition(self.workflow, self.state, head, f'proof-{phase}', {
                'type': 'proof_evidence', 'evidence': evidence,
            })['head']
        from ub_execute.workflow_v2.standards import check_standards
        standards = check_standards(effective, 'A', str(self.root), [check], candidate_cycle=2)
        self.assertEqual(standards['status'], 'passed', standards['findings'])
        head = record_transition(self.workflow, self.state, head, 'standards', {
            'type': 'standards_evidence', 'report': standards,
        })['head']

        walkthrough = self.root / '.state/walkthrough.json'
        walkthrough_value = {
            'schema': 'workflow-v2-walkthrough', 'version': 1, 'candidate_hash': candidate,
            'passed': True, 'requirement_ids': ['R1'],
        }
        walkthrough.write_bytes(canonical_bytes(walkthrough_value))
        head = record_transition(self.workflow, self.state, head, 'walkthrough', {
            'type': 'walkthrough', 'candidate_hash': candidate,
            'artifact_path': walkthrough.relative_to(self.root).as_posix(),
            'artifact_sha256': sha256(walkthrough.read_bytes()),
        })['head']
        for role in self.workflow['input']['routing']['luna_review_roles']:
            head = self._record_review(self.workflow, candidate, head, 'luna_review', role, f'test-{role}')
        head = self._record_review(self.workflow, candidate, head, 'terra_review', None, 'test-terra')
        original_status = workflow_status(self.workflow, self.state)
        gates = original_status['required_gates']
        self.assertEqual(len(gates), 9)
        self.assertTrue(all(gates.values()), original_status['blockers'])
        self.assertTrue(original_status['complete'])
        original_journal = self.state.read_bytes()

        self.git('add', '.specs/spec.md', 'context.md', 'src', 'tests', 'proof-fixture.json', 'proof-oracle.json')
        self.git('-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'Frozen adopted child')
        commit = self.git('rev-parse', 'HEAD').strip()
        # The test fixture supplies a reviewed allow-list of private V2 records.
        # It deliberately does not sweep the child's whole .state directory.
        private_records = {self.state.relative_to(self.root).as_posix(): self.state.read_bytes()}
        private_records['.state/retrieval-profile.json'] = self.profile_path.read_bytes()
        private_records['.state/walkthrough.json'] = walkthrough.read_bytes()
        for folder in (self.root / '.state/reports', self.root / '.state/check-logs'):
            if folder.exists():
                for artifact in sorted(folder.iterdir()):
                    if artifact.is_file() and not artifact.is_symlink():
                        private_records[artifact.relative_to(self.root).as_posix()] = artifact.read_bytes()
        for row in _read(self.state, self.workflow['workflow_hash']):
            reference = row['event'].get('artifact_ref')
            if isinstance(reference, dict) and isinstance(reference.get('path'), str):
                artifact = self.root / reference['path']
                artifact_bytes = artifact.read_bytes()
                private_records[artifact.relative_to(self.root).as_posix()] = artifact_bytes
                artifact_value = json.loads(artifact_bytes)
                index_state = artifact_value.get('retrieval_receipt', {}).get('index_state_dir')
                if isinstance(index_state, str):
                    database = Path(index_state) / 'code-context.sqlite3'
                    private_records[database.relative_to(self.root.resolve()).as_posix()] = database.read_bytes()
        approval_digest = self.workflow['input']['spec']['approval_ref'].removeprefix('sha256:')
        for artifact in sorted((self.root / '.state').glob('*.json')):
            if artifact.is_file() and not artifact.is_symlink() and sha256(artifact.read_bytes()) == approval_digest:
                private_records[artifact.relative_to(self.root).as_posix()] = artifact.read_bytes()
        dependency_root = Path(self.tmp.name) / 'test-dependency'
        dependency_root.mkdir()
        (dependency_root / 'package.json').write_text('{"name":"synthetic-fixture"}', encoding='utf-8')
        bindings = {
            'package_sha256': '1' * 64, 'approval_sha256': '2' * 64,
            'policy_sha256': '3' * 64,
            'evidence_sha256': digest_json({path: sha256(raw) for path, raw in private_records.items()}),
        }
        snapshot = capture_snapshot(
            str(self.root), commit, bindings, str(Path(self.tmp.name) / 'verification'),
            record_bindings={
                'base_workflow': self.workflow,
                'base_compiled_sha256': digest_json(self.workflow),
                'journal_relative': self.state.relative_to(self.root).as_posix(),
            },
            record_files=private_records,
            dependency_links={'.test-dependencies': {
                'root': str(dependency_root), 'files': ['package.json'],
            }},
        )
        # The original profile points at this empty cache directory. Preserve
        # the reviewed root-relative directory for parser identity checks.
        frozen_parser_cache = Path(snapshot['workspace']) / '.state/parser-cache'
        frozen_parser_cache.mkdir(parents=True, mode=0o500)
        frozen_parser_cache.chmod(0o500)
        frozen = bind_frozen_workflow(self.workflow, snapshot, self.state.relative_to(self.root).as_posix())
        verifier = FrozenV2StatusVerifier({'test-child': frozen})
        report = frozen_status(frozen)
        if not report['status']['complete']:
            from ub_execute.workflow_v2.checks import _fingerprints
            check_record = next(row['event']['evidence'] for row in _read(
                Path(snapshot['workspace']) / self.state.relative_to(self.root), self.workflow['workflow_hash'])
                if row['event'].get('type') == 'check')
            check_spec = next(item for item in frozen['input']['checks'] if item['id'] == 'core')
            current_fingerprints = _fingerprints(frozen, check_spec, Path(snapshot['workspace']))
            differences = {key: (check_record['fingerprints_after'].get(key), current_fingerprints.get(key))
                           for key in current_fingerprints
                           if check_record['fingerprints_after'].get(key) != current_fingerprints.get(key)}
            from ub_execute.workflow_v2.state import _check_evidence
            from ub_execute.workflow_v2.frozen_workflow import physical_read_path
            log_info = check_record.get('raw_log', {})
            log_path = physical_read_path(frozen, log_info.get('path', ''), Path(snapshot['workspace']))
            evidence_diagnostics = {
                'candidate_matches': check_record.get('candidate_hash') == report['status'].get('candidate'),
                'evidence_hash_valid': check_record.get('evidence_hash') == digest_json(
                    {key: val for key, val in check_record.items() if key != 'evidence_hash'}),
                'log_path': str(log_path), 'log_exists': log_path.is_file(),
                'log_hash_matches': log_path.is_file() and sha256(log_path.read_bytes()) == log_info.get('sha256'),
                'log_mode': oct(log_path.stat().st_mode & 0o777) if log_path.exists() else None,
                'evidence_valid': _check_evidence(frozen, check_record, Path(snapshot['workspace']),
                                                   report['status'].get('candidate')),
            }
            self.fail(f"{report['status']['blockers']}; fingerprint differences={differences}; "
                      f"check diagnostics={evidence_diagnostics}")
        compiled = {key: value for key, value in frozen.items() if key != 'frozen_source'}
        evidence = {
            'workflow_hash': frozen['workflow_hash'], 'head': report['status']['head'],
            'candidate': report['status']['candidate'], 'compiled_sha256': digest_json(compiled),
            'snapshot_sha256': report['snapshot_sha256'],
        }
        self.assertTrue(verifier('A', 'test-owner', 'test-child', evidence))

        source.write_text('def double(value):\n    return value + 99\n', encoding='utf-8')
        self.assertFalse(workflow_status(self.workflow, self.state)['required_gates']['candidate_current'])
        self.assertEqual(frozen_status(frozen)['status'], report['status'])
        self.assertEqual(self.state.read_bytes(), original_journal)

        frozen_journal = Path(snapshot['workspace']) / self.state.relative_to(self.root)
        journal_bytes = frozen_journal.read_bytes()
        frozen_journal.chmod(0o600)
        frozen_journal.write_bytes(journal_bytes + b'tampered')
        self.assertFalse(verifier('A', 'test-owner', 'test-child', evidence))
        frozen_journal.write_bytes(journal_bytes)
        frozen_journal.chmod(0o400)

        frozen_source = Path(snapshot['workspace']) / 'src/one.py'
        frozen_source.chmod(0o644)
        frozen_source.write_text('tampered = True\n', encoding='utf-8')
        self.assertFalse(verifier('A', 'test-owner', 'test-child', evidence))

    def test_parent_snapshot_walk_accepts_fractional_evidence_numbers(self):
        from ub_execute.workflow_v2.parent_api import _loads_evidence_json
        value = _loads_evidence_json(b'{"duration":86.50374999999997,"endTime":1796671986637.5037}')
        self.assertAlmostEqual(value['duration'], 86.50374999999997)
        self.assertAlmostEqual(value['endTime'], 1796671986637.5037)
        with self.assertRaises(WorkflowError):
            _loads_evidence_json(b'{"duration":NaN}')
        with self.assertRaises(WorkflowError):
            _loads_evidence_json(b'{"duration":1e999}')
        with self.assertRaises(WorkflowError):
            _loads_evidence_json(b'{"duration":1,"duration":2}')
        # The canonical workflow and journal profile remains integer-only.
        from ub_execute.workflow_v2.contracts import strict_loads
        with self.assertRaises(WorkflowError):
            strict_loads(b'{"duration":86.5}')

    def test_parent_dispatch_integration_acceptance_retry_and_restart(self):
        if os.environ.get('FROZEN_ADOPTION_TEST_CHILD') != '1':
            project = Path(__file__).resolve().parents[1]
            env = dict(os.environ, FROZEN_ADOPTION_TEST_CHILD='1',
                       PYTHONPATH=str(project / 'src') + os.pathsep + str(project / 'tests'))
            result = subprocess.run(
                [sys.executable, '-m', 'unittest',
                 'test_workflow_v2_frozen_adoption.FrozenAdoptionIntegrationTests.test_parent_dispatch_integration_acceptance_retry_and_restart'],
                cwd=project, env=env, capture_output=True, text=True, timeout=180, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return

        from ub_execute.workflow_v2.parent_run import ParentRun
        from ub_execute.workflow_v2.parent_api import integrate_child

        self._configure_synthetic_embedding()
        parser_marker = self.parser_cache / '.fixture-cache'
        parser_marker.write_text('unit fixture parser cache\n', encoding='utf-8')
        package, baseline_sha = self._approved_parent_package(self.value)
        if hasattr(self, 'cleanup_child_root'):
            main_root = self.root
            self.root = self.cleanup_child_root
            self.state = self.root / '.state/original-child.jsonl'
            # Preserve generated evidence through the existing archive path.
            exclude = Path(self.git('rev-parse','--git-path','info/exclude').strip())
            if not exclude.is_absolute(): exclude = self.root/exclude
            exclude.parent.mkdir(parents=True,exist_ok=True)
            exclude.write_text('.state/\n__pycache__/\n')
        self.workflow = compile_workflow(self.value, self.root)
        parent_state = getattr(self,'cleanup_parent_state',self.root / '.state/parent')
        parent = ParentRun.create(str(parent_state), package)
        try:
            claim = parent.coordinator.claim('A', 'test-owner', 'parent-claim-A')
            self.assertEqual(claim['state'], 'claimed')

            base_candidate = candidate_fingerprint(self.workflow, self.root)
            initial = record_transition(self.workflow, self.state, None, 'initial-candidate', {
                'type': 'candidate', 'candidate_hash': base_candidate, 'owner_agent_id': 'test-owner',
            })
            prepared = self._prepare()
            self.assertEqual(prepared['status'], 'ready', prepared['blocking_needs'])
            adopted = adopt_workflow(
                self.value, str(self.root), 'A', str(self.state), proposal_ref=prepared['proposal_ref'],
                expected_head=initial['head'], idempotency_key='parent-adopt', owner_agent_id='test-owner',
            )
            contract_review = {
                'schema': 'workflow-v2-contract-review', 'version': 1, 'task_id': 'A',
                'reviewer_agent_id': 'synthetic-independent-reviewer', 'owner_agent_id': 'test-owner',
                'profile_revision': self.profile['profile_revision'],
                'requirement_text_sha256': {'R1': digest_json(self.value['requirements'][0]['statement'])},
                'approved_contract_ids': ['proof-double'], 'decision': 'approved',
            }
            registered = parent.register_prepared_child(
                'A', 'unit-child-A', self.workflow, str(self.state), 'test-owner', contract_review, [],
            )
            self.assertEqual(registered['current_status']['required_gates']['retrieval_pass'], True)
            if hasattr(self,'cleanup_aggregate'):
                from ub_execute.workflow_v2 import task_cleanup
                from ub_execute.workflow_v2.parent_api import parent_action
                parent_action(str(parent_state),'task_cleanup_configure',
                    {'aggregate_worktree':str(self.cleanup_aggregate),'reason':'Authorize the fixture task cleanup.'})
                with self.assertRaisesRegex(WorkflowError,'cleanup ownership'):
                    parent.dispatch('A','test-owner',claim['fence'],'unit-child-A')
                with self.assertRaises(WorkflowError):
                    task_cleanup.track(parent,'A','another-owner',claim['fence'],'unit-child-A')
                parent_action(str(parent_state),'task_cleanup_track',
                    {'task_id':'A','owner':'test-owner','fence':claim['fence'],'child_id':'unit-child-A'})
                output = self.root/'.state/owner.log'
                output.parent.mkdir(exist_ok=True)
                output.write_text('Retain the task diagnostic output.\n')
                parent_action(str(parent_state),'task_cleanup_artifacts',
                    {'task_id':'A','owner':'test-owner','fence':claim['fence'],'child_id':'unit-child-A',
                     'paths':['.state/owner.log'],'reason':'Register the exact output after its producing operation.'})
            dispatch = parent.dispatch('A', 'test-owner', claim['fence'], 'unit-child-A')
            self.assertEqual(dispatch['state'], 'dispatching')
            self.assertEqual(parent.coordinator.status()[0]['state'], 'dispatching')

            records = _read(self.state, self.workflow['workflow_hash'])
            effective = effective_state_workflow(self.workflow, records, self.root)
            candidate = candidate_fingerprint(effective, self.root)
            red = run_python_proof(effective, 'proof-double', 'red', self.root)
            self.assertEqual(red['status'], 'passed')
            head = record_transition(self.workflow, self.state, adopted['head'], 'proof-red', {
                'type': 'proof_evidence', 'evidence': red,
            })['head']
            head = record_transition(self.workflow, self.state, head, 'repair-red', {
                'type': 'repair', 'owner_agent_id': 'test-owner', 'finding_ids': ['double-result'],
                'candidate_hash': candidate,
            })['head']

            # The implementation change starts only after the parent dispatch.
            (self.root / 'src/one.py').write_text(
                'def double(value):\n    return value * 2\n', encoding='utf-8')
            refresh = self._prepare()
            self.assertEqual(refresh['status'], 'ready', refresh['blocking_needs'])
            refreshed = adopt_workflow(
                self.value, str(self.root), 'A', str(self.state), proposal_ref=refresh['proposal_ref'],
                expected_head=workflow_status(self.workflow, self.state)['head'],
                idempotency_key='parent-refresh-after-edit', owner_agent_id='test-owner',
            )
            records = _read(self.state, self.workflow['workflow_hash'])
            effective = effective_state_workflow(self.workflow, records, self.root)
            candidate = candidate_fingerprint(effective, self.root)
            head = record_transition(self.workflow, self.state, refreshed['head'], 'green-candidate', {
                'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'test-owner',
            })['head']
            check = run_check(effective, 'core', str(self.root), log_dir=self.root / '.state/check-logs')
            self.assertEqual(check['status'], 'passed', check)
            head = record_transition(self.workflow, self.state, head, 'unit-check', {
                'type': 'check', 'evidence': check,
            })['head']
            for phase in ('green', 'known-good', 'known-bad'):
                proof = run_python_proof(effective, 'proof-double', phase, self.root)
                self.assertEqual(proof['status'], 'passed', (phase, proof))
                head = record_transition(self.workflow, self.state, head, f'proof-{phase}', {
                    'type': 'proof_evidence', 'evidence': proof,
                })['head']
            from ub_execute.workflow_v2.standards import check_standards
            standards = check_standards(effective, 'A', str(self.root), [check], candidate_cycle=2)
            self.assertEqual(standards['status'], 'passed', standards['findings'])
            head = record_transition(self.workflow, self.state, head, 'standards', {
                'type': 'standards_evidence', 'report': standards,
            })['head']
            walkthrough = self.root / '.state/walkthrough.json'
            walkthrough.write_bytes(canonical_bytes({
                'schema': 'workflow-v2-walkthrough', 'version': 1, 'candidate_hash': candidate,
                'passed': True, 'requirement_ids': ['R1'],
            }))
            head = record_transition(self.workflow, self.state, head, 'walkthrough', {
                'type': 'walkthrough', 'candidate_hash': candidate,
                'artifact_path': walkthrough.relative_to(self.root).as_posix(),
                'artifact_sha256': sha256(walkthrough.read_bytes()),
            })['head']
            for role in self.workflow['input']['routing']['luna_review_roles']:
                head = self._record_review(self.workflow, candidate, head, 'luna_review', role, f'unit-{role}')
            self.git('add', 'src/one.py')
            child_tree = self.git('write-tree').strip()
            child_commit = self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                                    '-c', 'commit.gpgsign=false', 'commit-tree', child_tree,
                                    '-p', baseline_sha, '-m', 'Complete dispatched unit child').strip()
            # Missing Terra evidence must leave only a provisional snapshot.
            with self.assertRaisesRegex(WorkflowError,'fresh child evidence'):
                integrate_child(parent,'A','test-owner',claim['fence'],'unit-child-A',child_commit,baseline_sha,{})
            self.assertNotIn('unit-child-A',parent.children)
            self.assertEqual(parent.coordinator.status()[0]['state'],'dispatching')
            # A new candidate revision needs another immutable intent.
            child_commit = self.git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                                    '-c','commit.gpgsign=false','commit-tree',child_tree,
                                    '-p',baseline_sha,'-m','Revised unit child commit').strip()
            with self.assertRaisesRegex(WorkflowError,'fresh child evidence'):
                integrate_child(parent,'A','test-owner',claim['fence'],'unit-child-A',child_commit,baseline_sha,{})
            self.assertEqual(len(list((parent.directory/'integrations').glob('*.json'))),2)
            self.assertNotIn('unit-child-A',parent.children)
            head = self._record_review(self.workflow, candidate, head, 'terra_review', None, 'unit-terra')
            child_status = workflow_status(self.workflow, self.state)
            self.assertTrue(child_status['complete'], child_status['blockers'])
            self.assertTrue(all(child_status['required_gates'].values()), child_status['required_gates'])

            # Inject a throwaway bad ref to exercise the public seal/accept route.
            from ub_execute.workflow_v2.parent_api import seal_child,parent_action
            reference=package['admission_inputs']['policy']['integration_ref']
            blob=subprocess.check_output(['git','-C',str(self.root),'hash-object','-w','--stdin'],input=b'outside task scope\n').decode().strip()
            self.git('update-index','--add','--cacheinfo','100644',blob,'unrelated.txt')
            outside_tree=self.git('write-tree').strip()
            outside_commit=self.git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                                    '-c','commit.gpgsign=false','commit-tree',outside_tree,
                                    '-p',baseline_sha,'-m','Unit-only out-of-scope fault').strip()
            self.git('update-ref',reference,outside_commit,baseline_sha)
            outside=seal_child(parent,'unit-child-A',outside_commit,{})
            self.assertTrue(outside['status']['complete'])
            self.assertNotIn('unit-child-A',parent.children)
            with self.assertRaisesRegex(WorkflowError,'completion is not verified'):
                parent_action(str(parent_state),'accept',{'task_id':'A','owner':'test-owner',
                      'fence':claim['fence'],'child_id':'unit-child-A','child_evidence':outside['evidence']})
            # Only this disposable fault-injection test restores the unaccepted ref.
            self.git('update-ref',reference,baseline_sha,outside_commit)
            self.git('update-index','--force-remove','unrelated.txt')
            # Simulate process loss after ref CAS but before binding publication.
            with patch('ub_execute.workflow_v2.integration_evidence.publish_integration_binding',
                       side_effect=WorkflowError('simulated lost response after CAS')):
                with self.assertRaisesRegex(WorkflowError,'lost response'):
                    integrate_child(parent,'A','test-owner',claim['fence'],'unit-child-A',
                                    child_commit,baseline_sha,{})
            self.assertNotIn('unit-child-A',parent.children)
            self.assertNotEqual(self.git('rev-parse',reference).strip(),baseline_sha)
            parent.coordinator.mark_uncertain('A','test-owner',claim['fence'])
            # Later private edits cannot replace the pre-CAS verified evidence.
            (self.root/'src/one.py').write_text('def double(value):\n    return value - 500\n',encoding='utf-8')
            integrated = integrate_child(parent,'A','test-owner',claim['fence'],'unit-child-A',
                                         child_commit,baseline_sha,{})
            self.assertEqual(integrated['parent_status']['accepted_tasks'], 1)
            self.assertEqual(integrated['parent_status']['tasks'][0]['state'], 'accepted')
            accepted_commit = integrated['integration']['commit']
            repeated = integrate_child(
                parent, 'A', 'test-owner', claim['fence'], 'unit-child-A', child_commit,
                baseline_sha, {},
            )
            self.assertEqual(repeated['integration']['commit'], accepted_commit)
            self.assertEqual(repeated['parent_status']['tasks'][0]['dispatches'], 1)

            original_evidence = json.loads(parent.coordinator.db.execute(
                "SELECT evidence FROM parent_tasks WHERE id='A'").fetchone()[0])
            parent.coordinator.close()
            parent = ParentRun(str(parent_state))
            restarted = parent.status()
            self.assertEqual(restarted['accepted_tasks'], 1)
            self.assertEqual(restarted['tasks'][0]['state'], 'accepted')
            self.assertEqual(restarted['tasks'][0]['dispatches'], 1)
            persisted_evidence = json.loads(parent.coordinator.db.execute(
                "SELECT evidence FROM parent_tasks WHERE id='A'").fetchone()[0])
            self.assertEqual(persisted_evidence, original_evidence)

            (self.root / 'src/one.py').write_text('def double(value):\n    return value - 500\n', encoding='utf-8')
            after_working_copy_edit = parent.status()
            self.assertEqual(after_working_copy_edit['accepted_tasks'], 1)
            self.assertEqual(after_working_copy_edit['tasks'][0]['state'], 'accepted')
            self.assertEqual(json.loads(parent.coordinator.db.execute(
                "SELECT evidence FROM parent_tasks WHERE id='A'").fetchone()[0]), original_evidence)
            if hasattr(self,'cleanup_aggregate'):
                from ub_execute.workflow_v2 import task_cleanup
                import time
                with self.assertRaises(WorkflowError):
                    task_cleanup.release(parent,'A','test-owner',claim['fence'],'unit-child-A',
                                         'fixture-coordinator','The changed child must remain protected.')
                self.assertTrue(self.root.exists())
                self.git('reset','--soft',child_commit)
                self.git('checkout','--','src/one.py')
                before_status = parent.status()
                parent_action(str(parent_state),'task_cleanup_release',
                    {'task_id':'A','owner':'test-owner','fence':claim['fence'],'child_id':'unit-child-A',
                     'agent_id':'fixture-coordinator','reason':'All fixture writers have stopped.'})
                for _ in range(300):
                    cleanup = task_cleanup.status(parent)
                    if cleanup['cleanup_complete']: break
                    time.sleep(.03)
                self.assertTrue(cleanup['cleanup_complete'],cleanup)
                self.assertTrue(parent_action(str(parent_state),'task_cleanup_status',{})['cleanup_complete'])
                self.assertFalse(self.root.exists())
                self.assertEqual(task_cleanup.release(parent,'A','test-owner',claim['fence'],'unit-child-A',
                    'fixture-coordinator','Replay the completed release.')['removed'],cleanup['removed'])
                self.assertTrue(self.cleanup_aggregate.is_dir())
                self.assertEqual(parent.status(),before_status)
                parent.close()
                parent = ParentRun(str(parent_state))
                self.assertEqual(parent.status(),before_status)
                self.assertTrue(parent._verify('A','test-owner','unit-child-A',persisted_evidence['child_evidence']))
                from ub_execute.workflow_v2.parent_api import final_snapshot
                snapshot = final_snapshot(parent,{}, {})
                self.assertEqual(snapshot['source']['commit'],subprocess.check_output(
                    ['git','-C',str(self.cleanup_aggregate),'rev-parse','HEAD'],text=True).strip())
        finally:
            parent.coordinator.close()

    def test_real_adopted_child_cleanup_preserves_every_frozen_gate(self):
        self.cleanup_child_root = self.root.parent/'task-child'
        self.cleanup_aggregate = self.root.parent/'aggregate'
        self.cleanup_parent_state = self.root/'.state/parent'
        self.git('worktree','add','-b','cleanup-child',str(self.cleanup_child_root))
        self.git('worktree','add','-b','cleanup-aggregate',str(self.cleanup_aggregate))
        self.test_parent_dispatch_integration_acceptance_retry_and_restart()


if __name__ == '__main__':
    unittest.main()
