import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from test_workflow_v2_contracts import fixture
from ub_execute.workflow_v2.contracts import sha256
from ub_execute.workflow_v2 import WorkflowError, candidate_fingerprint, canonical_bytes, compile_workflow, record_transition, run_check, workflow_status


class StateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        value = fixture(self.root)
        value['checks'][0]['argv'] = ['python3', '-c', 'print("Ran 1 test in 0.001s\\n\\nOK")']
        self.workflow = compile_workflow(value, self.root)
        self.state = self.root / 'state.jsonl'
        self.candidate = candidate_fingerprint(self.workflow, self.root)
        self.add({'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': 'owner'}, 'candidate')

    def tearDown(self):
        self.temp.cleanup()

    def add(self, event, key):
        status = workflow_status(self.workflow, self.state)
        return record_transition(self.workflow, self.state, status['head'], key, event)

    def bind_report(self, event, key):
        role = event.get('role', 'terra_adversarial')
        artifact = {'schema': 'workflow-v2-review-report', 'version': 1, 'candidate_hash': event['candidate_hash'], 'role': role,
                    'agent_id': event['agent_id'], 'passed': event['passed'], 'requested_model': event['requested_model'],
                    'reported_model': event['reported_model'], 'report_source': event['report_source'], 'cost': event['cost'],
                    'finding_ids': event.get('finding_ids', [])}
        directory = self.root / 'reports'
        directory.mkdir(mode=0o700, exist_ok=True)
        path = directory / f'{key}.json'
        raw = canonical_bytes(artifact)
        path.write_bytes(raw)
        path.chmod(0o600)
        return dict(event, finding_ids=event.get('finding_ids', []), report_ref={'path': path.relative_to(self.root).as_posix(), 'sha256': sha256(raw)})

    def add_check(self):
        evidence = run_check(self.workflow, 'core', self.root, log_dir=self.root / 'logs')
        self.assertEqual(evidence['status'], 'passed')
        return self.add({'type': 'check', 'evidence': evidence}, 'check-core')

    def test_hash_chain_cas_and_exact_retry(self):
        records_before = self.state.read_bytes()
        transition = {'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': ['F1'], 'candidate_hash': self.candidate}
        result = self.add(transition, 'k1')
        retry = record_transition(self.workflow, self.state, None, 'k1', transition)
        self.assertEqual(result, retry)
        with self.assertRaises(WorkflowError):
            record_transition(self.workflow, self.state, result['head'], 'k1', dict(transition, finding_ids=['F2']))
        current = workflow_status(self.workflow, self.state)
        with self.assertRaises(WorkflowError):
            record_transition(self.workflow, self.state, 'stale', 'k2', transition)
        self.assertNotEqual(records_before, self.state.read_bytes())
        self.assertEqual(current['head'], result['head'])

    def test_requires_five_distinct_luna_reviews_before_terra_and_same_owner_repair(self):
        review = {'type': 'luna_review', 'candidate_hash': self.candidate, 'role': 'intent_requirements', 'agent_id': 'owner', 'passed': True,
                  'requested_model': 'gpt-6-luna', 'reported_model': None, 'report_source': 'agent', 'cost': 'unknown'}
        early = {'type': 'terra_review', 'candidate_hash': self.candidate, 'agent_id': 'terra', 'passed': True,
                 'requested_model': 'gpt-6.1-terra', 'reported_model': None, 'report_source': 'agent', 'cost': 'unknown'}
        with self.assertRaises(WorkflowError):
            self.add(self.bind_report(early, 'early-terra'), 'early-terra')
        with self.assertRaises(WorkflowError):
            self.add(self.bind_report(review, 'owner-review'), 'owner-review')
        self.add_check()
        for role in self.workflow['input']['routing']['luna_review_roles']:
            report = dict(review, role=role, agent_id='luna-' + role)
            self.add(self.bind_report(report, 'review-' + role), 'review-' + role)
        terra = {'type': 'terra_review', 'candidate_hash': self.candidate, 'agent_id': 'terra', 'passed': True,
                 'requested_model': 'gpt-6.1-terra', 'reported_model': None, 'report_source': 'agent', 'cost': 'unknown'}
        self.add(self.bind_report(terra, 'terra'), 'terra')
        status = workflow_status(self.workflow, self.state)
        self.assertTrue(status['complete'])
        self.assertEqual(status['repair_owner_agent_id'], 'owner')

    def test_failed_check_is_recorded_but_does_not_clear_gate(self):
        value = fixture(self.root)
        value['checks'][0]['argv'] = ['python3', '-c', 'print("Ran 1 test in 0.001s\\n\\nFAILED (failures=1)"); raise SystemExit(1)']
        workflow = compile_workflow(value, self.root)
        state = self.root / 'failed.jsonl'
        candidate = candidate_fingerprint(workflow, self.root)
        record_transition(workflow, state, None, 'candidate', {'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'owner'})
        evidence = run_check(workflow, 'core', self.root, log_dir=self.root / 'failed-logs')
        self.assertEqual(evidence['exit_code'], 1)
        self.assertEqual(evidence['status'], 'blocked')
        record_transition(workflow, state, workflow_status(workflow, state)['head'], 'check', {'type': 'check', 'evidence': evidence})
        self.assertFalse(workflow_status(workflow, state)['required_gates']['required_checks_pass'])

    def test_candidate_change_requires_same_owner_repair_record(self):
        (self.root / 'src/one.py').write_text('changed candidate\n')
        changed = candidate_fingerprint(self.workflow, self.root)
        with self.assertRaises(WorkflowError):
            self.add({'type': 'candidate', 'candidate_hash': changed, 'owner_agent_id': 'owner'}, 'changed-candidate')
        (self.root / 'src/one.py').write_text('print(1)\n')
        self.add({'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': ['F1'], 'candidate_hash': self.candidate}, 'repair-before-edit')
        (self.root / 'src/one.py').write_text('changed candidate\n')
        changed = candidate_fingerprint(self.workflow, self.root)
        result = record_transition(self.workflow, self.state, workflow_status(self.workflow, self.state)['head'], 'changed-after-repair',
                                  {'type': 'candidate', 'candidate_hash': changed, 'owner_agent_id': 'owner'})
        self.assertEqual(result['sequence'], 3)

    def test_latest_blocked_check_supersedes_an_earlier_pass(self):
        value = fixture(self.root)
        value['checks'][0]['argv'] = ['python3', '-c', 'from pathlib import Path; p=Path(".state/fail-check"); print("Ran 1 test in 0.001s\\n\\nFAILED (failures=1)" if p.exists() else "Ran 1 test in 0.001s\\n\\nOK"); raise SystemExit(1 if p.exists() else 0)']
        workflow = compile_workflow(value, self.root)
        state = self.root / 'latest-check.jsonl'
        candidate = candidate_fingerprint(workflow, self.root)
        record_transition(workflow, state, None, 'candidate', {'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'owner'})
        first = run_check(workflow, 'core', self.root, log_dir=self.root / 'latest-logs')
        record_transition(workflow, state, workflow_status(workflow, state)['head'], 'pass', {'type': 'check', 'evidence': first})
        self.assertTrue(workflow_status(workflow, state)['required_gates']['required_checks_pass'])
        marker = self.root / '.state/fail-check'
        marker.parent.mkdir(exist_ok=True)
        marker.write_text('fail')
        second = run_check(workflow, 'core', self.root, log_dir=self.root / 'latest-logs')
        self.assertEqual(second['candidate_hash'], first['candidate_hash'])
        self.assertEqual(second['status'], 'blocked')
        record_transition(workflow, state, workflow_status(workflow, state)['head'], 'fail', {'type': 'check', 'evidence': second})
        blocked_status = workflow_status(workflow, state)
        self.assertFalse(blocked_status['required_gates']['required_checks_pass'])
        self.assertEqual(blocked_status['next_permitted_action'], 'repair')
        self.assertTrue(any(item.get('id') == 'core' and item.get('finding_ids') for item in blocked_status['repair_findings']))

    def test_completed_failed_luna_and_terra_reports_route_repair(self):
        for role in self.workflow['input']['routing']['luna_review_roles']:
            report = {'type': 'luna_review', 'candidate_hash': self.candidate, 'role': role,
                      'agent_id': 'luna-' + role, 'passed': role != 'intent_requirements',
                      'requested_model': 'gpt-6-luna', 'reported_model': None, 'report_source': 'agent', 'cost': 'unknown',
                      'finding_ids': ['F-INTENT'] if role == 'intent_requirements' else []}
            self.add(self.bind_report(report, 'failed-' + role), 'failed-' + role)
        status = workflow_status(self.workflow, self.state)
        self.assertEqual(status['next_permitted_action'], 'repair')
        self.assertEqual(status['missing_luna_roles'], [])
        self.assertEqual(status['failed_luna_roles'], ['intent_requirements'])
        self.assertTrue(any(item.get('finding_ids') == ['F-INTENT'] for item in status['repair_findings']))


    def test_failed_terra_report_routes_to_owner_repair(self):
        self.add_check()
        for role in self.workflow['input']['routing']['luna_review_roles']:
            report = {'type': 'luna_review', 'candidate_hash': self.candidate, 'role': role,
                      'agent_id': 'luna-' + role, 'passed': True,
                      'requested_model': 'gpt-6-luna', 'reported_model': None, 'report_source': 'agent', 'cost': 'unknown',
                      'finding_ids': []}
            self.add(self.bind_report(report, 'passed-' + role), 'passed-' + role)
        terra = {'type': 'terra_review', 'candidate_hash': self.candidate, 'agent_id': 'terra', 'passed': False,
                 'requested_model': 'gpt-6.1-terra', 'reported_model': None, 'report_source': 'agent', 'cost': 'unknown',
                 'finding_ids': ['F-TERRA']}
        self.add(self.bind_report(terra, 'failed-terra'), 'failed-terra')
        status = workflow_status(self.workflow, self.state)
        self.assertEqual(status['next_permitted_action'], 'repair')
        self.assertEqual(status['repair_findings'][0]['finding_ids'], ['F-TERRA'])

    def test_status_is_read_only_and_checks_candidate_content_not_labels(self):
        before = self.state.read_bytes()
        status = workflow_status(self.workflow, self.state)
        self.assertFalse(status['complete'])
        self.assertEqual(self.state.read_bytes(), before)
        (self.root / 'src/one.py').write_text('changed\n')
        status = workflow_status(self.workflow, self.state)
        self.assertFalse(status['required_gates']['candidate_current'])
        self.assertTrue(any('stale' in item.lower() for item in status['blockers']))

    def test_fresh_flag_alone_and_other_workflow_cannot_certify_check(self):
        forged = {'type': 'check', 'candidate_hash': self.candidate, 'check_id': 'core', 'status': 'passed', 'fresh': True}
        with self.assertRaises(WorkflowError):
            self.add(forged, 'forged')
        altered = dict(self.workflow)
        altered['workflow_hash'] = '0' * 64
        with self.assertRaises(WorkflowError):
            workflow_status(altered, self.state)

    def test_candidate_identity_type_matrix_rejects_before_creating_state_files(self):
        for owner in (None, 4, True, [], {}, ''):
            with self.subTest(owner_type=type(owner).__name__, owner=owner):
                path = self.root / ('invalid-' + str(len(str(owner))) + '-' + type(owner).__name__ + '.jsonl')
                event = {'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': owner}
                with self.assertRaises(WorkflowError):
                    record_transition(self.workflow, path, None, 'candidate', event)
                self.assertFalse(path.exists())
                self.assertFalse(path.with_suffix(path.suffix + '.lock').exists())

    def test_candidate_event_and_idempotency_identity_types_are_checked_before_io(self):
        for field, value in (('candidate_hash', None), ('candidate_hash', []), ('candidate_hash', {}), ('type', [])):
            with self.subTest(field=field, value_type=type(value).__name__):
                path = self.root / f'bad-event-{field}-{type(value).__name__}.jsonl'
                event = {'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': 'owner'}
                event[field] = value
                with self.assertRaises(WorkflowError):
                    record_transition(self.workflow, path, None, 'event', event)
                self.assertFalse(path.with_suffix(path.suffix + '.lock').exists())
        with self.assertRaises(WorkflowError):
            record_transition(self.workflow, self.root / 'bad-key.jsonl', None, {},
                              {'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': 'owner'})
        path = self.root / 'bad-walkthrough-path.jsonl'
        with self.assertRaises(WorkflowError):
            record_transition(self.workflow, path, None, 'walkthrough',
                              {'type': 'walkthrough', 'candidate_hash': self.candidate,
                               'artifact_path': 'acceptance\x00.json', 'artifact_sha256': '0' * 64})
        self.assertFalse(path.with_suffix(path.suffix + '.lock').exists())

    def test_malformed_journal_rows_raise_workflow_error(self):
        for raw in (b'[]\n', b'null\n', b'{"sequence":true}\n', b'{"sequence":1,"event":[]}\n'):
            with self.subTest(raw=raw):
                path = self.root / ('bad-' + str(len(raw)) + '.jsonl')
                path.write_bytes(raw)
                with self.assertRaises(WorkflowError):
                    workflow_status(self.workflow, path)

    def test_malformed_check_evidence_frames_are_blocked(self):
        evidence = run_check(self.workflow, 'core', self.root, log_dir=self.root / 'evidence-logs')
        evidence['version'] = True
        with self.assertRaises(WorkflowError):
            self.add({'type': 'check', 'evidence': evidence}, 'malformed-evidence')
        from ub_execute.workflow_v2 import digest_json
        evidence = run_check(self.workflow, 'core', self.root, log_dir=self.root / 'evidence-logs')
        evidence['status'] = []
        evidence.pop('evidence_hash')
        evidence['evidence_hash'] = digest_json(evidence)
        with self.assertRaises(WorkflowError):
            self.add({'type': 'check', 'evidence': evidence}, 'malformed-status')

    def recovery_reference(self, prefix, mutate=None, mutate_diagnosis=None):
        def save(relative, value):
            raw = canonical_bytes(value)
            digest = sha256(raw)
            directory = (self.root / relative).parent
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            path = directory / f'{digest}.json'
            path.write_bytes(raw)
            path.chmod(0o600)
            return {'path': path.relative_to(self.root).as_posix(), 'sha256': digest}

        policy = {'schema': 'workflow-v2-user-budget-policy', 'version': 1,
                  'implementation_authorization': 'User approved implementation within the bounded budget.',
                  'source_kind': 'user_conversation', 'source_text': 'Three initial cycles plus approved recovery after diagnosis.',
                  'maximum_candidate_cycles': 5}
        policy_ref = save(f'.state/{prefix}-policy.json', policy)
        diagnosis_refs = []
        for index, role in enumerate(('components_workflows', 'implementation_resilience')):
            diagnosis = {'schema': 'workflow-v2-review-report', 'version': 1,
                         'candidate_hash': self.candidate, 'role': role, 'agent_id': f'diagnoser-{index}',
                         'passed': False, 'requested_model': 'gpt-6-luna', 'reported_model': None,
                         'report_source': 'agent', 'cost': 'unknown', 'finding_ids': [f'F-{index}']}
            if mutate_diagnosis and index == 0:
                mutate_diagnosis(diagnosis)
            diagnosis_refs.append(save(f'.state/{prefix}-diagnosis-{index}.json', diagnosis))
        authorization = {'schema': 'workflow-v2-recovery-authorization', 'version': 1, 'decision': 'approved',
                         'authority': 'orchestrator_with_user_preapproved_budget', 'workflow_hash': self.workflow['workflow_hash'],
                         'owner_agent_id': 'owner', 'orchestrator_id': '/root', 'diagnosed_candidate_hash': self.candidate,
                         'prior_repair_limit': 3, 'approved_repair_limit': 4, 'maximum_candidate_cycles': 5,
                         'observed_at_unix_ns': 1796343612757886000, 'policy_ref': policy_ref,
                         'diagnosis_refs': diagnosis_refs}
        if mutate:
            mutate(authorization)
        authorization_ref = save(f'.state/{prefix}-authorization.json', authorization)
        return authorization_ref

    def test_recovery_authorization_allows_only_one_bounded_increment(self):
        state = self.root / 'recovery.jsonl'
        record_transition(self.workflow, state, None, 'recovery-candidate',
                          {'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': 'owner'})
        for index in range(3):
            head = workflow_status(self.workflow, state)['head']
            record_transition(self.workflow, state, head, f'base-repair-{index}',
                              {'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': [f'F-{index}'], 'candidate_hash': self.candidate})
        (self.root / 'src/one.py').write_text('maintenance candidate change\n')
        ref = self.recovery_reference('valid-recovery')
        head = workflow_status(self.workflow, state)['head']
        repair = {'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': ['F-recovery'],
                  'candidate_hash': self.candidate, 'recovery_authorization_ref': ref}
        record_transition(self.workflow, state, head, 'authorized-repair', repair)
        changed_candidate = candidate_fingerprint(self.workflow, self.root)
        record_transition(self.workflow, state, workflow_status(self.workflow, state)['head'], 'recovery-next-candidate',
                          {'type': 'candidate', 'candidate_hash': changed_candidate, 'owner_agent_id': 'owner'})
        with self.assertRaises(WorkflowError):
            record_transition(self.workflow, state, workflow_status(self.workflow, state)['head'], 'over-cap',
                              {'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': ['F-extra'], 'candidate_hash': self.candidate})
        with self.assertRaises(WorkflowError):
            record_transition(self.workflow, state, workflow_status(self.workflow, state)['head'], 'reuse-auth', repair)
        self.assertEqual(len([r for r in state.read_text().splitlines() if '"type":"repair"' in r]), 4)

    def test_recovery_authorization_rejects_bad_binding_and_excess_ceiling(self):
        mutations = [
            ('wrong-workflow', lambda a: a.update(workflow_hash='0' * 64)),
            ('wrong-owner', lambda a: a.update(owner_agent_id='other')),
            ('same-orchestrator', lambda a: a.update(orchestrator_id='owner')),
            ('wrong-candidate', lambda a: a.update(diagnosed_candidate_hash='0' * 64)),
            ('too-many-repairs', lambda a: a.update(approved_repair_limit=5, maximum_candidate_cycles=6)),
            ('wrong-prior', lambda a: a.update(prior_repair_limit=2)),
            ('bad-orchestrator-type', lambda a: a.update(orchestrator_id=[])),
            ('bad-limit-type', lambda a: a.update(prior_repair_limit=True)),
            ('bad-diagnosis-list-type', lambda a: a.update(diagnosis_refs=None)),
            ('passed-diagnosis', lambda a: None),
        ]
        for name, mutation in mutations:
            with self.subTest(name=name):
                state = self.root / f'{name}.jsonl'
                record_transition(self.workflow, state, None, f'{name}-candidate',
                                  {'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': 'owner'})
                for index in range(3):
                    record_transition(self.workflow, state, workflow_status(self.workflow, state)['head'], f'{name}-repair-{index}',
                                      {'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': [f'F-{index}'], 'candidate_hash': self.candidate})
                diagnosis_mutation = (lambda diagnosis: diagnosis.update(passed=True)) if name == 'passed-diagnosis' else None
                ref = self.recovery_reference(name, mutation, diagnosis_mutation)
                before = state.read_bytes()
                event = {'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': ['F-recovery'],
                         'candidate_hash': self.candidate, 'recovery_authorization_ref': ref}
                with self.assertRaises(WorkflowError):
                    record_transition(self.workflow, state, workflow_status(self.workflow, state)['head'], f'{name}-authorized', event)
                self.assertEqual(state.read_bytes(), before)

    def test_recovery_reference_type_and_digest_are_checked_before_state_write(self):
        state = self.root / 'bad-recovery-ref.jsonl'
        record_transition(self.workflow, state, None, 'ref-candidate',
                          {'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': 'owner'})
        for reference in (None, [], {}, {'path': '.state/a.json', 'sha256': []}):
            event = {'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': ['F'],
                     'candidate_hash': self.candidate, 'recovery_authorization_ref': reference}
            with self.subTest(reference=reference):
                with self.assertRaises(WorkflowError):
                    record_transition(self.workflow, state, workflow_status(self.workflow, state)['head'], 'bad-ref', event)
        self.assertEqual(len(state.read_text().splitlines()), 1)

    def test_recovery_authorization_rejects_tampered_content_digest(self):
        state = self.root / 'tampered-recovery.jsonl'
        record_transition(self.workflow, state, None, 'tampered-candidate',
                          {'type': 'candidate', 'candidate_hash': self.candidate, 'owner_agent_id': 'owner'})
        for index in range(3):
            record_transition(self.workflow, state, workflow_status(self.workflow, state)['head'], f'tampered-base-{index}',
                              {'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': [f'F-{index}'], 'candidate_hash': self.candidate})
        reference = self.recovery_reference('tampered')
        reference['sha256'] = '0' * 64
        event = {'type': 'repair', 'owner_agent_id': 'owner', 'finding_ids': ['F-recovery'],
                 'candidate_hash': self.candidate, 'recovery_authorization_ref': reference}
        before = state.read_bytes()
        with self.assertRaises(WorkflowError):
            record_transition(self.workflow, state, workflow_status(self.workflow, state)['head'], 'tampered-attempt', event)
        self.assertEqual(state.read_bytes(), before)

    def test_unchanged_pilot_approval_loads_and_reports_stale_runtime_evidence(self):
        # Preserve the approved workflow and journal while the runtime changes.
        journal = self.root / 'runtime-upgrade.jsonl'
        with patch('ub_execute.workflow_v2.checks._runtime_digest', return_value={'engine': 'previous-release'}):
            candidate = candidate_fingerprint(self.workflow, self.root)
            record_transition(self.workflow, journal, None, 'previous-candidate',
                              {'type': 'candidate', 'candidate_hash': candidate, 'owner_agent_id': 'owner'})
            evidence = run_check(self.workflow, 'core', self.root, log_dir=self.root / 'previous-logs')
            head = workflow_status(self.workflow, journal)['head']
            record_transition(self.workflow, journal, head, 'previous-check', {'type': 'check', 'evidence': evidence})
        before = journal.read_bytes()
        with patch('ub_execute.workflow_v2.checks._runtime_digest', return_value={'engine': 'current-release'}):
            status = workflow_status(self.workflow, journal)
        self.assertFalse(status['required_gates']['candidate_current'])
        self.assertTrue(any('stale' in blocker.lower() for blocker in status['blockers']))
        self.assertEqual(journal.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
