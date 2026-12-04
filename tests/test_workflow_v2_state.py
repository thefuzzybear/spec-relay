import tempfile
import unittest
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


if __name__ == '__main__':
    unittest.main()
