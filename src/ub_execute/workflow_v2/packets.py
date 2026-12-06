"""Deterministic implementation and repair packets."""
from pathlib import Path

from .checks import candidate_fingerprint
from .compile import validate_compiled_workflow
from .contracts import WorkflowError, digest_json, string


def _limits(task):
    return {'retry_limit': task['retry_limit'], 'resource_ceiling': task['resource_ceiling']}


def _evidence_blockers(workflow, candidate_revision, evidence):
    from .state import _check_evidence
    root = Path(workflow['repository_root'])
    required = {item['id'] for item in workflow['input']['checks']}
    by_id = {item.get('check_id'): item for item in evidence if isinstance(item, dict)}
    blockers = []
    for check_id in sorted(required):
        item = by_id.get(check_id)
        if item is None:
            blockers.append(f"Required check {check_id} has no evidence.")
        else:
            valid = item.get('status') == 'passed' and item.get('candidate_hash') == candidate_revision and item.get('evidence_valid') is True and _check_evidence(workflow, item, root, candidate_revision)
            if not valid:
                blockers.append(f"Required check {check_id} has stale or failed evidence.")
    return blockers


def build_task_packet(workflow, task_id, candidate_revision, evidence=None, *, discovery_context=None):
    root = validate_compiled_workflow(workflow)
    string(task_id, 'Task id')
    string(candidate_revision, 'Candidate revision')
    if evidence is not None and not isinstance(evidence, list):
        raise WorkflowError("Evidence must be a list")
    task = next((item for item in workflow['input']['tasks'] if item['id'] == task_id), None)
    if task is None:
        raise WorkflowError("Unknown task id")
    evidence = evidence or []
    blockers = _evidence_blockers(workflow, candidate_revision, evidence)
    if candidate_revision != candidate_fingerprint(workflow, root):
        blockers.append("Candidate revision does not match current input fingerprints.")
    tests = [item for item in workflow['input']['tests'] if item['id'] in task['test_ids']]
    packet = {
        'schema': 'workflow-v2-task-packet', 'version': 1, 'workflow_id': workflow['workflow_id'],
        'workflow_hash': workflow['workflow_hash'], 'repository_root': str(root), 'current_revision': candidate_revision,
        'task': {'id': task['id'], 'description': task['description'], 'requirement_ids': task['requirement_ids'], 'test_ids': task['test_ids']},
        'requirements': [item for item in workflow['input']['requirements'] if item['id'] in task['requirement_ids']],
        'behavior_tests': tests, 'scope': sorted(task['scope']),
        'absolute_write_targets': [str(root / path) for path in sorted(task['scope'])],
        'dependencies': task['depends_on'],
        'context': [item for item in workflow['context_contents'] if item['required']],
        'spec': {'path': workflow['spec_path'], 'sha256': workflow['input']['spec']['sha256'], 'approval_ref': workflow['input']['spec']['approval_ref']},
        'coding_constraints': workflow['input']['constraints'],
        'checks': workflow['input']['checks'],
        'prerequisites': sorted({p for check in workflow['input']['checks'] for p in check['prerequisites']}),
        'limits': _limits(task), 'evidence': evidence, 'evidence_validity': {'valid': not blockers, 'blockers': blockers},
        'blockers': blockers,
    }
    safeguards = workflow['input'].get('safeguards_profile')
    if safeguards is not None:
        task_requirements = set(task['requirement_ids'])
        packet['safeguards'] = {
            'profile_id': safeguards['profile_id'],
            'profile_revision': safeguards['profile_revision'],
            'proof_contracts': [item for item in safeguards['proof_contracts'] if item['requirement_id'] in task_requirements],
            'progress_policy': safeguards['progress'],
            'standards_profiles': [item for item in safeguards['standards_profiles'] if task_id in item['task_ids']],
            'required_action': 'Run and record proof, progress, and standards checks before review.',
        }
    if discovery_context is not None:
        packet['discovery_context'] = discovery_context
    packet['packet_hash'] = digest_json(packet)
    return packet


def build_repair_packet(workflow, task_id, candidate_revision, state_path, findings, evidence=None):
    from .defaults import effective_state_workflow
    from .state import _read, workflow_status
    root = Path(workflow['repository_root'])
    status = workflow_status(workflow, state_path)
    records = _read(Path(state_path), workflow['workflow_hash'])
    effective = effective_state_workflow(workflow, records, root)
    base = build_task_packet(effective, task_id, candidate_revision, evidence)
    original_owner_id = status.get('owner_agent_id')
    task = next((item for item in workflow['input']['tasks'] if item['id'] == task_id), None)
    if task is None:
        raise WorkflowError("Unknown task id")
    if not original_owner_id or status.get('recorded_candidate') != candidate_revision or status.get('candidate') != candidate_revision:
        raise WorkflowError("Repair must use the recorded owner and current candidate")
    if not isinstance(findings, list):
        raise WorkflowError("Findings must be a list")
    if not findings:
        raise WorkflowError("Repair packet needs at least one actionable finding")
    normalized = []
    seen = set()
    for finding in findings:
        if not isinstance(finding, dict) or set(finding) != {'id', 'severity', 'summary', 'reproducer', 'expected_behavior', 'requirement_ids', 'test_ids', 'evidence_ref', 'prior_failed_approaches', 'decision_refs'}:
            raise WorkflowError("Finding has missing or unknown fields")
        if not isinstance(finding['id'], str) or not finding['id'] or finding['id'] in seen or not isinstance(finding['severity'], str) or finding['severity'] not in {'critical', 'high', 'medium', 'low'}:
            raise WorkflowError("Finding identity or severity is invalid")
        seen.add(finding['id'])
        for field in ('summary', 'reproducer', 'expected_behavior', 'evidence_ref'):
            if not isinstance(finding[field], str) or not finding[field].strip():
                raise WorkflowError("Finding facts and private evidence reference must be non-empty strings")
        for field in ('requirement_ids', 'test_ids', 'prior_failed_approaches', 'decision_refs'):
            if not isinstance(finding[field], list) or any(not isinstance(item, str) or not item for item in finding[field]):
                raise WorkflowError("Finding references and prior approaches must be string lists")
        if not finding['requirement_ids'] or not finding['test_ids'] or not set(finding['requirement_ids']) <= set(task['requirement_ids']) or not set(finding['test_ids']) <= set(task['test_ids']):
            raise WorkflowError("Finding references are outside this task")
        if not isinstance(finding['evidence_ref'], str) or not finding['evidence_ref']:
            raise WorkflowError("Finding needs a private evidence reference")
        normalized.append(dict(finding))
    normalized.sort(key=lambda item: item['id'])
    packet = {
        'schema': 'workflow-v2-repair-packet', 'version': 1, 'workflow_id': workflow['workflow_id'],
        'workflow_hash': workflow['workflow_hash'], 'repository_root': base['repository_root'], 'current_revision': candidate_revision,
        'owner_agent_id': original_owner_id,
        'task': {'id': task['id'], 'description': task['description'], 'requirement_ids': task['requirement_ids'], 'test_ids': task['test_ids']},
        'scope': base['scope'], 'absolute_write_targets': base['absolute_write_targets'],
        'requirements': base['requirements'], 'behavior_tests': base['behavior_tests'], 'dependencies': base['dependencies'],
        'context': base['context'], 'spec': base['spec'],
        'coding_constraints': base['coding_constraints'], 'checks': base['checks'],
        'prerequisites': base['prerequisites'], 'limits': base['limits'], 'findings': normalized,
        'evidence': evidence or [], 'evidence_validity': base['evidence_validity'], 'blockers': base['blockers'],
    }
    packet['packet_hash'] = digest_json(packet)
    return packet
