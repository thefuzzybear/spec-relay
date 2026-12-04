"""Append-only cooperative workflow state with candidate-bound gates."""
import fcntl
import json
from pathlib import Path

from .checks import _fingerprints, _parse_report, candidate_fingerprint
from .compile import validate_compiled_workflow
from .contracts import WorkflowError, canonical_bytes, digest_json, filesystem_path, normalized_repo_path, sha256, strict_loads


def _read(path, workflow_hash):
    records = []
    if not path.exists():
        return records
    previous = None
    for index, line in enumerate(path.read_bytes().splitlines(), 1):
        try:
            record = strict_loads(line)
        except ValueError as exc:
            raise WorkflowError("Transition journal contains invalid JSON") from exc
        if not isinstance(record, dict):
            raise WorkflowError("Transition journal row must be an object")
        required = {'sequence', 'previous_hash', 'workflow_hash', 'idempotency_key', 'payload_hash', 'event', 'record_hash'}
        if set(record) != required or type(record['sequence']) is not int or not isinstance(record['idempotency_key'], str) or not record['idempotency_key'] or not isinstance(record['event'], dict):
            raise WorkflowError("Transition journal row fields are invalid")
        for field in ('workflow_hash', 'payload_hash', 'record_hash'):
            if not isinstance(record[field], str):
                raise WorkflowError("Transition journal digest fields are invalid")
        if record['previous_hash'] is not None and not isinstance(record['previous_hash'], str):
            raise WorkflowError("Transition journal previous hash is invalid")
        _validate_event_types(record['event'])
        expected = dict(record)
        claimed = expected.pop('record_hash', None)
        if record.get('sequence') != index or record.get('previous_hash') != previous or record.get('workflow_hash') != workflow_hash or claimed != digest_json(expected):
            raise WorkflowError("Transition journal hash chain is invalid")
        previous = claimed
        records.append(record)
    return records


def _head(records):
    return records[-1]['record_hash'] if records else None


def _event_hash(event):
    return digest_json(event)


def _check_evidence(workflow, evidence, root, candidate):
    if not isinstance(evidence, dict) or evidence.get('schema') != 'workflow-v2-check-evidence' or type(evidence.get('version')) is not int or evidence.get('version') != 1:
        return False
    required = {'schema', 'version', 'check_id', 'candidate_hash', 'status', 'exit_code', 'timed_out', 'duration_ns', 'fingerprints_before', 'fingerprints_after', 'evidence_valid', 'report', 'raw_log', 'evidence_hash'}
    if set(evidence) != required or not isinstance(evidence.get('check_id'), str) or type(evidence.get('timed_out')) is not bool or type(evidence.get('evidence_valid')) is not bool:
        return False
    if evidence.get('exit_code') is not None and type(evidence.get('exit_code')) is not int:
        return False
    if type(evidence.get('duration_ns')) is not int or evidence['duration_ns'] < 0 or not isinstance(evidence.get('report'), dict):
        return False
    if not isinstance(evidence.get('fingerprints_before'), dict) or not isinstance(evidence.get('fingerprints_after'), dict):
        return False
    supplied = dict(evidence)
    claimed = supplied.pop('evidence_hash', None)
    if claimed != digest_json(supplied) or not isinstance(evidence.get('status'), str) or evidence.get('status') not in {'passed', 'blocked'}:
        return False
    if evidence.get('candidate_hash') != candidate or evidence.get('fingerprints_before') != evidence.get('fingerprints_after'):
        return False
    check = next((item for item in workflow['input']['checks'] if item['id'] == evidence.get('check_id')), None)
    if check is None or evidence.get('fingerprints_after') != _fingerprints(workflow, check, root):
        return False
    log = evidence.get('raw_log')
    if not isinstance(log, dict) or not isinstance(log.get('path'), str) or not isinstance(log.get('sha256'), str):
        return False
    log_path = Path(log['path'])
    resolved_log = log_path.resolve()
    try:
        mode = log_path.stat().st_mode
    except OSError:
        return False
    if root not in resolved_log.parents or log_path.is_symlink() or mode & 0o277:
        return False
    try:
        raw_log = log_path.read_bytes()
        if sha256(raw_log) != log['sha256']:
            return False
    except OSError:
        return False
    output = raw_log.decode('utf-8', errors='replace')
    if evidence.get('timed_out'):
        return evidence.get('report') == {'reason': 'timeout'} and evidence.get('status') == 'blocked'
    passed, report = _parse_report(check, output, evidence.get('exit_code'))
    expected_status = 'passed' if passed and evidence.get('evidence_valid') is True else 'blocked'
    return report == evidence.get('report') and evidence.get('status') == expected_status


def _review_artifact(event, root):
    ref = event.get('report_ref')
    if not isinstance(ref, dict) or set(ref) != {'path', 'sha256'}:
        return False
    try:
        path = normalized_repo_path(ref['path'], 'review report path')
        target = root / path
        if target.is_symlink() or root not in target.resolve().parents or not target.is_file() or target.stat().st_mode & 0o077:
            return False
        if target.stat().st_size > 1_048_576:
            return False
        raw = target.read_bytes()
        if sha256(raw) != ref['sha256']:
            return False
        artifact = strict_loads(raw)
    except (OSError, WorkflowError):
        return False
    role = event.get('role', 'terra_adversarial')
    if not isinstance(artifact, dict) or type(artifact.get('version')) is not int:
        return False
    expected = {'schema': 'workflow-v2-review-report', 'version': 1, 'candidate_hash': event.get('candidate_hash'),
                'role': role, 'agent_id': event.get('agent_id'), 'passed': event.get('passed'),
                'requested_model': event.get('requested_model'), 'reported_model': event.get('reported_model'),
                'report_source': event.get('report_source'), 'cost': event.get('cost'), 'finding_ids': event.get('finding_ids', [])}
    return artifact == expected


def _state_view(workflow, path, records, root):
    current = candidate_fingerprint(workflow, root)
    owner = None
    candidate_event = None
    for item in records:
        event = item['event']
        if event.get('type') == 'candidate':
            candidate_event, owner = event, event['owner_agent_id']
    candidate_is_current = bool(candidate_event and candidate_event.get('candidate_hash') == current)
    checks = {}
    reviews = {}
    terra = None
    repairs = []
    walkthrough = None
    blockers = []
    for item in records:
        event = item['event']
        evidence = event.get('evidence')
        bound_candidate = event.get('candidate_hash') or (evidence.get('candidate_hash') if isinstance(evidence, dict) else None)
        if not candidate_is_current or bound_candidate != current:
            continue
        if event.get('type') == 'check':
            evidence = event.get('evidence')
            if _check_evidence(workflow, evidence, root, current):
                checks[evidence['check_id']] = evidence
        elif event.get('type') == 'luna_review':
            if _review_artifact(event, root):
                reviews[event['role']] = event
        elif event.get('type') == 'terra_review':
            if _review_artifact(event, root):
                terra = event
        elif event.get('type') == 'repair':
            repairs.append(event)
        elif event.get('type') == 'walkthrough':
            walkthrough = event
    if not candidate_event:
        blockers.append("No implementation candidate is recorded.")
    elif not candidate_is_current:
        blockers.append("The recorded candidate is stale because owned inputs changed.")
    required_checks = {item['id'] for item in workflow['input']['checks']}
    passing_checks = {check_id for check_id, item in checks.items() if item.get('status') == 'passed' and item.get('evidence_valid') is True}
    for check_id in sorted(required_checks - passing_checks):
        if check_id in checks:
            blockers.append(f"Latest evidence for check {check_id} is blocked.")
        else:
            blockers.append(f"Required check {check_id} lacks fresh passing evidence.")
    roles = workflow['input']['routing']['luna_review_roles']
    for role in roles:
        if role not in reviews or not reviews[role].get('passed'):
            blockers.append(f"Luna review {role} lacks a passing current report.")
    identities = [reviews[role]['agent_id'] for role in roles if role in reviews]
    if owner and owner in identities:
        blockers.append("The implementation owner cannot review the candidate.")
    if len(identities) != len(set(identities)):
        blockers.append("Luna reviewer identities must be distinct.")
    if terra is None or not terra.get('passed'):
        blockers.append("Terra review lacks a passing current report.")
    elif terra['agent_id'] == owner or terra['agent_id'] in identities:
        blockers.append("Terra identity must differ from the owner and all Luna reviewers.")
    if workflow['input']['walkthrough']['required'] and (walkthrough is None or walkthrough.get('passed') is not True):
        blockers.append("Required app walkthrough lacks passing current evidence.")
    failed_luna = [reviews[role] for role in roles if role in reviews and reviews[role].get('passed') is False]
    failed_checks = [item for item in checks.values() if item.get('status') == 'blocked']
    failed_terra = terra if terra is not None and terra.get('passed') is False else None
    repair_findings = []
    for item in failed_luna:
        repair_findings.append({'source': 'luna_review', 'id': item['role'], 'finding_ids': item.get('finding_ids', []), 'evidence_ref': item['report_ref']})
    for item in failed_checks:
        repair_findings.append({'source': 'check', 'id': item['check_id'], 'finding_ids': item.get('finding_ids') or [f"CHECK-{item['check_id']}"],
                                'reason': item.get('report', {}).get('reason'), 'evidence_ref': item['raw_log'], 'evidence_hash': item['evidence_hash']})
    if failed_terra:
        repair_findings.append({'source': 'terra_review', 'id': 'terra_adversarial', 'finding_ids': failed_terra.get('finding_ids', []), 'evidence_ref': failed_terra['report_ref']})
    gates = {
        'candidate_current': candidate_is_current,
        'required_checks_pass': required_checks <= passing_checks,
        'five_luna_reviews_pass': len(roles) == len(reviews) and all(reviews.get(role, {}).get('passed') for role in roles),
        'terra_review_pass': bool(terra and terra.get('passed')),
        'walkthrough_pass': not workflow['input']['walkthrough']['required'] or bool(walkthrough and walkthrough.get('passed')),
    }
    complete = all(gates.values()) and not blockers
    next_action = ('record_candidate' if not candidate_event else
                   'refresh_candidate' if not candidate_is_current else
                   'repair' if failed_checks or failed_luna or failed_terra else
                   'run_required_checks' if not gates['required_checks_pass'] else
                   'obtain_luna_reviews' if roles and any(role not in reviews for role in roles) else
                   'record_walkthrough' if not gates['walkthrough_pass'] else
                   'obtain_terra_review' if not gates['terra_review_pass'] else 'complete')
    return {'schema': 'workflow-v2-status', 'version': 1, 'workflow_id': workflow['workflow_id'], 'head': _head(records),
            'candidate': current, 'recorded_candidate': candidate_event.get('candidate_hash') if candidate_event else None,
            'owner_agent_id': owner, 'blockers': blockers, 'required_gates': gates,
            'evidence_freshness': {'checks': {key: item['status'] for key, item in checks.items()}, 'candidate_current': candidate_is_current},
            'missing_luna_roles': [role for role in roles if role not in reviews],
            'failed_luna_roles': [event['role'] for event in failed_luna], 'repair_findings': repair_findings,
            'complete': complete, 'repair_owner_agent_id': owner, 'next_permitted_action': next_action}


def workflow_status(workflow, state_path):
    """Read the journal and current inputs. Never create or update state."""
    root = validate_compiled_workflow(workflow)
    path = Path(filesystem_path(state_path, 'Workflow state path'))
    if path.is_symlink() or (path.resolve() != root and root not in path.resolve().parents):
        raise WorkflowError("Workflow state path must remain inside the repository")
    records = _read(path, workflow['workflow_hash'])
    return _state_view(workflow, path, records, root)


def _validate_event_types(event):
    """Check public transition primitives before journal or filesystem access."""
    canonical_bytes(event)
    if not isinstance(event, dict) or not isinstance(event.get('type'), str):
        raise WorkflowError("Transition event needs a type")
    kind = event['type']
    string_fields = {
        'candidate': {'candidate_hash', 'owner_agent_id'},
        'luna_review': {'candidate_hash', 'role', 'agent_id', 'requested_model', 'report_source'},
        'terra_review': {'candidate_hash', 'agent_id', 'requested_model', 'report_source'},
        'repair': {'owner_agent_id', 'candidate_hash'},
        'walkthrough': {'candidate_hash', 'artifact_path', 'artifact_sha256'},
    }
    if kind == 'check':
        if set(event) != {'type', 'evidence'} or not isinstance(event['evidence'], dict):
            raise WorkflowError("Check event fields are invalid")
        return
    required = {'candidate': {'type', 'candidate_hash', 'owner_agent_id'},
                'luna_review': {'type', 'candidate_hash', 'role', 'agent_id', 'passed', 'requested_model', 'reported_model', 'report_source', 'cost', 'report_ref', 'finding_ids'},
                'terra_review': {'type', 'candidate_hash', 'agent_id', 'passed', 'requested_model', 'reported_model', 'report_source', 'cost', 'report_ref', 'finding_ids'},
                'repair': {'type', 'owner_agent_id', 'finding_ids', 'candidate_hash'},
                'walkthrough': {'type', 'candidate_hash', 'artifact_path', 'artifact_sha256'}}
    if kind not in required or set(event) != required[kind]:
        raise WorkflowError("Transition event fields are invalid")
    if any(not isinstance(event[field], str) or not event[field].strip() for field in string_fields[kind]):
        raise WorkflowError("Transition identity and string fields must be non-empty strings")
    if kind in {'luna_review', 'terra_review'}:
        if type(event['passed']) is not bool or (event['reported_model'] is not None and not isinstance(event['reported_model'], str)):
            raise WorkflowError("Review result fields have invalid types")
        if event['report_source'] not in {'agent', 'host'} or not (event['cost'] == 'unknown' or type(event['cost']) is int and event['cost'] >= 0):
            raise WorkflowError("Review provenance fields have invalid types")
        if not isinstance(event['finding_ids'], list) or any(not isinstance(item, str) or not item for item in event['finding_ids']):
            raise WorkflowError("Review findings must be string identifiers")
        if not isinstance(event['report_ref'], dict) or set(event['report_ref']) != {'path', 'sha256'} or any(not isinstance(event['report_ref'][key], str) for key in ('path', 'sha256')):
            raise WorkflowError("Review report reference fields are invalid")
    if kind == 'repair' and (not isinstance(event['finding_ids'], list) or any(not isinstance(item, str) or not item for item in event['finding_ids'])):
        raise WorkflowError("Repair findings must be string identifiers")


def _validate_transition(workflow, event, records, root):
    _validate_event_types(event)
    kind = event['type']
    current = candidate_fingerprint(workflow, root)
    view = _state_view(workflow, Path(''), records, root)
    owner = view['owner_agent_id']
    if kind == 'candidate':
        if event['candidate_hash'] != current:
            raise WorkflowError("Candidate event must bind the current file-content hash and an owner")
        if owner and event['owner_agent_id'] != owner:
            raise WorkflowError("Changed candidates must remain with the original implementation owner")
        if owner and event['candidate_hash'] != view['recorded_candidate']:
            prior_candidate_index = max(index for index, record in enumerate(records) if record['event'].get('type') == 'candidate')
            repaired = any(index > prior_candidate_index and record['event'].get('type') == 'repair' and record['event'].get('owner_agent_id') == owner and record['event'].get('candidate_hash') == view['recorded_candidate'] for index, record in enumerate(records))
            if not repaired:
                raise WorkflowError("A changed candidate requires a recorded repair for the original owner")
    elif kind == 'check':
        if set(event) != {'type', 'evidence'} or not _check_evidence(workflow, event['evidence'], root, current) or not view['recorded_candidate'] == current:
            raise WorkflowError("Check transition needs verifiable fresh evidence for the current candidate")
    elif kind == 'luna_review':
        fields = {'type', 'candidate_hash', 'role', 'agent_id', 'passed', 'requested_model', 'reported_model', 'report_source', 'cost', 'report_ref', 'finding_ids'}
        if set(event) != fields or event['candidate_hash'] != current or event['role'] not in workflow['input']['routing']['luna_review_roles'] or not isinstance(event['agent_id'], str) or not event['agent_id'] or type(event['passed']) is not bool:
            raise WorkflowError("Luna report fields or candidate binding are invalid")
        if event['requested_model'] != workflow['input']['routing']['luna_review_model'] or event['report_source'] not in {'agent', 'host'} or not (event['cost'] == 'unknown' or type(event['cost']) is int and event['cost'] >= 0) or (event['reported_model'] is not None and not isinstance(event['reported_model'], str)) or not isinstance(event['finding_ids'], list) or any(not isinstance(item, str) for item in event['finding_ids']) or (not event['passed'] and not event['finding_ids']) or not _review_artifact(event, root):
            raise WorkflowError("Luna report provenance is invalid")
        if not owner or event['agent_id'] == owner:
            raise WorkflowError("Implementation owner cannot review its own candidate")
        for record in records:
            prior = record['event']
            if prior.get('type') == 'luna_review' and prior.get('candidate_hash') == current and (prior.get('role') == event['role'] or prior.get('agent_id') == event['agent_id']):
                raise WorkflowError("Luna review roles and agent identities must be unique")
    elif kind == 'terra_review':
        fields = {'type', 'candidate_hash', 'agent_id', 'passed', 'requested_model', 'reported_model', 'report_source', 'cost', 'report_ref', 'finding_ids'}
        if set(event) != fields or event['candidate_hash'] != current or not isinstance(event['agent_id'], str) or not event['agent_id'] or type(event['passed']) is not bool:
            raise WorkflowError("Terra report fields or candidate binding are invalid")
        status = _state_view(workflow, Path(''), records, root)
        if not status['required_gates']['required_checks_pass'] or not status['required_gates']['five_luna_reviews_pass']:
            raise WorkflowError("Terra review cannot start before checks and five Luna reviews pass")
        if event['requested_model'] != workflow['input']['routing']['terra_adversarial_model'] or event['report_source'] not in {'agent', 'host'} or not (event['cost'] == 'unknown' or type(event['cost']) is int and event['cost'] >= 0) or (event['reported_model'] is not None and not isinstance(event['reported_model'], str)) or not isinstance(event['finding_ids'], list) or any(not isinstance(item, str) for item in event['finding_ids']) or (not event['passed'] and not event['finding_ids']) or not _review_artifact(event, root):
            raise WorkflowError("Terra report provenance is invalid")
        identities = {r['event']['agent_id'] for r in records if r['event'].get('type') == 'luna_review' and r['event'].get('candidate_hash') == current}
        if not owner or event['agent_id'] == owner or event['agent_id'] in identities:
            raise WorkflowError("Terra identity must differ from the owner and all Luna reviewers")
    elif kind == 'repair':
        if set(event) != {'type', 'owner_agent_id', 'finding_ids', 'candidate_hash'} or event['owner_agent_id'] != owner or event['candidate_hash'] != current or not isinstance(event['finding_ids'], list):
            raise WorkflowError("Repair must route to the original owner")
        if not event['finding_ids'] or any(not isinstance(item, str) or not item for item in event['finding_ids']):
            raise WorkflowError("Repair must include finding identifiers")
        attempts = sum(1 for record in records if record['event'].get('type') == 'repair')
        maximum = min(task['retry_limit'] for task in workflow['input']['tasks'])
        if attempts >= maximum:
            raise WorkflowError("Approved repair limit is exhausted")
    elif kind == 'walkthrough':
        if set(event) != {'type', 'candidate_hash', 'artifact_path', 'artifact_sha256'} or event['candidate_hash'] != current:
            raise WorkflowError("Walkthrough evidence is invalid")
        target = (root / event['artifact_path']).resolve()
        if root not in target.parents or not target.is_file() or sha256(target.read_bytes()) != event['artifact_sha256']:
            raise WorkflowError("Walkthrough artifact is missing or stale")
        artifact = strict_loads(target.read_text(encoding='utf-8'))
        if not isinstance(artifact, dict) or type(artifact.get('version')) is not int or not isinstance(artifact.get('requirement_ids'), list) or any(not isinstance(item, str) for item in artifact['requirement_ids']):
            raise WorkflowError("Walkthrough artifact fields are invalid")
        required_ids = {item['id'] for item in workflow['input']['requirements']}
        if set(artifact) != {'schema', 'version', 'candidate_hash', 'passed', 'requirement_ids'} or artifact['schema'] != 'workflow-v2-walkthrough' or artifact['version'] != 1 or artifact['candidate_hash'] != current or artifact['passed'] is not True or not required_ids <= set(artifact['requirement_ids']):
            raise WorkflowError("Walkthrough artifact does not cover the current acceptance requirements")
    else:
        raise WorkflowError("Unsupported transition type")


def record_transition(workflow, state_path, expected_head, idempotency_key, event):
    """Append one compare-and-swap transition. Replays are exact-payload only."""
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        raise WorkflowError("Idempotency key must be a non-empty string")
    _validate_event_types(event)
    if expected_head is not None and (not isinstance(expected_head, str) or len(expected_head) != 64 or any(char not in '0123456789abcdef' for char in expected_head)):
        raise WorkflowError("Expected journal head must be a SHA-256 digest or null")
    root = validate_compiled_workflow(workflow)
    path = Path(filesystem_path(state_path, 'Workflow state path'))
    if path.is_symlink() or (path.resolve() != root and root not in path.resolve().parents):
        raise WorkflowError("Workflow state path must remain inside the repository")
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_suffix(path.suffix + '.lock')
    if lock_path.is_symlink():
        raise WorkflowError("Workflow lock path cannot be a symlink")
    with lock_path.open('a+b') as lock:
        import os
        os.chmod(lock_path, 0o600)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        records = _read(path, workflow['workflow_hash'])
        payload_hash = _event_hash(event)
        for record in records:
            if record['idempotency_key'] == idempotency_key:
                if record['payload_hash'] != payload_hash:
                    raise WorkflowError("Idempotency key was reused with a changed payload")
                return {'sequence': record['sequence'], 'head': record['record_hash']}
        actual_head = _head(records)
        if actual_head != expected_head:
            raise WorkflowError("Transition head is stale")
        _validate_transition(workflow, event, records, root)
        body = {'sequence': len(records) + 1, 'previous_hash': actual_head, 'workflow_hash': workflow['workflow_hash'], 'idempotency_key': idempotency_key,
                'payload_hash': payload_hash, 'event': event}
        record = dict(body, record_hash=digest_json(body))
        with path.open('ab') as stream:
            import os
            os.chmod(path, 0o600)
            stream.write(canonical_bytes(record) + b'\n')
            stream.flush()
            os.fsync(stream.fileno())
        return {'sequence': record['sequence'], 'head': record['record_hash']}
