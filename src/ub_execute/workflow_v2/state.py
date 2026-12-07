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


def _progress_history(workflow, records, *, include_check_failures=False):
    """Add deterministic failure outcomes for blocked checks in adopted runs."""
    if not include_check_failures:
        return [record['event'] for record in records if record['event'].get('type') in
                {'candidate', 'progress_outcome', 'progress_recovery'}]
    derived_by_index = _derived_check_outcomes(workflow, records)
    check_evidence = {item['outcome']['evidence_sha256'] for item in derived_by_index.values()}
    events = []
    for index, record in enumerate(records):
        event = record['event']
        if event.get('type') in {'candidate', 'progress_recovery'}:
            events.append(event)
        elif event.get('type') == 'progress_outcome':
            if event['outcome'].get('evidence_sha256') not in check_evidence:
                events.append(event)
        elif index in derived_by_index:
            events.append(derived_by_index[index])
    return events


def _derived_check_outcomes(workflow, records):
    """Return canonical progress outcomes keyed by their blocked check row."""
    stable_inputs = digest_json({'spec': workflow['input']['spec']['sha256'],
                                 'context': [[item['id'], item['sha256']] for item in workflow['input']['context']],
                                 'requirements': [[item['id'], item['statement']] for item in workflow['input']['requirements']]})
    check_map = {item['id']: item for item in workflow['input']['checks']}
    test_id = workflow['input']['tests'][0]['id']
    outcomes = {}
    for index, record in enumerate(records):
        event = record['event']
        if event.get('type') == 'check':
            evidence = event.get('evidence', {})
            if evidence.get('status') != 'blocked':
                continue
            check = check_map.get(evidence.get('check_id'))
            if check is None:
                continue
            reason = evidence.get('report', {}).get('reason', 'failed')
            finding = f"CHECK-{check['id']}:{reason}"
            outcome = {'input_fingerprint': stable_inputs, 'candidate_hash': evidence.get('candidate_hash', 'historical'),
                       'runner_id': check['id'], 'environment_fingerprint': evidence.get('fingerprints_after', {}).get('environment', 'unknown'),
                       'classification': 'tool', 'test_id': test_id, 'finding_ids': [finding],
                       'strategy_fingerprint': digest_json({'argv': check['argv'], 'environment': check['environment']}),
                       'evidence_sha256': evidence.get('evidence_hash', digest_json(evidence))}
            outcomes[index] = {'type': 'progress_outcome', 'candidate_hash': outcome['candidate_hash'],
                               'outcome': outcome}
    return outcomes


def _check_progress_history(workflow, records):
    """Project check failures without manual outcomes that can reset the streak."""
    derived_by_index = _derived_check_outcomes(workflow, records)
    events = []
    for index, record in enumerate(records):
        event = record['event']
        if event.get('type') in {'candidate', 'progress_recovery'}:
            events.append(event)
        elif index in derived_by_index:
            events.append(derived_by_index[index])
    return events


def _adopted_progress_results(workflow, records, candidate_cycles, root, event=None):
    """Evaluate the combined guard and the authoritative check-failure guard."""
    from .progress import evaluate_progress
    suffix = [event] if event is not None else []
    combined = evaluate_progress(workflow, _progress_history(workflow, records, include_check_failures=True) + suffix,
                                 candidate_cycles, root)
    check_only = evaluate_progress(workflow, _check_progress_history(workflow, records) + suffix,
                                   candidate_cycles, root)
    return {'combined': combined, 'check': check_only}


def _adopted_progress_summary(results):
    """Keep the existing progress result shape and prioritize blocked checks."""
    combined, check_only = results['combined'], results['check']
    primary = check_only if not check_only['clear'] else combined
    blockers = []
    for result in (check_only, combined):
        if not result['clear']:
            for blocker in result['blockers']:
                if blocker not in blockers:
                    blockers.append(blocker)
    return {**primary, 'clear': combined['clear'] and check_only['clear'], 'blockers': blockers,
            'repeated_outcome_fingerprint': (check_only.get('repeated_outcome_fingerprint')
                                             if not check_only['clear'] else
                                             combined.get('repeated_outcome_fingerprint'))}


def _check_evidence(workflow, evidence, root, candidate):
    if isinstance(evidence, dict) and evidence.get('version') == 2:
        return _check_evidence_v2(workflow, evidence, root, candidate)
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
    from .frozen_workflow import physical_read_path
    try:
        log_path = physical_read_path(workflow, log['path'], root)
    except WorkflowError:
        return False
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


def _check_evidence_v2(workflow, evidence, root, candidate):
    """Reparse version 2 evidence from its separate immutable streams."""
    if (evidence.get('schema') != 'workflow-v2-check-evidence' or type(evidence.get('version')) is not int or
            evidence.get('version') != 2):
        return False
    required = {'schema', 'version', 'check_id', 'candidate_hash', 'status', 'exit_code', 'timed_out',
                'duration_ns', 'fingerprints_before', 'fingerprints_after', 'evidence_valid', 'report',
                'raw_logs', 'stream_truncated', 'evidence_hash'}
    if (set(evidence) != required or not isinstance(evidence.get('check_id'), str) or
            type(evidence.get('timed_out')) is not bool or type(evidence.get('evidence_valid')) is not bool or
            evidence.get('exit_code') is not None and type(evidence.get('exit_code')) is not int or
            type(evidence.get('duration_ns')) is not int or evidence['duration_ns'] < 0 or
            not isinstance(evidence.get('report'), dict) or not isinstance(evidence.get('fingerprints_before'), dict) or
            not isinstance(evidence.get('fingerprints_after'), dict)):
        return False
    supplied = dict(evidence)
    claimed = supplied.pop('evidence_hash', None)
    if claimed != digest_json(supplied) or evidence.get('status') not in {'passed', 'blocked'}:
        return False
    if evidence.get('candidate_hash') != candidate or evidence.get('fingerprints_before') != evidence.get('fingerprints_after'):
        return False
    check = next((item for item in workflow['input']['checks'] if item['id'] == evidence['check_id']), None)
    if check is None or evidence['fingerprints_after'] != _fingerprints(workflow, check, root):
        return False
    logs, truncated = evidence.get('raw_logs'), evidence.get('stream_truncated')
    if (not isinstance(logs, dict) or set(logs) != {'stdout', 'stderr'} or
            not isinstance(truncated, dict) or set(truncated) != {'stdout', 'stderr'} or
            any(type(value) is not bool for value in truncated.values())):
        return False
    from .frozen_workflow import physical_read_path
    stream_data = {}
    for name in ('stdout', 'stderr'):
        item = logs[name]
        if not isinstance(item, dict) or set(item) != {'path', 'sha256'} or not all(isinstance(item.get(key), str) for key in item):
            return False
        try:
            path = physical_read_path(workflow, item['path'], root)
            resolved = path.resolve()
            mode = path.stat().st_mode
            if Path(root).resolve() not in resolved.parents or path.is_symlink() or mode & 0o277:
                return False
            data = path.read_bytes()
        except (WorkflowError, OSError):
            return False
        if len(data) > 65536 or sha256(data) != item['sha256']:
            return False
        stream_data[name] = data
    if evidence['timed_out']:
        return evidence['report'] == {'reason': 'timeout'} and evidence['status'] == 'blocked'
    if any(truncated.values()):
        expected_status = 'blocked'
        return evidence['report'] == {'reason': 'stream_truncated'} and evidence['status'] == expected_status
    passed, report = _parse_report(check, stream_data['stdout'].decode('utf-8', errors='replace'), evidence.get('exit_code'))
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


def _load_recovery_ref(root, reference, label):
    if not isinstance(reference, dict) or set(reference) != {'path', 'sha256'}:
        raise WorkflowError(f"{label} reference fields are invalid")
    path = normalized_repo_path(reference['path'], f"{label} path")
    digest = reference['sha256']
    if not isinstance(digest, str) or len(digest) != 64 or any(char not in '0123456789abcdef' for char in digest):
        raise WorkflowError(f"{label} digest is invalid")
    if Path(path).name != f'{digest}.json':
        raise WorkflowError(f"{label} path is not content-addressed")
    target = root / path
    resolved = target.resolve()
    if target.is_symlink() or root not in resolved.parents or not resolved.is_file() or resolved.stat().st_size > 1_048_576:
        raise WorkflowError(f"{label} file is unsafe or too large")
    raw = resolved.read_bytes()
    if sha256(raw) != digest:
        raise WorkflowError(f"{label} file does not match its digest")
    value = strict_loads(raw)
    if not isinstance(value, dict):
        raise WorkflowError(f"{label} frame must be an object")
    return value


def _validate_recovery_authorization(workflow, event, records, root, owner, attempts):
    reference = event.get('recovery_authorization_ref')
    authorization = _load_recovery_ref(root, reference, 'Recovery authorization')
    fields = {'schema', 'version', 'decision', 'authority', 'workflow_hash', 'owner_agent_id', 'orchestrator_id',
              'diagnosed_candidate_hash', 'prior_repair_limit', 'approved_repair_limit', 'maximum_candidate_cycles',
              'observed_at_unix_ns', 'policy_ref', 'diagnosis_refs'}
    version = authorization.get('version')
    if (authorization.get('schema') != 'workflow-v2-recovery-authorization' or type(version) is not int or
            version not in (1, 2) or set(authorization) != fields | ({'prior_authorization_ref', 'recorded_candidate_hash'} if version == 2 else set())):
        raise WorkflowError("Recovery authorization fields are invalid")
    orchestrator = authorization.get('orchestrator_id')
    diagnosed_candidate = authorization.get('diagnosed_candidate_hash')
    if authorization.get('decision') != 'approved' or authorization.get('authority') != 'orchestrator_with_user_preapproved_budget':
        raise WorkflowError("Recovery authorization is not approved")
    if authorization.get('workflow_hash') != workflow['workflow_hash'] or authorization.get('owner_agent_id') != owner or event.get('owner_agent_id') != owner:
        raise WorkflowError("Recovery authorization does not bind this workflow and owner")
    if not isinstance(orchestrator, str) or not orchestrator.strip() or orchestrator == owner:
        raise WorkflowError("Recovery authorization needs a distinct orchestrator identity")
    if not isinstance(diagnosed_candidate, str) or len(diagnosed_candidate) != 64 or any(char not in '0123456789abcdef' for char in diagnosed_candidate):
        raise WorkflowError("Recovery diagnosis candidate hash is invalid")
    if type(authorization.get('observed_at_unix_ns')) is not int or authorization['observed_at_unix_ns'] < 1:
        raise WorkflowError("Recovery authorization timestamp is invalid")
    policy = _load_recovery_ref(root, authorization.get('policy_ref'), 'Recovery budget policy')
    policy_fields = {'schema', 'version', 'implementation_authorization', 'maximum_candidate_cycles', 'source_kind', 'source_text'}
    if set(policy) != policy_fields or policy.get('schema') != 'workflow-v2-user-budget-policy' or type(policy.get('version')) is not int or policy['version'] != 1:
        raise WorkflowError("Recovery budget policy is invalid")
    if (policy.get('source_kind') != 'user_conversation' or not isinstance(policy.get('source_text'), str) or not policy['source_text'].strip() or
            not isinstance(policy.get('implementation_authorization'), str) or not policy['implementation_authorization'].strip()):
        raise WorkflowError("Recovery budget policy source is invalid")
    if type(policy.get('maximum_candidate_cycles')) is not int or policy['maximum_candidate_cycles'] != 5 or type(authorization['maximum_candidate_cycles']) is not int or authorization['maximum_candidate_cycles'] != 5:
        raise WorkflowError("Recovery authorization exceeds the hard candidate-cycle limit")
    base_limit = min(task['retry_limit'] for task in workflow['input']['tasks'])
    prior_refs = [record['event'].get('recovery_authorization_ref') for record in records
                  if record['event'].get('type') == 'repair' and record['event'].get('recovery_authorization_ref')]
    if version == 1:
        if (type(authorization.get('prior_repair_limit')) is not int or type(authorization.get('approved_repair_limit')) is not int or
                authorization['prior_repair_limit'] != base_limit or authorization['approved_repair_limit'] != base_limit + 1 or
                authorization['approved_repair_limit'] > 4 or attempts != authorization['prior_repair_limit']):
            raise WorkflowError("Recovery authorization must approve one increment at the exhausted baseline")
        if prior_refs:
            raise WorkflowError("Recovery authorization was already used")
    else:
        if len(prior_refs) != 1:
            raise WorkflowError("Version 2 recovery authorization needs exactly one prior authorization")
        prior = _load_recovery_ref(root, authorization.get('prior_authorization_ref'), 'Prior recovery authorization')
        prior_fields = {'schema', 'version', 'decision', 'authority', 'workflow_hash', 'owner_agent_id', 'orchestrator_id',
                        'diagnosed_candidate_hash', 'prior_repair_limit', 'approved_repair_limit',
                        'maximum_candidate_cycles', 'observed_at_unix_ns', 'policy_ref', 'diagnosis_refs'}
        if (set(prior) != prior_fields or prior.get('schema') != 'workflow-v2-recovery-authorization' or
                prior.get('version') != 1 or prior.get('decision') != 'approved' or
                prior.get('authority') != 'orchestrator_with_user_preapproved_budget' or
                prior.get('maximum_candidate_cycles') != 5 or type(prior.get('maximum_candidate_cycles')) is not int or
                type(prior.get('prior_repair_limit')) is not int or prior.get('prior_repair_limit') != base_limit or
                type(prior.get('approved_repair_limit')) is not int or
                authorization.get('prior_authorization_ref') != prior_refs[0] or prior.get('version') != 1 or
                prior.get('workflow_hash') != workflow['workflow_hash'] or prior.get('owner_agent_id') != owner or
                prior.get('policy_ref') != authorization.get('policy_ref') or
                type(authorization.get('prior_repair_limit')) is not int or
                type(authorization.get('approved_repair_limit')) is not int or
                authorization['prior_repair_limit'] != attempts or prior.get('approved_repair_limit') != attempts or
                authorization['approved_repair_limit'] != attempts + 1 or authorization['approved_repair_limit'] > 4 or
                attempts < base_limit or attempts >= 4):
            raise WorkflowError("Version 2 recovery authorization must approve one increment after the prior authorization")
        if sum(1 for record in records if record['event'].get('type') == 'candidate') + 1 > 5:
            raise WorkflowError("Recovery authorization exceeds the hard candidate-cycle limit")
    diagnosis_refs = authorization.get('diagnosis_refs')
    if not isinstance(diagnosis_refs, list) or not diagnosis_refs:
        raise WorkflowError("Recovery authorization needs independent failed diagnoses")
    agents, roles = set(), set()
    for reference in diagnosis_refs:
        diagnosis = _load_recovery_ref(root, reference, 'Recovery diagnosis')
        required = {'schema', 'version', 'candidate_hash', 'role', 'agent_id', 'passed', 'requested_model',
                    'reported_model', 'report_source', 'cost', 'finding_ids'}
        agent_id = diagnosis.get('agent_id')
        role = diagnosis.get('role')
        finding_ids = diagnosis.get('finding_ids')
        if (set(diagnosis) != required or diagnosis.get('schema') != 'workflow-v2-review-report' or
                type(diagnosis.get('version')) is not int or diagnosis['version'] != 1 or
                diagnosis.get('candidate_hash') != diagnosed_candidate or diagnosis.get('passed') is not False or
                not isinstance(agent_id, str) or not agent_id.strip() or agent_id in {owner, orchestrator} or agent_id in agents or
                not isinstance(role, str) or not role.strip() or role in roles or
                not isinstance(diagnosis.get('requested_model'), str) or
                (diagnosis.get('reported_model') is not None and not isinstance(diagnosis.get('reported_model'), str)) or
                not isinstance(diagnosis.get('report_source'), str) or diagnosis['report_source'] not in {'agent', 'host'} or
                not (diagnosis.get('cost') == 'unknown' or type(diagnosis.get('cost')) is int and diagnosis['cost'] >= 0) or
                not isinstance(finding_ids, list) or not finding_ids or any(not isinstance(item, str) or not item for item in finding_ids)):
            raise WorkflowError("Recovery diagnosis is not an independent failed report for the approved candidate")
        agents.add(agent_id)
        roles.add(role)
    recorded_candidate = next((record['event'].get('candidate_hash') for record in reversed(records) if record['event'].get('type') == 'candidate'), None)
    if version == 1:
        if diagnosed_candidate != recorded_candidate or event.get('candidate_hash') != recorded_candidate:
            raise WorkflowError("Recovery authorization does not bind the recorded candidate")
    elif (authorization.get('recorded_candidate_hash') != recorded_candidate or
          event.get('candidate_hash') != recorded_candidate or diagnosed_candidate != candidate_fingerprint(workflow, root)):
        raise WorkflowError("Version 2 recovery diagnosis is stale or does not bind the recorded candidate")


def _current_walkthrough(event, workflow, root, candidate):
    """Recheck the recorded artifact instead of expecting an absent event field."""
    try:
        target = root / event['artifact_path']
        if target.is_symlink() or root not in target.resolve().parents or not target.is_file():
            return None
        raw = target.read_bytes()
        if sha256(raw) != event['artifact_sha256']:
            return None
        artifact = strict_loads(raw.decode('utf-8'))
        required = {item['id'] for item in workflow['input']['requirements']}
        if (not isinstance(artifact, dict) or set(artifact) != {'schema', 'version', 'candidate_hash', 'passed', 'requirement_ids'} or
                artifact['schema'] != 'workflow-v2-walkthrough' or type(artifact['version']) is not int or artifact['version'] != 1 or
                artifact['candidate_hash'] != candidate or artifact['passed'] is not True or
                not isinstance(artifact['requirement_ids'], list) or
                any(not isinstance(item, str) for item in artifact['requirement_ids']) or
                not required <= set(artifact['requirement_ids'])):
            return None
        return {**event, 'passed': True}
    except (OSError, ValueError, KeyError, TypeError, WorkflowError):
        return None


def _state_view(workflow, path, records, root, *, resolve_adoption=True):
    if resolve_adoption:
        from .defaults import _apply_context_refresh, _overlay_from_event, effective_state_workflow
        effective = effective_state_workflow(workflow, records, root)
        if effective is not workflow:
            event = next((row['event'] for row in records if row['event'].get('type') == 'adopt_defaults'), None)
            overlay = _overlay_from_event(workflow, event, root) if event else None
            start = next((row['sequence'] for row in records if row['event'].get('type') == 'adopt_defaults'), 0)
            if overlay is not None:
                for row in records[start:]:
                    kind = row['event'].get('type')
                    if kind == 'amend_native_contracts':
                        from .defaults import _reference
                        artifact = _reference(root, row['event']['artifact_ref'], 'Native amendment')
                        overlay = {**overlay, 'safeguards_profile': artifact['amended_profile'],
                                   'native_amendment': artifact}
                    elif kind == 'refresh_context':
                        overlay = _apply_context_refresh(workflow, row['event'], root, overlay, records)
            return _state_view_effective(effective, path, records, root, overlay)
    return _state_view_effective(workflow, path, records, root)


def _state_view_effective(workflow, path, records, root, overlay=None):
    current = candidate_fingerprint(workflow, root)
    owner = None
    candidate_event = None
    adopted_owner = None
    for item in records:
        event = item['event']
        if event.get('type') == 'adopt_defaults':
            adopted_owner = event.get('owner_agent_id')
        if event.get('type') == 'amend_native_contracts':
            owner = event.get('owner_agent_id')
        if event.get('type') in {'candidate', 'runtime_rebind'}:
            candidate_event, owner = event, event['owner_agent_id']
    if owner is None:
        owner = adopted_owner
    candidate_is_current = bool(candidate_event and candidate_event.get('candidate_hash') == current)
    if candidate_is_current and candidate_event.get('type') == 'runtime_rebind':
        from .runtime_rebind import rebind_review_current
        candidate_is_current = rebind_review_current(candidate_event, root)
    checks = {}
    reviews = {}
    terra = None
    repairs = []
    walkthrough = None
    proof_evidence = {}
    standards_reports = {}
    progress_events = []
    blockers = []
    for item in records:
        event = item['event']
        evidence = event.get('evidence')
        report = event.get('report')
        bound_candidate = (event.get('candidate_hash') or
                           (evidence.get('candidate_hash') if isinstance(evidence, dict) else None) or
                           (report.get('candidate_hash') if isinstance(report, dict) else None))
        if event.get('type') == 'proof_evidence':
            proof = event['evidence']
            if isinstance(proof.get('contract_id'), str) and isinstance(proof.get('phase'), str):
                proof_evidence[(proof['contract_id'], proof['phase'])] = proof
        if event.get('type') in {'candidate', 'progress_outcome', 'progress_recovery'}:
            progress_events.append(event)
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
            walkthrough = _current_walkthrough(event, workflow, root, current)
        elif event.get('type') == 'standards_evidence':
            standards_reports[event['report']['task_id']] = event['report']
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
    adopted = overlay is not None
    if adopted:
        progress_events = _progress_history(workflow, records, include_check_failures=True)
    safeguards_gates = {}
    safeguards_freshness = {}
    if workflow['input'].get('safeguards_profile') is not None:
        from .progress import evaluate_progress
        from .proofs import validate_proof_evidence
        from .standards import check_standards
        proof_result = validate_proof_evidence(workflow, list(proof_evidence.values()), root)
        if not proof_result['valid']:
            blockers.extend(proof_result['blockers'])
        safeguards_gates['proofs_pass'] = proof_result['valid']
        standards_pass = True
        standards_current = {}
        cycle_count = sum(1 for record in records if record['event'].get('type') == 'candidate')
        for task in workflow['input']['tasks']:
            task_report = standards_reports.get(task['id'])
            expected = check_standards(workflow, task['id'], root, list(checks.values()), max(1, cycle_count))
            current_report = (isinstance(task_report, dict) and task_report == expected and
                              task_report.get('candidate_hash') == current and task_report.get('status') == 'passed')
            standards_current[task['id']] = current_report
            standards_pass = standards_pass and current_report
            if not current_report:
                blockers.append(f"Current task-specific standards evidence is missing or blocked for {task['id']}.")
        safeguards_gates['standards_pass'] = standards_pass
        if adopted:
            progress_result = _adopted_progress_summary(
                _adopted_progress_results(workflow, records, cycle_count, root))
        else:
            progress_result = evaluate_progress(workflow, progress_events, cycle_count, root)
        safeguards_gates['progress_clear'] = progress_result['clear']
        if not progress_result['clear']:
            blockers.extend(progress_result['blockers'])
        safeguards_freshness = {'proofs_valid': proof_result['valid'], 'standards_by_task': standards_current,
                                'progress_clear': progress_result['clear'], 'candidate_cycles': cycle_count}
    failed_luna = [reviews[role] for role in roles if role in reviews and reviews[role].get('passed') is False]
    failed_checks = [item for item in checks.values() if item.get('status') == 'blocked']
    failed_terra = terra if terra is not None and terra.get('passed') is False else None
    repair_findings = []
    for item in failed_luna:
        repair_findings.append({'source': 'luna_review', 'id': item['role'], 'finding_ids': item.get('finding_ids', []), 'evidence_ref': item['report_ref']})
    for item in failed_checks:
        repair_findings.append({'source': 'check', 'id': item['check_id'], 'finding_ids': item.get('finding_ids') or [f"CHECK-{item['check_id']}"],
                                'reason': item.get('report', {}).get('reason'),
                                'evidence_ref': item.get('raw_log', item.get('raw_logs')),
                                'evidence_hash': item['evidence_hash']})
    if failed_terra:
        repair_findings.append({'source': 'terra_review', 'id': 'terra_adversarial', 'finding_ids': failed_terra.get('finding_ids', []), 'evidence_ref': failed_terra['report_ref']})
    gates = {
        'candidate_current': candidate_is_current,
        'required_checks_pass': required_checks <= passing_checks,
        'five_luna_reviews_pass': len(roles) == len(reviews) and all(reviews.get(role, {}).get('passed') for role in roles),
        'terra_review_pass': bool(terra and terra.get('passed')),
        'walkthrough_pass': not workflow['input']['walkthrough']['required'] or bool(walkthrough and walkthrough.get('passed')),
    }
    gates.update(safeguards_gates)
    retrieval_pass = True
    if overlay is not None:
        from .defaults import _retrieval_receipt_current, _task_query
        receipt = overlay.get('retrieval_receipt', {})
        retrieval_pass = _retrieval_receipt_current(receipt, root, expected_query=_task_query(workflow, overlay['task_id']),
                         origin_root=workflow['repository_root'] if 'frozen_source' in workflow else None)
        gates['retrieval_pass'] = retrieval_pass
        if not retrieval_pass:
            blockers.append('Current semantic retrieval evidence is missing or invalid.')
    complete = all(gates.values()) and not blockers
    next_action = ('refresh_context' if overlay is not None and not retrieval_pass else
                   'record_candidate' if not candidate_event else
                   'refresh_candidate' if not candidate_is_current else
                   'repair' if failed_checks or failed_luna or failed_terra else
                   'record_proof' if safeguards_gates and not safeguards_gates.get('proofs_pass') else
                   'record_standards' if safeguards_gates and not safeguards_gates.get('standards_pass') else
                   'diagnose_repeated_failure' if safeguards_gates and not safeguards_gates.get('progress_clear') else
                   'run_required_checks' if not gates['required_checks_pass'] else
                   'obtain_luna_reviews' if roles and any(role not in reviews for role in roles) else
                   'record_walkthrough' if not gates['walkthrough_pass'] else
                   'obtain_terra_review' if not gates['terra_review_pass'] else 'complete')
    return {'schema': 'workflow-v2-status', 'version': 1, 'workflow_id': workflow['workflow_id'], 'head': _head(records),
            'candidate': current, 'recorded_candidate': candidate_event.get('candidate_hash') if candidate_event else None,
            'owner_agent_id': owner, 'blockers': blockers, 'required_gates': gates,
            'evidence_freshness': {'checks': {key: item['status'] for key, item in checks.items()}, 'candidate_current': candidate_is_current,
                                   **({'safeguards': safeguards_freshness} if safeguards_freshness else {})},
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
    if kind == 'runtime_rebind':
        from .runtime_rebind import validate_rebind_shape
        validate_rebind_shape(event)
        return
    if kind == 'adopt_defaults':
        required = {'type', 'version', 'base_workflow_hash', 'artifact_ref', 'task_id',
                    'owner_agent_id', 'candidate_hash', 'expected_head'}
        if set(event) != required or type(event.get('version')) is not int or event['version'] != 1:
            raise WorkflowError('Defaults adoption event fields are invalid')
        for field in ('base_workflow_hash',):
            value = event.get(field)
            if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
                raise WorkflowError('Defaults adoption digest fields are invalid')
        candidate = event.get('candidate_hash')
        if candidate is not None and (not isinstance(candidate, str) or len(candidate) != 64 or any(c not in '0123456789abcdef' for c in candidate)):
            raise WorkflowError('Defaults adoption candidate digest is invalid')
        if event.get('expected_head') is not None and (not isinstance(event['expected_head'], str) or len(event['expected_head']) != 64):
            raise WorkflowError('Defaults adoption expected head is invalid')
        if not all(isinstance(event.get(key), str) and event[key].strip() for key in ('task_id', 'owner_agent_id')):
            raise WorkflowError('Defaults adoption identity fields are invalid')
        if not isinstance(event.get('artifact_ref'), dict) or set(event['artifact_ref']) != {'path', 'sha256'}:
            raise WorkflowError('Defaults adoption artifact reference is invalid')
        return
    if kind == 'refresh_context':
        required = {'type', 'version', 'base_workflow_hash', 'artifact_ref', 'owner_agent_id', 'expected_head'}
        if set(event) != required or type(event.get('version')) is not int or event['version'] != 1:
            raise WorkflowError('Context refresh event fields are invalid')
        if not all(isinstance(event.get(key), str) and event[key].strip() for key in ('base_workflow_hash', 'owner_agent_id')):
            raise WorkflowError('Context refresh identity fields are invalid')
        if event.get('expected_head') is not None and (not isinstance(event['expected_head'], str) or len(event['expected_head']) != 64):
            raise WorkflowError('Context refresh expected head is invalid')
        if not isinstance(event.get('artifact_ref'), dict) or set(event['artifact_ref']) != {'path', 'sha256'}:
            raise WorkflowError('Context refresh artifact reference is invalid')
        return
    if kind == 'amend_native_contracts':
        required = {'type', 'version', 'base_workflow_hash', 'artifact_ref', 'owner_agent_id', 'expected_head',
                    'old_profile_sha256', 'new_profile_sha256', 'old_contracts_sha256',
                    'new_contracts_sha256', 'affected_evidence_sha256'}
        if (set(event) != required or type(event.get('version')) is not int or event['version'] != 1 or
                not all(isinstance(event.get(key), str) and event[key].strip()
                        for key in ('base_workflow_hash', 'owner_agent_id', 'old_profile_sha256',
                                    'new_profile_sha256', 'old_contracts_sha256', 'new_contracts_sha256',
                                    'affected_evidence_sha256')) or
                any(len(event[key]) != 64 or any(c not in '0123456789abcdef' for c in event[key])
                    for key in ('base_workflow_hash', 'old_profile_sha256', 'new_profile_sha256',
                                'old_contracts_sha256', 'new_contracts_sha256', 'affected_evidence_sha256')) or
                event.get('expected_head') is not None and not isinstance(event.get('expected_head'), str) or
                not isinstance(event.get('artifact_ref'), dict) or set(event['artifact_ref']) != {'path', 'sha256'}):
            raise WorkflowError('Native amendment transition fields are invalid')
        return
    if kind == 'proof_evidence':
        if set(event) != {'type', 'evidence'} or not isinstance(event['evidence'], dict):
            raise WorkflowError("Proof evidence event fields are invalid")
        return
    if kind == 'standards_evidence':
        if set(event) != {'type', 'report'} or not isinstance(event['report'], dict):
            raise WorkflowError("Standards evidence event fields are invalid")
        return
    if kind == 'progress_outcome':
        if set(event) != {'type', 'candidate_hash', 'outcome'} or not isinstance(event.get('candidate_hash'), str) or not isinstance(event.get('outcome'), dict):
            raise WorkflowError("Progress outcome event fields are invalid")
        from .progress import outcome_fingerprint
        outcome_fingerprint(event['outcome'])
        return
    if kind == 'progress_recovery':
        required = {'type', 'candidate_hash', 'outcome_fingerprint', 'diagnosis_ref', 'strategy_fingerprint', 'discriminating_test_id'}
        if set(event) != required or any(not isinstance(event.get(field), str) or not event[field].strip() for field in ('candidate_hash', 'outcome_fingerprint', 'strategy_fingerprint', 'discriminating_test_id')):
            raise WorkflowError("Progress recovery event fields are invalid")
        reference = event['diagnosis_ref']
        if not isinstance(reference, dict) or set(reference) != {'path', 'sha256'} or any(not isinstance(reference.get(field), str) for field in ('path', 'sha256')):
            raise WorkflowError("Progress diagnosis reference is invalid")
        normalized_repo_path(reference['path'], 'progress diagnosis path')
        return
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
    allowed = dict(required)
    allowed['repair'] = required['repair'] | {'recovery_authorization_ref'}
    if kind not in required or set(event) not in (required[kind], allowed[kind]):
        raise WorkflowError("Transition event fields are invalid")
    if any(not isinstance(event[field], str) or not event[field].strip() for field in string_fields[kind]):
        raise WorkflowError("Transition identity and string fields must be non-empty strings")
    if kind == 'walkthrough':
        normalized_repo_path(event['artifact_path'], 'walkthrough artifact path')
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
    if kind == 'repair' and 'recovery_authorization_ref' in event:
        reference = event['recovery_authorization_ref']
        if not isinstance(reference, dict) or set(reference) != {'path', 'sha256'} or any(not isinstance(reference[key], str) for key in ('path', 'sha256')):
            raise WorkflowError("Recovery authorization reference fields are invalid")
        path = normalized_repo_path(reference['path'], 'recovery authorization path')
        digest = reference['sha256']
        if len(digest) != 64 or any(char not in '0123456789abcdef' for char in digest) or Path(path).name != f'{digest}.json':
            raise WorkflowError("Recovery authorization reference is not content-addressed")


def _validate_transition(workflow, event, records, root):
    _validate_event_types(event)
    kind = event['type']
    current = candidate_fingerprint(workflow, root)
    view = _state_view(workflow, Path(''), records, root)
    owner = view['owner_agent_id']
    if kind == 'adopt_defaults':
        from .defaults import _overlay_from_event
        if any(record['event'].get('type') == 'amend_native_contracts' for record in records):
            raise WorkflowError('Defaults cannot be adopted after a native contract amendment')
        if any(record['event'].get('type') == 'adopt_defaults' for record in records):
            raise WorkflowError('Defaults were already adopted for this workflow')
        if event['expected_head'] != _head(records):
            raise WorkflowError('Defaults adoption must bind the current journal head')
        candidate = next((record['event'].get('candidate_hash') for record in reversed(records)
                          if record['event'].get('type') == 'candidate'), None)
        if ((owner and event['owner_agent_id'] != owner) or event['candidate_hash'] != candidate or
                event['base_workflow_hash'] != workflow['workflow_hash']):
            raise WorkflowError('Defaults adoption must bind the current candidate, owner, and base workflow')
        artifact = _overlay_from_event(workflow, event, root)
        value = dict(workflow['input'])
        value['safeguards_profile'] = artifact['safeguards_profile']
        from .compile import compile_workflow
        compile_workflow(value, root)
        receipt = artifact['retrieval_receipt']
        from .defaults import _retrieval_receipt_current, _task_query
        if not _retrieval_receipt_current(receipt, root, expected_query=_task_query(workflow, artifact['task_id'])):
            raise WorkflowError('Defaults adoption needs valid local retrieval evidence for the current sources and profile')
        return
    if kind == 'refresh_context':
        from .defaults import _apply_context_refresh, _overlay_from_event
        adoption = next((record['event'] for record in records if record['event'].get('type') == 'adopt_defaults'), None)
        if adoption is None or event['expected_head'] != _head(records) or event['base_workflow_hash'] != workflow['workflow_hash']:
            raise WorkflowError('Context refresh needs an adopted workflow and current journal head')
        overlay = _overlay_from_event(workflow, adoption, root)
        from .defaults import effective_state_workflow
        active_workflow = effective_state_workflow(workflow, records, root)
        overlay = {**overlay, 'safeguards_profile': active_workflow['input']['safeguards_profile']}
        refreshed = _apply_context_refresh(workflow, event, root, overlay, records + [{'event': event, 'sequence': len(records) + 1}])
        if event['owner_agent_id'] != view['owner_agent_id']:
            raise WorkflowError('Context refresh must keep the original implementation owner')
        if refreshed['safeguards_profile'] != overlay['safeguards_profile']:
            raise WorkflowError('Context refresh cannot change the adopted safeguards profile')
        from .defaults import _retrieval_receipt_current, _task_query
        if not _retrieval_receipt_current(refreshed['retrieval_receipt'], root,
                                          expected_query=_task_query(workflow, refreshed['task_id'])):
            raise WorkflowError('Context refresh needs valid local retrieval evidence for the current sources and profile')
        return
    if kind == 'amend_native_contracts':
        if event['expected_head'] != _head(records) or event['base_workflow_hash'] != workflow['workflow_hash']:
            raise WorkflowError('Native amendment needs the current journal head and base workflow')
        if any(row['event'].get('type') == 'amend_native_contracts' for row in records):
            raise WorkflowError('Native contracts were already amended for this workflow')
        if event['owner_agent_id'] != owner:
            raise WorkflowError('Native amendment must keep the recorded implementation owner')
        from .native_amendments import _validate_amendment_artifact
        artifact = _validate_amendment_artifact(workflow, root, event, records)
        if artifact['expected_head'] != event['expected_head']:
            raise WorkflowError('Native amendment proposal is stale')
        return
    from .defaults import effective_state_workflow
    effective_workflow = effective_state_workflow(workflow, records, root)
    if effective_workflow is not workflow:
        workflow = effective_workflow
        current = candidate_fingerprint(workflow, root)
        owner = view['owner_agent_id']
    if kind == 'runtime_rebind':
        from .runtime_rebind import validate_runtime_rebind
        validate_runtime_rebind(workflow, event, root, view)
    elif kind == 'candidate':
        if workflow['input'].get('safeguards_profile') is not None:
            from .progress import evaluate_progress
            cycles = sum(1 for record in records if record['event'].get('type') == 'candidate') + 1
            adopted = any(record['event'].get('type') == 'adopt_defaults' for record in records)
            if adopted:
                progress = _adopted_progress_summary(
                    _adopted_progress_results(workflow, records, cycles, root))
            else:
                history = _progress_history(workflow, records, include_check_failures=False)
                progress = evaluate_progress(workflow, history, cycles, root)
            if not progress['clear']:
                raise WorkflowError("A repeated failure needs recorded independent recovery before another candidate")
        if event['candidate_hash'] != current:
            raise WorkflowError("Candidate event must bind the current file-content hash and an owner")
        if owner and event['owner_agent_id'] != owner:
            raise WorkflowError("Changed candidates must remain with the original implementation owner")
        if owner and view['recorded_candidate'] is not None and event['candidate_hash'] != view['recorded_candidate']:
            prior_candidate_index = max(index for index, record in enumerate(records) if record['event'].get('type') in {'candidate', 'runtime_rebind'})
            repaired = any(index > prior_candidate_index and record['event'].get('type') == 'repair' and record['event'].get('owner_agent_id') == owner and record['event'].get('candidate_hash') == view['recorded_candidate'] for index, record in enumerate(records))
            if not repaired:
                raise WorkflowError("A changed candidate requires a recorded repair for the original owner")
    elif kind == 'check':
        if set(event) != {'type', 'evidence'} or not _check_evidence(workflow, event['evidence'], root, current) or not view['recorded_candidate'] == current:
            raise WorkflowError("Check transition needs verifiable fresh evidence for the current candidate")
    elif kind == 'proof_evidence':
        evidence = event['evidence']
        claimed_hash = evidence.get('evidence_hash')
        unhashed = dict(evidence)
        unhashed.pop('evidence_hash', None)
        profile = workflow['input'].get('safeguards_profile') or {}
        contract = next((item for item in profile.get('proof_contracts', []) if item.get('id') == evidence.get('contract_id')), None)
        native = bool(profile.get('version') == 2 and isinstance(contract, dict) and contract.get('native_runner') is not None)
        expected_schema = 'workflow-v2-native-proof-evidence' if native else 'workflow-v2-proof-evidence'
        amendment = workflow.get('native_amendment')
        if native and amendment is not None:
            from .native_amendments import validate_effective_amendment_metadata
            amendment_artifact = validate_effective_amendment_metadata(workflow, root)
            expected_support = {item['path']: item['sha256'] for item in amendment_artifact['support_inputs']}
            from .native_amendments import verify_amended_support_binding
            if (evidence.get('support_inputs') != expected_support or
                    evidence.get('support_inputs_after') != expected_support or
                    not verify_amended_support_binding(workflow, root, amendment_artifact,
                                                       evidence.get('support_source_commit'), expected_support)):
                raise WorkflowError('Native proof must bind all reviewed amendment support files')
        if (contract is None or claimed_hash != digest_json(unhashed) or
                evidence.get('schema') != expected_schema or type(evidence.get('version')) is not int or evidence.get('version') != 1 or
                evidence.get('workflow_hash') != workflow['workflow_hash'] or evidence.get('candidate_hash') != current or
                evidence.get('phase') not in {'red', 'green', 'known-good', 'known-bad'} or evidence.get('status') not in {'passed', 'blocked'}):
            raise WorkflowError("Proof evidence must be hash-bound to a current declared run")
    elif kind == 'standards_evidence':
        from .standards import check_standards
        report = event['report']
        task_id = report.get('task_id')
        if (workflow['input'].get('safeguards_profile') is None or not isinstance(task_id, str) or
                task_id not in {task['id'] for task in workflow['input']['tasks']}):
            raise WorkflowError("Standards evidence must name a current task")
        cycle_count = sum(1 for record in records if record['event'].get('type') == 'candidate')
        expected = check_standards(workflow, task_id, root, [record['event']['evidence'] for record in records
                                    if record['event'].get('type') == 'check' and isinstance(record['event'].get('evidence'), dict)], max(1, cycle_count))
        if report != expected or report.get('candidate_hash') != current:
            raise WorkflowError("Standards evidence must match the current exact runner results")
    elif kind == 'progress_outcome':
        if workflow['input'].get('safeguards_profile') is None or event['candidate_hash'] != current or event['outcome'].get('candidate_hash') != current:
            raise WorkflowError("Progress outcome must bind the current candidate and safeguards profile")
    elif kind == 'progress_recovery':
        from .progress import evaluate_progress
        if workflow['input'].get('safeguards_profile') is None or event['candidate_hash'] != current:
            raise WorkflowError("Progress recovery must bind the current candidate and safeguards profile")
        adopted = any(record['event'].get('type') == 'adopt_defaults' for record in records)
        candidate_cycles = sum(1 for record in records if record['event'].get('type') == 'candidate')
        if adopted:
            before = _adopted_progress_results(workflow, records, candidate_cycles, root)
            after = _adopted_progress_results(workflow, records, candidate_cycles, root, event)
            cleared_lane = any(
                not before[name]['clear'] and before[name].get('repeated_outcome_fingerprint') == event['outcome_fingerprint'] and
                after[name]['clear'] and after[name].get('recovery_ready')
                for name in ('combined', 'check'))
            if not cleared_lane:
                raise WorkflowError("Progress recovery must clear a current repeated failure with fresh diagnosis and changed strategy or test")
        else:
            history = _progress_history(workflow, records, include_check_failures=False)
            progress = evaluate_progress(workflow, history + [event], candidate_cycles, root)
            if not progress['recovery_ready']:
                raise WorkflowError("Progress recovery needs a fresh diagnosis and changed strategy or test")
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
        # `view` was resolved from the original base workflow above. Reusing it
        # preserves its effective overlay gates without replaying adoption against
        # an already effective workflow hash.
        status = view
        missing_safeguards = any(not status['required_gates'].get(gate, True) for gate in ('proofs_pass', 'standards_pass', 'progress_clear', 'retrieval_pass'))
        if not status['required_gates']['required_checks_pass'] or not status['required_gates']['five_luna_reviews_pass'] or missing_safeguards:
            message = ("Terra review cannot start before all required checks, safeguards, and five Luna reviews pass"
                       if workflow['input'].get('safeguards_profile') is not None
                       else "Terra review cannot start before checks and five Luna reviews pass")
            raise WorkflowError(message)
        if event['requested_model'] != workflow['input']['routing']['terra_adversarial_model'] or event['report_source'] not in {'agent', 'host'} or not (event['cost'] == 'unknown' or type(event['cost']) is int and event['cost'] >= 0) or (event['reported_model'] is not None and not isinstance(event['reported_model'], str)) or not isinstance(event['finding_ids'], list) or any(not isinstance(item, str) for item in event['finding_ids']) or (not event['passed'] and not event['finding_ids']) or not _review_artifact(event, root):
            raise WorkflowError("Terra report provenance is invalid")
        identities = {r['event']['agent_id'] for r in records if r['event'].get('type') == 'luna_review' and r['event'].get('candidate_hash') == current}
        if not owner or event['agent_id'] == owner or event['agent_id'] in identities:
            raise WorkflowError("Terra identity must differ from the owner and all Luna reviewers")
    elif kind == 'repair':
        if event['owner_agent_id'] != owner or not isinstance(event['finding_ids'], list):
            raise WorkflowError("Repair must route to the original owner")
        if not event['finding_ids'] or any(not isinstance(item, str) or not item for item in event['finding_ids']):
            raise WorkflowError("Repair must include finding identifiers")
        attempts = sum(1 for record in records if record['event'].get('type') == 'repair')
        maximum = min(task['retry_limit'] for task in workflow['input']['tasks'])
        if attempts < maximum:
            if 'recovery_authorization_ref' in event or event['candidate_hash'] != current:
                raise WorkflowError("A baseline repair must bind the current candidate and needs no recovery authorization")
        else:
            if attempts >= 4 or 'recovery_authorization_ref' not in event:
                raise WorkflowError("Approved repair limit is exhausted")
            _validate_recovery_authorization(workflow, event, records, root, owner, attempts)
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
    if isinstance(workflow, dict) and 'frozen_source' in workflow:
        raise WorkflowError('A frozen workflow permits read-only verification.')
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
