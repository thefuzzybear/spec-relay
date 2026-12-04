"""Append-only repeated-outcome and bounded-cycle guards."""
import re
from pathlib import Path

from .contracts import WorkflowError, digest_json, normalized_repo_path, sha256, strict_loads


CLASSIFICATIONS = {'spec', 'test', 'implementation', 'environment', 'tool'}


def outcome_fingerprint(outcome):
    """Fingerprint behavior, not comments or candidate labels."""
    required = {'input_fingerprint', 'candidate_hash', 'runner_id', 'environment_fingerprint',
                'classification', 'test_id', 'finding_ids', 'strategy_fingerprint', 'evidence_sha256'}
    if not isinstance(outcome, dict) or set(outcome) != required:
        raise WorkflowError("Progress outcome fields are invalid")
    for field in ('input_fingerprint', 'candidate_hash', 'runner_id', 'environment_fingerprint', 'strategy_fingerprint', 'evidence_sha256'):
        if not isinstance(outcome[field], str) or not outcome[field].strip():
            raise WorkflowError("Progress outcome identity fields must be strings")
    if outcome['classification'] not in CLASSIFICATIONS:
        raise WorkflowError("Progress failure classification is invalid")
    if not isinstance(outcome['finding_ids'], list) or not outcome['finding_ids'] or any(not isinstance(item, str) or not item for item in outcome['finding_ids']):
        raise WorkflowError("Progress finding IDs must be non-empty strings")
    semantic = {key: outcome[key] for key in ('input_fingerprint', 'runner_id', 'environment_fingerprint',
                                               'classification', 'test_id', 'finding_ids')}
    return digest_json(semantic)


def _diagnosis_valid(workflow, event, owner, root, expected_fingerprint):
    diagnosis = event.get('diagnosis_ref')
    if not isinstance(diagnosis, dict) or set(diagnosis) != {'path', 'sha256'}:
        return False
    try:
        path = normalized_repo_path(diagnosis['path'], 'progress diagnosis path')
        target = root / path
        resolved = target.resolve()
        if target.is_symlink() or root not in resolved.parents or not resolved.is_file() or resolved.stat().st_size > 1_048_576:
            return False
        raw = resolved.read_bytes()
        if sha256(raw) != diagnosis['sha256']:
            return False
        report = strict_loads(raw)
    except (OSError, WorkflowError, TypeError):
        return False
    if not isinstance(report, dict):
        return False
    required = {'schema', 'version', 'outcome_fingerprint', 'candidate_hash', 'agent_id', 'role',
                'classification', 'finding_ids', 'decision'}
    return (set(report) == required and report.get('schema') == 'workflow-v2-progress-diagnosis' and
            type(report.get('version')) is int and report['version'] == 1 and
            report.get('outcome_fingerprint') == expected_fingerprint and report.get('candidate_hash') == event.get('candidate_hash') and
            isinstance(report.get('agent_id'), str) and report['agent_id'] != owner and
            isinstance(report.get('role'), str) and report['role'] in workflow['input']['routing']['luna_review_roles'] and
            report.get('classification') in CLASSIFICATIONS and isinstance(report.get('finding_ids'), list) and bool(report['finding_ids']) and
            all(isinstance(item, str) and item for item in report['finding_ids']) and report.get('decision') == 'change_strategy')


def evaluate_progress(workflow, events, candidate_cycles, repository_root):
    """Report a repeated failure without deleting checkpoints or history."""
    profile = workflow['input'].get('safeguards_profile')
    if profile is None:
        return {'required': False, 'clear': True, 'blockers': [], 'candidate_cycles': candidate_cycles}
    root = Path(repository_root).resolve()
    if not isinstance(events, list):
        raise WorkflowError("Progress history must be a list")
    if type(candidate_cycles) is not int or candidate_cycles < 0:
        raise WorkflowError("Candidate cycle count is invalid")
    blockers = []
    if candidate_cycles > profile['progress']['maximum_candidate_cycles']:
        blockers.append("The five-candidate-cycle limit is exhausted.")
    streak = []
    owner = None
    recovery_ready = False
    for event in events:
        if not isinstance(event, dict):
            raise WorkflowError("Progress history event must be an object")
        if event.get('type') == 'candidate':
            owner = event.get('owner_agent_id', owner)
        elif event.get('type') == 'progress_outcome':
            if set(event) != {'type', 'candidate_hash', 'outcome'} or not isinstance(event['candidate_hash'], str):
                raise WorkflowError("Progress outcome event fields are invalid")
            fingerprint = outcome_fingerprint(event['outcome'])
            streak.append({'event': event, 'fingerprint': fingerprint})
            recovery_ready = False
        elif event.get('type') == 'progress_recovery':
            required = {'type', 'candidate_hash', 'outcome_fingerprint', 'diagnosis_ref', 'strategy_fingerprint', 'discriminating_test_id'}
            if set(event) != required or not isinstance(event['candidate_hash'], str) or not isinstance(event['outcome_fingerprint'], str):
                raise WorkflowError("Progress recovery event fields are invalid")
            repeat_limit = profile['progress']['repeat_limit']
            tail = streak[-repeat_limit:]
            repeated_before_recovery = (len(tail) == repeat_limit and len({item['fingerprint'] for item in tail}) == 1 and
                                        tail[-1]['fingerprint'] == event['outcome_fingerprint'])
            if repeated_before_recovery:
                repeated_fingerprint = tail[-1]['fingerprint']
                prior_strategy = tail[-1]['event']['outcome']['strategy_fingerprint']
                changed_strategy = (isinstance(event.get('strategy_fingerprint'), str) and bool(event['strategy_fingerprint']) and
                                    event['strategy_fingerprint'] != prior_strategy)
                test_id = event.get('discriminating_test_id')
                known_tests = {item['id'] for item in workflow['input']['tests']}
                added_test = (isinstance(test_id, str) and test_id in known_tests and
                              test_id not in {item['event']['outcome']['test_id'] for item in tail})
                if ((changed_strategy or added_test) and _diagnosis_valid(workflow, event, owner, root, repeated_fingerprint)):
                    recovery_ready = True
                    streak = []
    repeat_limit = profile['progress']['repeat_limit']
    repeated = None
    if len(streak) >= repeat_limit:
        tail = streak[-repeat_limit:]
        if len({item['fingerprint'] for item in tail}) == 1:
            repeated = tail[-1]['fingerprint']
            blockers.append("Two unchanged behavioral failures require a fresh independent diagnosis and a changed strategy or test.")
            recovery_ready = False
    return {'required': True, 'clear': not blockers, 'repeated_outcome_fingerprint': repeated,
            'recovery_ready': recovery_ready, 'candidate_cycles': candidate_cycles,
            'maximum_candidate_cycles': profile['progress']['maximum_candidate_cycles'], 'blockers': blockers}
