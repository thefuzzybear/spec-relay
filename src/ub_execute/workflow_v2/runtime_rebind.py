"""Audit a runtime upgrade while preserving the implementation cycle count."""
from pathlib import Path

from .checks import _candidate_payload
from .contracts import WorkflowError, digest_json, normalized_repo_path, sha256, strict_loads

_FIELDS = {'type', 'version', 'owner_agent_id', 'previous_candidate_hash', 'candidate_hash',
           'previous_runtime', 'current_runtime', 'review_ref'}


def _digest(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def validate_rebind_shape(event):
    if (set(event) != _FIELDS or type(event.get('version')) is not int or event['version'] != 1 or
            not isinstance(event.get('owner_agent_id'), str) or not event['owner_agent_id'].strip() or
            not all(_digest(event.get(key)) for key in ('previous_candidate_hash', 'candidate_hash'))):
        raise WorkflowError('Runtime rebind fields are invalid')
    for key in ('previous_runtime', 'current_runtime'):
        value = event[key]
        if (not isinstance(value, dict) or set(value) not in (
                {'workflow_v2', 'quality_policy'}, {'workflow_v2', 'quality_policy', 'self_hosted_package'}) or
                not all(_digest(item) for item in value.values())):
            raise WorkflowError('Runtime rebind digests are invalid')
    ref = event['review_ref']
    if not isinstance(ref, dict) or set(ref) != {'path', 'sha256'} or not _digest(ref.get('sha256')):
        raise WorkflowError('Runtime rebind review reference is invalid')
    normalized_repo_path(ref['path'], 'Runtime rebind review path')


def validate_runtime_rebind(workflow, event, root, view):
    validate_rebind_shape(event)
    if (not view['recorded_candidate'] or event['owner_agent_id'] != view['owner_agent_id'] or
            event['previous_candidate_hash'] != view['recorded_candidate']):
        raise WorkflowError('Runtime rebind must retain the recorded candidate and original owner')
    current = _candidate_payload(workflow, root)
    previous = dict(current, runtime=event['previous_runtime'])
    if (set(event['previous_runtime']) != set(current['runtime']) or
            event['current_runtime'] != current['runtime'] or
            event['previous_runtime'] == current['runtime'] or
            digest_json(previous) != event['previous_candidate_hash'] or
            digest_json(current) != event['candidate_hash']):
        raise WorkflowError('Runtime rebind requires unchanged source, inputs, commands, and environment')
    # The old digest is a preimage check, not a request to execute old code.
    # A source edit cannot reproduce the recorded candidate by choosing new hashes.
    validate_rebind_review(event, root)


def validate_rebind_review(event, root):
    """Require the exact private review on every current-status evaluation."""
    path = root
    for part in event['review_ref']['path'].split('/'):
        path = path / part
        if path.is_symlink():
            raise WorkflowError('Runtime rebind review cannot use symlinks')
    try:
        if not path.is_file() or path.stat().st_size > 65536 or path.stat().st_mode & 0o077:
            raise WorkflowError('Runtime rebind review must be a bounded private file')
        raw = path.read_bytes()
        report = strict_loads(raw)
    except (OSError, ValueError) as exc:
        raise WorkflowError('Runtime rebind review cannot be read') from exc
    expected = {key: value for key, value in event.items() if key not in {'type', 'review_ref'}}
    expected.update(schema='workflow-v2-runtime-rebind-review', approved=True)
    if (sha256(raw) != event['review_ref']['sha256'] or not isinstance(report, dict) or
            set(report) != set(expected) | {'reviewer_agent_id', 'finding_ids'} or
            type(report.get('version')) is not int or report.get('approved') is not True or
            any(report.get(key) != value for key, value in expected.items()) or
            not isinstance(report['reviewer_agent_id'], str) or not report['reviewer_agent_id'].strip() or
            report['reviewer_agent_id'] == event['owner_agent_id'] or
            not isinstance(report['finding_ids'], list) or not report['finding_ids'] or
            any(not isinstance(item, str) or not item.strip() for item in report['finding_ids'])):
        raise WorkflowError('Runtime rebind requires a bound independent review')


def rebind_review_current(event, root):
    try:
        validate_rebind_shape(event)
        validate_rebind_review(event, root)
        return True
    except (OSError, ValueError, TypeError, WorkflowError):
        return False
