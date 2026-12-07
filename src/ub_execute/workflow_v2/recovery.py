"""Publish one bounded second recovery authorization."""
import time
from pathlib import Path

from .checks import candidate_fingerprint
from .compile import validate_compiled_workflow
from .contracts import WorkflowError, canonical_bytes, filesystem_path, sha256
from .defaults import MAX_PRIVATE_ARTIFACT_BYTES, _publish_private_artifact
from .state import _head, _load_recovery_ref, _read, record_transition


def _publish_private(root, value):
    raw = canonical_bytes(value)
    if len(raw) > MAX_PRIVATE_ARTIFACT_BYTES:
        raise WorkflowError("Recovery authorization exceeds the private artifact size limit")
    digest = sha256(raw)
    return _publish_private_artifact(root, raw, digest)


def authorize_recovery(workflow, state_path, expected_head, idempotency_key, owner_agent_id,
                       orchestrator_id, policy_ref, diagnosis_refs, finding_ids):
    """Authorize exactly one repair after the first approved recovery."""
    root = validate_compiled_workflow(workflow)
    path = Path(filesystem_path(state_path, 'Workflow state path'))
    if path.is_symlink() or (path.resolve() != root and root not in path.resolve().parents):
        raise WorkflowError("Workflow state path must remain inside the repository")
    records = _read(path, workflow['workflow_hash'])
    from .defaults import effective_state_workflow
    authorization_workflow = effective_state_workflow(workflow, records, root)
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        raise WorkflowError("Idempotency key must be a non-empty string")
    for record in records:
        if record['idempotency_key'] != idempotency_key:
            continue
        event = record['event']
        reference = event.get('recovery_authorization_ref')
        if event.get('type') != 'repair' or not reference or record.get('previous_hash') != expected_head:
            raise WorkflowError("Idempotency key was reused with a changed payload")
        saved = _load_recovery_ref(root, reference, 'Recovery authorization')
        if (saved.get('version') != 2 or saved.get('orchestrator_id') != orchestrator_id or
                saved.get('owner_agent_id') != owner_agent_id or saved.get('policy_ref') != policy_ref or
                saved.get('diagnosis_refs') != diagnosis_refs or event.get('finding_ids') != finding_ids):
            raise WorkflowError("Idempotency key was reused with a changed payload")
        return {'authorization_ref': reference,
                'transition': {'sequence': record['sequence'], 'head': record['record_hash']},
                'approved_repair_limit': saved['approved_repair_limit']}
    actual_head = _head(records)
    if actual_head != expected_head:
        raise WorkflowError("Transition head is stale")
    repairs = [record['event'] for record in records if record['event'].get('type') == 'repair']
    prior_refs = [event['recovery_authorization_ref'] for event in repairs if 'recovery_authorization_ref' in event]
    if len(prior_refs) != 1:
        raise WorkflowError("Second recovery needs exactly one prior authorization")
    base_limit = min(task['retry_limit'] for task in workflow['input']['tasks'])
    if len(repairs) != base_limit + 1 or len(repairs) >= 4:
        raise WorkflowError("Second recovery is outside the approved repair limit")
    prior = _load_recovery_ref(root, prior_refs[0], 'Prior recovery authorization')
    if prior.get('version') != 1 or prior.get('workflow_hash') != authorization_workflow['workflow_hash']:
        raise WorkflowError("Second recovery needs the original version 1 authorization")
    owner = next((record['event'].get('owner_agent_id') for record in records
                  if record['event'].get('type') == 'candidate'), None)
    if not isinstance(owner, str) or owner_agent_id != owner or prior.get('owner_agent_id') != owner:
        raise WorkflowError("Recovery authorization must use the original owner")
    if prior.get('policy_ref') != policy_ref:
        raise WorkflowError("Second recovery must use the original budget policy")
    recorded_candidate = next((record['event'].get('candidate_hash') for record in reversed(records)
                      if record['event'].get('type') == 'candidate'), None)
    current_candidate = candidate_fingerprint(authorization_workflow, root)
    if (not isinstance(recorded_candidate, str) or
            not isinstance(diagnosis_refs, list) or not diagnosis_refs or
            not isinstance(finding_ids, list) or not finding_ids or
            any(not isinstance(item, str) or not item.strip() for item in finding_ids)):
        raise WorkflowError("Second recovery request fields are invalid")
    authorization = {
        'schema': 'workflow-v2-recovery-authorization', 'version': 2, 'decision': 'approved',
        'authority': 'orchestrator_with_user_preapproved_budget', 'workflow_hash': authorization_workflow['workflow_hash'],
        'owner_agent_id': owner, 'orchestrator_id': orchestrator_id, 'diagnosed_candidate_hash': current_candidate,
        'prior_repair_limit': len(repairs), 'approved_repair_limit': len(repairs) + 1,
        'maximum_candidate_cycles': 5, 'observed_at_unix_ns': time.time_ns(),
        'policy_ref': policy_ref, 'diagnosis_refs': diagnosis_refs, 'prior_authorization_ref': prior_refs[0],
        'recorded_candidate_hash': recorded_candidate,
    }
    authorization_ref = _publish_private(root, authorization)
    event = {'type': 'repair', 'owner_agent_id': owner, 'finding_ids': finding_ids,
             'candidate_hash': recorded_candidate, 'recovery_authorization_ref': authorization_ref}
    transition = record_transition(workflow, path, expected_head, idempotency_key, event)
    return {'authorization_ref': authorization_ref, 'transition': transition, 'approved_repair_limit': len(repairs) + 1}
