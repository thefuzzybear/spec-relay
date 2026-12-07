"""Prepare exact context locally without changing a workflow journal."""
import time

from .contracts import WorkflowError
from .efficiency_artifacts import bounded, publish, budget
from .efficiency_usage import measure

CORE_FIELDS = ('task', 'requirements', 'behavior_tests', 'scope', 'absolute_write_targets',
               'dependencies', 'context', 'spec', 'coding_constraints', 'checks', 'prerequisites', 'limits', 'safeguards')
FOCUS = {
    'curator': 'Check source references, requirement coverage, missing context, and ownership.',
    'implementation': 'Implement the bounded requirement. Keep the original owner during repair.',
    'intent_requirements': 'Check each requirement and acceptance criterion against the candidate.',
    'components_workflows': 'Check interfaces, ownership, integration, and end-to-end behavior.',
    'data_evidence': 'Check data semantics, provenance, evidence freshness, and retention.',
    'security_governance': 'Check authorization, isolation, sensitive data, and trust boundaries.',
    'implementation_resilience': 'Check failures, recovery, tests, maintainability, and operations.',
    'terra_adversarial': 'Challenge the candidate and evidence after all required checks and Luna reviews pass.',
}


def context_prepare(workflow_input, repository_root, task_id, state_path, state_dir,
                    role='implementation', prepare_options=None, max_bytes=16384):
    from .defaults import prepare_workflow
    from .checks import candidate_fingerprint
    from .state import workflow_status
    from ..provenance import runner_fingerprint
    budget(max_bytes)
    if role not in FOCUS:
        raise WorkflowError('The requested context role is unsupported.')
    options = {} if prepare_options is None else prepare_options
    if not isinstance(options, dict) or not set(options) <= {'safeguards_profile', 'profile_path', 'parser_cache_dir', 'paths'}:
        raise WorkflowError('Context preparation options contain unsupported fields.')
    started = time.monotonic()
    try:
        runtime_identity = runner_fingerprint()
        prepared = prepare_workflow(workflow_input, repository_root, task_id, state_path, **options)
        base = prepared['base_compiled']
        status = workflow_status(base, state_path)
        prior = prepared.get('status_before_adoption')
        if prior is not None and status['head'] != prior['head']:
            raise WorkflowError('The journal changed during context preparation. Prepare a fresh packet.')
        packet = prepared.get('task_packet')
        if packet and candidate_fingerprint(prepared['effective_compiled'], repository_root) != packet['current_revision']:
            raise WorkflowError('The source changed during context preparation. Prepare a fresh packet.')
        if packet is None:
            from .packets import build_task_packet
            packet = build_task_packet(base, task_id, candidate_fingerprint(base, repository_root))
        if runner_fingerprint() != runtime_identity:
            raise WorkflowError('The runtime changed during context preparation. Prepare a fresh packet.')
        contract = {'schema':'workflow-v2-context-contract','version':1,
                    'base_workflow_hash':base['workflow_hash'], 'runtime_fingerprint':runtime_identity,
                    'task_contract':{key:packet[key] for key in CORE_FIELDS if packet and key in packet}}
        core_ref, core_reused = publish(state_dir, contract)
        preparation_ref, _ = publish(state_dir, prepared)
        current_ref, _ = publish(state_dir, {'status':status, 'discovery_context':prepared.get('discovery_context'),
                                           'retrieval_receipt':prepared.get('retrieval_receipt')})
        blockers = _review_blockers(role, prepared, status)
        owner = status.get('owner_agent_id') if role == 'implementation' else None
        routing = base['input']['routing']
        model = _role_model(role, routing)
        value = {'schema':'workflow-v2-clean-context','version':1,'role':role,'focus':FOCUS[role],
            'workflow_hash':base['workflow_hash'],'task_id':task_id,'journal_head':status['head'],
            'status':'blocked' if blockers else 'prepared','blocking_needs':blockers,
            'next_permitted_action':status['next_permitted_action'],
            'dispatch_authorized':False,'acceptance_evidence':False,
            'agent_request':{'action':'blocked' if blockers else 'no_assignment' if status['complete'] else 'resume_original_owner' if owner else 'spawn_clean',
                'owner_agent_id':owner,'model':None if owner else model,'fork_turns':None if owner else 'none',
                'include_orchestrator_history':False,'host_spawn_verified':False,
                'review_independence':'Do not include other reviewers\' findings before independent review.'},
            'required_reads':[{'label':'complete_normative_contract',**core_ref},
                              {'label':'current_state_and_discovery',**current_ref}],
            'preparation_ref':preparation_ref,'stable_prefix_ref':core_ref,'stable_prefix_reused':core_reused,
            'read_policy':'Read every required artifact page. Retrieve exact source when needed. References and local discovery do not replace validation gates.'}
        result = bounded(state_dir, value, max_bytes)
        measure(state_dir, 'context_prepare', started, 'blocked' if blockers else 'completed', result,
                base['workflow_hash'], task_id, role, core_reused)
        return result
    except Exception:
        measure(state_dir, 'context_prepare', started, 'failed')
        raise


def _review_blockers(role, prepared, status):
    blockers = list(prepared['blocking_needs'])
    if role in {'curator', 'implementation'}:
        return blockers
    required = ['candidate_current', 'required_checks_pass', 'proofs_pass', 'standards_pass',
                'progress_clear', 'retrieval_pass']
    if role == 'terra_adversarial':
        required.append('five_luna_reviews_pass')
    for gate in required:
        if not status['required_gates'].get(gate, False):
            blockers.append({'id': gate, 'reason': 'Collect current required evidence before assigning this review.'})
    return blockers


def _role_model(role, routing):
    if role == 'terra_adversarial':
        return routing['terra_adversarial_model']
    if role == 'curator':
        return routing['context_curator']
    if role == 'implementation':
        return routing['implementation_owner']
    return routing['luna_review_model']
