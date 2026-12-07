"""Fail-closed adapter from parent claims to current V2 child status.

This only observes child state. It cannot freeze files or fence external effects.
Hosts must separately hold an enforced immutable-candidate and effect boundary.
"""
from copy import deepcopy
from pathlib import Path

from .contracts import WorkflowError, canonical_bytes, sha256
from .state import workflow_status


class CurrentV2StatusVerifier:
    """Verify exact host-configured child workflows without trusting parent input."""
    def __init__(self, bindings):
        if not isinstance(bindings, dict) or not bindings:
            raise WorkflowError('Host child bindings are required.')
        self._bindings = {}
        for child_id, binding in bindings.items():
            if not isinstance(child_id, str) or not child_id or not isinstance(binding, dict) or set(binding) != {'workflow', 'workflow_id', 'journal'}:
                raise WorkflowError('Host child binding fields are invalid.')
            workflow = deepcopy(binding['workflow'])
            if not isinstance(workflow, dict) or not isinstance(workflow.get('input'), dict):
                raise WorkflowError('A compiled child workflow is required.')
            tasks = workflow['input'].get('tasks')
            if (not isinstance(tasks, list) or len(tasks) != 1 or not isinstance(tasks[0], dict) or
                    not isinstance(tasks[0].get('id'), str) or not tasks[0]['id']):
                raise WorkflowError('A child binding must contain exactly one task.')
            if (not isinstance(binding['workflow_id'], str) or not binding['workflow_id'] or
                    workflow.get('workflow_id') != binding['workflow_id']):
                raise WorkflowError('The configured child workflow identity does not match.')
            if not isinstance(binding['journal'], str) or not binding['journal'] or '\x00' in binding['journal']:
                raise WorkflowError('The child journal path is invalid.')
            journal = Path(binding['journal'])
            if not journal.is_absolute():
                raise WorkflowError('The child journal path must be absolute.')
            self._bindings[child_id] = (workflow, journal, sha256(canonical_bytes(workflow)))

    def __call__(self, task_id, owner, child_id, evidence):
        binding = self._bindings.get(child_id)
        if binding is None or not isinstance(evidence, dict) or set(evidence) != {'workflow_hash', 'head', 'candidate', 'compiled_sha256'}:
            return False
        workflow, journal, compiled_hash = binding
        if (evidence['compiled_sha256'] != compiled_hash or evidence['workflow_hash'] != workflow.get('workflow_hash') or
                task_id != workflow['input']['tasks'][0]['id'] or journal.is_symlink() or not journal.is_file()):
            return False
        try:
            first = workflow_status(workflow, journal)
            second = workflow_status(workflow, journal)
        except (WorkflowError, OSError, ValueError, TypeError):
            return False
        expected = {'head': evidence['head'], 'candidate': evidence['candidate'], 'owner_agent_id': owner}
        required = {'candidate_current', 'required_checks_pass', 'five_luna_reviews_pass', 'terra_review_pass',
                    'walkthrough_pass', 'proofs_pass', 'standards_pass', 'progress_clear', 'retrieval_pass'}
        for status in (first, second):
            gates = status.get('required_gates')
            if (status.get('schema') != 'workflow-v2-status' or status.get('version') != 1 or
                    status.get('complete') is not True or status.get('blockers') != [] or
                    status.get('workflow_id') != workflow['workflow_id'] or
                    status.get('recorded_candidate') != evidence['candidate'] or
                    any(status.get(key) != value for key, value in expected.items()) or
                    not isinstance(gates, dict) or not required.issubset(gates) or
                    any(gates[name] is not True for name in required)):
                return False
        return first == second


class FrozenV2StatusVerifier:
    """Evaluate the original child gates only through its immutable read view."""
    def __init__(self, bindings):
        if not isinstance(bindings, dict):
            raise WorkflowError('Frozen child bindings must be an object.')
        self.bindings = deepcopy(bindings)

    def __call__(self, task_id, owner, child_id, evidence):
        from .contracts import digest_json
        from .frozen_workflow import frozen_status
        workflow = self.bindings.get(child_id)
        if not isinstance(workflow, dict) or 'frozen_source' not in workflow:
            return False
        fields = {'workflow_hash', 'head', 'candidate', 'compiled_sha256', 'snapshot_sha256'}
        if not isinstance(evidence, dict) or set(evidence) != fields:
            return False
        try:
            compiled = {key: value for key, value in workflow.items() if key != 'frozen_source'}
            report = frozen_status(workflow)
            status = report['status']
            gates = status.get('required_gates', {})
            required = {'candidate_current', 'required_checks_pass', 'five_luna_reviews_pass',
                        'terra_review_pass', 'walkthrough_pass', 'proofs_pass', 'standards_pass',
                        'progress_clear', 'retrieval_pass'}
            tasks = workflow['input']['tasks']
            return (len(tasks) == 1 and tasks[0]['id'] == task_id and
                    evidence['compiled_sha256'] == digest_json(compiled) and
                    evidence['snapshot_sha256'] == report['snapshot_sha256'] and
                    evidence['workflow_hash'] == workflow['workflow_hash'] and
                    status['owner_agent_id'] == owner and status['head'] == evidence['head'] and
                    status['candidate'] == status['recorded_candidate'] == evidence['candidate'] and
                    status['complete'] is True and status['blockers'] == [] and
                    required <= set(gates) and all(gates[gate] is True for gate in required))
        except (WorkflowError, OSError, ValueError, TypeError, KeyError):
            return False
