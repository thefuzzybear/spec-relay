"""Additive efficiency operations. They do not grant execution authority."""
import time

from .contracts import WorkflowError
from .efficiency_artifacts import bounded, budget
from .efficiency_usage import measure

READ_OPERATIONS = frozenset({'workflow_v2_context', 'workflow_v2_parent_status', 'workflow_v2_frozen_status',
    'workflow_v2_search_code', 'workflow_v2_get_code_chunk', 'workflow_v2_progress_check',
    'workflow_v2_proof_check', 'workflow_v2_read_source_span'})


def bounded_call(state_dir, request, max_bytes=16384):
    from ..tools import _validate_tool_arguments, _validate_value, _dispatch_workflow_v2
    budget(max_bytes)
    if (not isinstance(request, dict) or set(request) != {'name','arguments'} or
            not isinstance(request['name'],str) or request['name'] not in READ_OPERATIONS or
            not isinstance(request['arguments'],dict)):
        raise WorkflowError('Bounded calls require one supported read operation and exact arguments.')
    started = time.monotonic()
    try:
        schema = _validate_tool_arguments(request['name'], request['arguments'])
        for key,value in request['arguments'].items():
            _validate_value(key,value,schema['properties'][key]['type'])
        result = bounded(state_dir, _dispatch_workflow_v2(request['name'],request['arguments']), max_bytes)
        measure(state_dir, request['name'], started, 'completed', result)
        return result
    except Exception as exc:
        # Do not copy raw errors, command output, arguments, or credentials into a paid context.
        result = bounded(state_dir, {'status':'error','error_category':type(exc).__name__,
                                     'acceptance_evidence':False}, max_bytes)
        measure(state_dir, request['name'], started, 'failed', result)
        return result


def _dispatch(name, arguments):
    if name == 'workflow_v2_context_prepare':
        from .efficiency_context import context_prepare
        return context_prepare(**arguments)
    if name == 'workflow_v2_bounded_call':
        return bounded_call(**arguments)
    if name == 'workflow_v2_artifact_read':
        from .efficiency_artifacts import artifact_read
        return artifact_read(**arguments)
    if name == 'workflow_v2_usage_record':
        from .efficiency_usage import usage_record
        return usage_record(**arguments)
    if name == 'workflow_v2_usage_report':
        from .efficiency_usage import usage_report
        return usage_report(**arguments)
    raise WorkflowError('Unknown efficiency operation.')


def dispatch(name, arguments):
    try:
        return _dispatch(name, arguments)
    except Exception as exc:
        # Bound error responses as well. Never echo an underlying exception payload.
        import re
        category = type(exc).__name__
        if not re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,63}', category):
            category = 'OperationError'
        raise WorkflowError('Efficiency operation failed (' + category + '). No execution authority was granted.') from None
