"""Audited retry budgets and read-only dispatch checks."""

import time

from .contracts import names, need, text, SUPPORTED_AGENT_MODELS
from .scope import _idle_checks
from .store import identifier, WorkflowError


def attempt_limit(runtime, db, run, task):
    if not task.get('attempt_extension_id'):
        return run['bundle'].get('max_attempts', 3)
    record = runtime.store.get(db, 'attempt_extension', task['attempt_extension_id'])
    need(record['run_id'] == run['id'] and record['task_id'] == task['task_id']
         and record['after_limit'] == task.get('attempt_limit'), 'The attempt extension audit record does not match the task.')
    return record['after_limit']


def pending_task(runtime, db, run, task_id, expected_attempts):
    need(not run.get('integrating_task'), 'Reconcile the pending integration before task recovery.')
    task = runtime._task(db, run['id'], task_id)
    need(task['status'] == 'pending', 'Task recovery requires a pending task with stopped prior attempts.')
    names(expected_attempts, 'expected attempt IDs', empty=True)
    need(task['attempts'] == expected_attempts, 'The task attempts changed. Read task_context before recovery.')
    for key in task['attempts']:
        attempt = runtime._attempt(db, run['id'], key)
        need(attempt['status'] == 'abandoned', 'Stop and abandon every prior attempt before task recovery.')
    _idle_checks(runtime, db, run, task)
    return task


def authority(orchestrator_id, authorization, reason):
    text(orchestrator_id, 'an orchestrator agent ID')
    text(authorization, 'the recovery authorization reference')
    text(reason, 'a recovery reason')


def extend(runtime, run_id, task_id, additional_attempts, expected_limit, expected_attempts,
           orchestrator_id, authorization, diagnosis, reason):
    authority(orchestrator_id, authorization, reason)
    text(diagnosis, 'the failed-premise diagnosis')
    need(type(additional_attempts) is int and 1 <= additional_attempts <= 3, 'Add one to three attempts per authorized extension.')
    need(type(expected_limit) is int, 'Provide the expected attempt limit as an integer.')
    with runtime.store.transaction() as db:
        run = runtime._run(db, run_id, active=True)
        task = pending_task(runtime, db, run, task_id, expected_attempts)
        limit = attempt_limit(runtime, db, run, task)
        need(limit == expected_limit, 'The attempt limit changed. Read task_dispatch_ready before another extension.')
        need(len(task['attempts']) >= limit, 'Use the remaining attempt budget before requesting an extension.')
        need(limit + additional_attempts <= 64, 'The task attempt limit cannot exceed 64.')
        record = dict(id=identifier('retry'), run_id=run_id, task_id=task_id, before_limit=limit,
                      after_limit=limit + additional_attempts, attempt_ids=list(task['attempts']),
                      orchestrator_id=orchestrator_id, authorization=authorization, diagnosis=diagnosis,
                      created_at=time.time(), required_runtime='0.6.0')
        task['attempt_limit'] = record['after_limit']
        task['attempt_extension_id'] = record['id']
        runtime.store.put(db, 'task', task)
        runtime.store.put(db, 'attempt_extension', record)
        runtime.store.event(db, run_id, 'task_attempt_extended', reason, record)
        return record


def dispatch_state(runtime, db, run, task):
    tasks = runtime.store.list(db, 'task', run['id'])
    limit = attempt_limit(runtime, db, run, task)
    blockers = _dispatch_blockers(run, task, tasks, limit)
    blockers.extend(_qualification_blockers(runtime, db, run, task))
    blockers.extend(_resource_blockers(runtime, db, run, task))
    model = runtime._expected_model(run, 'implementation', task['task_id'])
    if model is not None and model not in SUPPORTED_AGENT_MODELS:
        blockers.append({'code': 'model_unavailable'})
    used = len(task.get('attempts', []))
    return dict(version=1, run_id=run['id'], task_id=task['task_id'], ready=not blockers,
                blockers=blockers, attempt_budget=dict(used=used, limit=limit, remaining=max(0, limit-used)),
                required_model=model, advisory=True)


def _resource_blockers(runtime, db, run, task):
    blockers = []
    if task['status'] == 'pending':
        try:
            _idle_checks(runtime, db, run, task)
        except WorkflowError:
            blockers.append({'code': 'check_workers_unreconciled'})
    if run.get('workspace_id'):
        workspace = runtime.store.get(db, 'parent_workspace', run['workspace_id'])
        if workspace.get('status') != 'ready':
            blockers.append({'code': 'parent_workspace_not_ready'})
    if any(item.get('active') for item in runtime.store.list(db, 'cleanup_lease', run['id'])):
        blockers.append({'code': 'cleanup_lease_active'})
    return blockers


def _dispatch_blockers(run, task, tasks, limit):
    blockers = []
    if run['status'] != 'active':
        blockers.append({'code': 'run_not_active'})
    if task['status'] != 'pending':
        blockers.append({'code': 'task_not_pending'})
    if len(task.get('attempts', [])) >= limit:
        blockers.append({'code': 'attempt_limit_reached'})
    for field, code in [('integrating_task', 'integration_reconciliation'), ('schema_staging', 'schema_staging_pending')]:
        if run.get(field):
            blockers.append({'code': code})
    blockers.extend(_dependency_blockers(task, tasks))
    active = sum(item['status'] in {'running', 'submitted'} for item in tasks)
    if active >= run['bundle'].get('max_parallel_tasks', 2):
        blockers.append({'code': 'parallel_limit_reached'})
    return blockers


def _dependency_blockers(task, tasks):
    blockers = []
    by_id = {item['task_id']: item for item in tasks}
    for key in task.get('depends_on', []):
        if by_id.get(key, {}).get('status') != 'integrated':
            blockers.append({'code': 'dependency_pending', 'task_id': key})
    return blockers


def _qualification_blockers(runtime, db, run, task):
    from .qualification import evidence_only, validate_registration
    if not evidence_only(task):
        return []
    try:
        validate_registration(runtime, db, run, task)
    except WorkflowError:
        return [{'code': 'qualification_registration_invalid'}]
    if task['qualification']['base_commit'] != run['integration_commit']:
        return [{'code': 'qualification_plan_stale'}]
    return []


def dispatch_ready(runtime, run_id, task_id):
    with runtime.store.read() as db:
        run = runtime._run(db, run_id)
        return dispatch_state(runtime, db, run, runtime._task(db, run_id, task_id))
