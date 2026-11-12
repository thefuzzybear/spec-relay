"""Explicit workflow timing and guarded coordination advice."""
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
import time
import uuid
from collections import defaultdict

from .contracts import need, text
from .store import WorkflowError, identifier
from .workspace import fingerprints, git
from . import qualification

CLOCK_SESSION = uuid.uuid4().hex
PHASES = {'dispatch', 'coding', 'review', 'repair', 'checks'}
BATCH_TOOLS = frozenset('workflow_activity workflow_report workflow_status agent_requirements agent_register task_claim task_context check_start job_status red_confirm task_submit task_readiness review_record task_accept task_integrate run_status run_events performance_report task_dispatch_ready'.split())


def _clock_session():
    return f'{os.getpid()}:{CLOCK_SESSION}'


def _validate_target(runtime, db, run_id, task_id, attempt_id):
    if task_id is not None:
        runtime._task(db, run_id, task_id)
    if attempt_id is not None:
        attempt = runtime._attempt(db, run_id, attempt_id)
        need(task_id is None or task_id == attempt['task_id'], 'The activity target does not match the attempt.')


def activity(runtime, run_id, agent_id, phase, action, reason, task_id, attempt_id, activity_id):
    text(agent_id, 'an agent ID')
    text(reason, 'an action reason')
    need(phase in PHASES, 'Unknown workflow phase.')
    need(action in {'start', 'finish'}, 'Unknown workflow action.')
    with runtime.store.transaction() as db:
        runtime._run(db, run_id, active=action == 'start')
        _validate_target(runtime, db, run_id, task_id, attempt_id)
        if action == 'finish':
            return _finish_activity(runtime, db, run_id, agent_id, phase, task_id, attempt_id, activity_id)
        need(activity_id is None, 'A start cannot reuse an activity ID.')
        value = {'id': identifier('activity'), 'run_id': run_id, 'agent_id': agent_id,
                 'phase': phase, 'task_id': task_id, 'attempt_id': attempt_id,
                 'started_at': time.time(), 'started_clock': time.monotonic(),
                 'start_session': _clock_session(), 'status': 'open', 'duration_ms': None,
                 'timing_source': 'open'}
        runtime.store.put(db, 'workflow_activity', value)
        return value


def _finish_activity(runtime, db, run_id, agent_id, phase, task_id, attempt_id, activity_id):
    text(activity_id, 'an activity ID')
    value = runtime.store.get(db, 'workflow_activity', activity_id)
    need((value['run_id'], value['agent_id'], value['phase']) == (run_id, agent_id, phase), 'The activity identity does not match.')
    for key, supplied in [('task_id', task_id), ('attempt_id', attempt_id)]:
        need(supplied is None or supplied == value.get(key), 'The activity target does not match.')
    if value['status'] == 'finished':
        return value
    value.update(finished_at=time.time(), finished_clock=time.monotonic(), finish_session=_clock_session(), status='finished')
    measured = value['start_session'] == value['finish_session']
    value['duration_ms'] = max(0, (value['finished_clock'] - value['started_clock']) * 1000) if measured else None
    value['wall_estimate_ms'] = max(0, (value['finished_at'] - value['started_at']) * 1000)
    value['timing_source'] = 'measured' if measured else 'unknown'
    runtime.store.put(db, 'workflow_activity', value)
    return value


def _load(runtime, run_id):
    with runtime.store.read() as db:
        run = runtime._run(db, run_id)
        state = {kind: runtime.store.list(db, kind, run_id) for kind in
                 ('task', 'attempt', 'job', 'review', 'agent_assignment', 'workflow_activity', 'cleanup_lease', 'cleanup')}
        state['workspace'] = runtime.store.get(db, 'parent_workspace', run['workspace_id']) if run.get('workspace_id') else None
        rows = db.execute('SELECT sequence,time,action,data FROM events WHERE run_id=? ORDER BY sequence', (run_id,)).fetchall()
    state['events'] = [dict(sequence=row[0], time=row[1], action=row[2], data=json.loads(row[3])) for row in rows]
    return run, state


def _window(key, phase, source, start, finish=None, **extra):
    return {'id': key, 'phase': phase, 'source': source, 'started_at': start, 'finished_at': finish,
            'duration_ms': None, 'wall_estimate_ms': max(0, (finish-start)*1000) if finish is not None and start is not None else None,
            'endpoint_missing': finish is None or start is None, **extra}


def _historical(events):
    windows, pending = [], {}
    starts = {'task_claimed': 'coding', 'task_submitted': 'review'}
    for event in events:
        key = event['data'].get('attempt_id')
        if not key:
            continue
        if event['action'] not in {'task_claimed', 'task_submitted', 'task_abandoned', 'task_escalated', 'review_recorded', 'task_accepted'}:
            continue
        current = pending.pop(key, None)
        if current:
            windows.append(_window(f"event-{current['sequence']}", current['phase'], 'reconstructed', current['time'], event['time'], attempt_id=key))
        windows.extend(_missing_window(current, event, key))
        phase = _historical_phase(event, starts)
        if phase:
            pending[key] = {**event, 'phase': phase}
    for key, event in pending.items():
        windows.append(_window(f"event-{event['sequence']}", event['phase'], 'reconstructed', event['time'], attempt_id=key))
    return windows


def _missing_window(current, event, key):
    if current is not None or event['action'] not in {'task_submitted', 'review_recorded'}:
        return []
    phase = 'coding' if event['action'] == 'task_submitted' else 'review'
    return [_window(f"missing-{event['sequence']}", phase, 'reconstructed', None, event['time'], attempt_id=key)]


def _historical_phase(event, starts):
    if event['action'] == 'review_recorded' and event['data'].get('decision') == 'changes_required':
        return 'repair'
    return starts.get(event['action'])


def _job_windows(jobs):
    windows = []
    for job in jobs:
        for name, timing in job.get('timing', {}).items():
            item = _window(f"{job['id']}:{name}", 'checks', 'job_timing', timing.get('started_at'), timing.get('finished_at'), job_id=job['id'], check_phase=name)
            item['duration_ms'] = timing.get('duration_ms')
            windows.append(item)
        if not job.get('timing'):
            windows.append(_window(job['id'], 'checks', 'reconstructed', job.get('started_at', job.get('created_at')), job.get('finished_at'), job_id=job['id']))
    return windows


def _report_windows(state):
    explicit = [{**value, 'source': 'explicit', 'endpoint_missing': value.get('finished_at') is None} for value in state['workflow_activity']]
    # Explicit records supersede overlapping historical windows for the same target and phase.
    history = _historical(state['events'])
    for item in history:
        item['superseded_by_explicit'] = any(value.get('attempt_id') == item.get('attempt_id') and value['phase'] == item['phase'] for value in explicit)
    windows = explicit + history + _dispatch_windows(state) + _job_windows(state['job'])
    windows.sort(key=lambda item: (item.get('started_at') is None, item.get('started_at') or 0, item['id']))
    for index, item in enumerate(windows):
        item['overlaps'] = [other['id'] for other in windows[:index] if _overlaps(item, other)]
    return windows


def _dispatch_windows(state):
    windows = []
    for assignment in state['agent_assignment']:
        if assignment.get('role') != 'implementation':
            continue
        ending = next((event['time'] for event in state['events'] if event['action'] == 'task_claimed'
                       and event['data'].get('agent_id') == assignment.get('agent_id')
                       and event['data'].get('task_id') == assignment.get('target_id')
                       and event['time'] >= assignment.get('registered_at', 0)), None)
        windows.append(_window(assignment['id'], 'dispatch', 'reconstructed', assignment.get('registered_at'), ending))
    return windows


def _overlaps(left, right):
    if left.get('started_at') is None or right.get('started_at') is None:
        return False
    left_end = left.get('finished_at')
    right_end = right.get('finished_at')
    return ((right_end is None or left['started_at'] < right_end)
            and (left_end is None or right['started_at'] < left_end))


def _totals(windows):
    totals = defaultdict(lambda: {'measured_ms': 0, 'wall_estimate_ms': 0, 'unknown': 0})
    for item in windows:
        total = totals[(item['phase'], item['source'])]
        if item.get('duration_ms') is not None:
            total['measured_ms'] += item['duration_ms']
        elif item.get('wall_estimate_ms') is not None:
            total['wall_estimate_ms'] += item['wall_estimate_ms']
        else:
            total['unknown'] += 1
    return [dict(phase=phase, source=source, **value) for (phase, source), value in sorted(totals.items())]


def report(runtime, run_id, after, limit):
    need(type(after) is int and after >= 0, 'Use a nonnegative report offset.')
    need(type(limit) is int and 1 <= limit <= 500, 'Use a report limit from 1 to 500.')
    _, state = _load(runtime, run_id)
    windows = _report_windows(state)
    gaps = [_window(f"gap-{left['sequence']}", 'unknown', 'event_gap_estimate', left['time'], right['time'])
            for left, right in zip(state['events'], state['events'][1:])]
    details = windows + gaps
    return {'version': 1, 'run_id': run_id, 'details': details[after:after+limit], 'after': after,
            'next_after': after + limit if after + limit < len(details) else None,
            'totals': _totals(windows), 'loop_findings': loops(state),
            'attribution': 'Intervals can overlap. Totals are not elapsed time. Event gaps may include work. Model time is unknown.'}


def _normalized(value):
    return ' '.join(str(value).casefold().split())


def _finding_key(finding):
    if finding.get('code'):
        return 'code', str(finding['code'])
    if finding.get('title') and finding.get('file'):
        return 'normalized_title_file', _normalized(finding['title']) + ':' + _normalized(finding['file'])
    return 'exact_normalized_detail', _normalized(finding.get('detail', finding.get('body', finding.get('message', ''))))


def _review_loops(state):
    attempts = {value['id']: value for value in state['attempt']}
    groups = defaultdict(list)
    for review in state['review']:
        task = attempts.get(review.get('attempt_id'), {}).get('task_id')
        if task is None:
            continue
        for finding in review.get('findings', []):
            if not isinstance(finding, dict):
                continue
            basis, key = _finding_key(finding)
            if key:
                occurrence = {'review_id': review['id'], 'attempt_id': review.get('attempt_id'), 'revision': review.get('candidate_commit')}
                if occurrence not in groups[(task, basis, key)]:
                    groups[(task, basis, key)].append(occurrence)
    return [dict(kind='repeated_review', task_id=task, match_basis=basis, key=key, occurrences=items, advisory=True)
            for (task, basis, key), items in groups.items() if len(items) >= 2]


def _check_signature(job, attempts):
    required = ('check', 'fingerprint', 'test_fingerprint', 'runner_fingerprint')
    if any(job.get(key) is None for key in required):
        return None
    task = job.get('task_id') or attempts.get(job.get('attempt_id'), {}).get('task_id')
    if task is None:
        return None
    fields = {key: job.get(key) for key in ('check_id', 'phase', *required, 'environment', 'lease', 'environment_generation')}
    if 'scope_revision' in job:
        fields['scope_revision'] = job['scope_revision']
    if 'qualification_revision' in job:
        fields['qualification_revision'] = job['qualification_revision']
    return task, json.dumps(fields, sort_keys=True)


def _check_loops(state):
    groups = defaultdict(list)
    attempts = {value['id']: value for value in state['attempt']}
    for job in state['job']:
        if job.get('status') not in {'passed', 'failed', 'cancelled', 'interrupted'}:
            continue
        signature = _check_signature(job, attempts)
        if signature:
            groups[signature].append({'job_id': job['id'], 'outcome': job['status']})
    return [dict(kind='repeated_check', task_id=key[0], match_basis='exact_recorded_input_signature', occurrences=items,
                 classification='repeated_success' if all(item['outcome'] == 'passed' for item in items) else 'possible_failed_retry', advisory=True)
            for key, items in groups.items() if len(items) >= 2]


def loops(state):
    return _review_loops(state) + _check_loops(state)


def _action(kind, tool=None, **arguments):
    return {'kind': kind, 'tool': tool, 'arguments': arguments}


def _select_task(tasks, requested):
    ordered = sorted(tasks, key=lambda item: _task_priority(item, tasks))
    if requested is None:
        return next(iter(ordered), None)
    task = next((item for item in tasks if item.get('task_id') == requested), None)
    need(task is not None, 'Unknown workflow task.')
    return task


def _task_priority(task, tasks):
    terminal = task.get('status') in {'integrated', 'abandoned'}
    blocked = bool(_dependency_blockers(task, tasks))
    priority = {'accepted': 0, 'submitted': 1, 'running': 2, 'pending': 3}.get(task.get('status'), 4)
    return terminal, blocked, priority, task.get('task_id', task['id'])


def _global_blockers(run, state):
    blockers = []
    for key, code in [('integrating_task', 'integration_reconciliation'), ('schema_staging', 'schema_staging_pending')]:
        if run.get(key):
            blockers.append({'code': code})
    if state.get('workspace') and state['workspace'].get('status') != 'ready':
        blockers.append({'code': 'parent_workspace_not_ready'})
    if any(value.get('active') for value in state['cleanup_lease']):
        blockers.append({'code': 'cleanup_lease_active'})
    if any(value.get('status') in {'running', 'pending'} for value in state['cleanup']):
        blockers.append({'code': 'cleanup_pending'})
    return blockers


def _candidate_evidence(runtime, run, task, attempt):
    evidence = {'verification': 'unverified', 'recorded_commit': attempt.get('candidate_commit')}
    try:
        tree = attempt['worktree']
        evidence['observed_commit'] = git(tree, 'rev-parse', 'HEAD')
        source, tests = fingerprints(tree, [None, task.get('test_paths', [])])
        evidence.update(source_fingerprint=source, test_fingerprint=tests, verification='observed')
        ready = runtime.task_readiness(run['id'], attempt['id'])
        blockers = ready['blockers']
        evidence['required_checks'] = qualification.required_checks(task)
        evidence['check_evidence'] = 'unverified' if any(item['code'] in {'check_evidence_missing', 'evidence_unavailable'} for item in blockers) else 'current'
    except Exception as exc:
        return evidence, [{'code': 'evidence_unavailable', 'category': type(exc).__name__}]
    if attempt.get('status') == 'submitted':
        changed = evidence['observed_commit'] != attempt.get('candidate_commit') or source != attempt.get('candidate_fingerprint')
        if changed:
            blockers.append({'code': 'resubmission_required'})
    return evidence, blockers


def _review_blocker(attempt, reviews):
    current = [value for value in reviews if value.get('attempt_id') == attempt['id'] and
               value.get('candidate_commit') == attempt.get('candidate_commit') and
               value.get('fingerprint') == attempt.get('candidate_fingerprint') and
               value.get('scope_revision') == attempt.get('scope_revision') and
               value.get('qualification_revision') == attempt.get('qualification_revision')]
    if not current or current[-1].get('decision') != 'accept':
        return [{'code': 'independent_review_missing'}]
    return []


def _dependency_blockers(task, tasks):
    by_id = {value.get('task_id'): value for value in tasks}
    return [{'code': 'dependency_pending', 'task_id': dependency} for dependency in task.get('depends_on', [])
            if by_id.get(dependency, {}).get('status') != 'integrated']


def _assignment_blockers(run, task, attempt, state):
    if 'model_policy' not in run.get('bundle', {}):
        return []
    assignments = state['agent_assignment']
    expected = (attempt.get('model_assignment_id'), attempt.get('agent_id'), 'implementation', task.get('task_id'))
    match = any(tuple(value.get(key) for key in ('id', 'agent_id', 'role', 'target_id')) == expected for value in assignments)
    return [] if match else [{'code': 'native_assignment_gap'}]


def _task_advice(runtime, run, task, state):
    blockers = _dependency_blockers(task, state['task'])
    attempts = {value['id']: value for value in state['attempt']}
    attempt = attempts.get(next(iter(reversed(task.get('attempts', []))), None))
    evidence = {'verification': 'unverified'}
    if task['status'] == 'pending':
        ready = runtime.task_dispatch_ready(run['id'], task['task_id'])
        action = _action('tool', 'agent_requirements', run_id=run['id'], role='implementation', target_id=task['task_id']) if ready['ready'] else _action('diagnose')
        return {'verification': 'unverified', 'attempt_budget': ready['attempt_budget']}, ready['blockers'], action
    if blockers:
        return evidence, blockers, _action('wait')
    if not attempt:
        return evidence, [], _action('tool', 'agent_requirements', run_id=run['id'], role='implementation', target_id=task['task_id'])
    blockers.extend(_assignment_blockers(run, task, attempt, state))
    if task['status'] in {'running', 'submitted'}:
        evidence, current = _candidate_evidence(runtime, run, task, attempt)
        blockers.extend(current)
        if task['status'] == 'submitted':
            blockers.extend(_review_blocker(attempt, state['review']))
        return evidence, blockers, _candidate_action(run, task, attempt, blockers)
    if task['status'] == 'accepted':
        return _accepted_advice(runtime, run, task, attempt, state, blockers)
    return evidence, blockers, _action('none')


def _accepted_advice(runtime, run, task, attempt, state, blockers):
    evidence, current = _candidate_evidence(runtime, run, task, attempt)
    blockers.extend(item for item in current if item['code'] != 'attempt_not_editable')
    blockers.extend(_review_blocker(attempt, state['review']))
    if evidence.get('observed_commit') != attempt.get('candidate_commit'):
        blockers.append({'code': 'resubmission_required'})
    action = _action('host_action') if blockers else _action('tool', 'task_integrate', run_id=run['id'], task_id=task['task_id'])
    return evidence, blockers, action


def _candidate_action(run, task, attempt, blockers):
    codes = {item['code'] for item in blockers}
    if 'native_assignment_gap' in codes:
        return _action('diagnose')
    if codes == {'independent_review_missing'}:
        return _action('tool', 'agent_requirements', run_id=run['id'], role='task_review', target_id=attempt['id'])
    if codes:
        return _action('host_action')
    tool = 'task_accept' if task['status'] == 'submitted' else 'task_submit'
    return _action('tool', tool, run_id=run['id'], attempt_id=attempt['id'])


def _active_jobs(jobs):
    return [dict(id=job['id'], status=job['status'], liveness='unknown', attempt_id=job.get('attempt_id'), check_id=job.get('check_id'))
            for job in jobs if job.get('status') in {'queued', 'running'}]


def _parent_resources(workspace):
    identity = dict(workspace['database_identity']) if workspace.get('database_identity') else None
    if identity and identity.get('host') in {'localhost', '127.0.0.1', '::1'}:
        identity['host'] = 'loopback'
    return {'dependency:' + str(workspace.get('dependency_target') or workspace['parent_path']): 'dependencies',
            'database:' + json.dumps(identity, sort_keys=True): 'database',
            'integration:' + workspace['common_dir'] + ':' + workspace['parent_path']: 'integration'}


def _parent_lease_evidence(workspace):
    if workspace is None:
        return {'verification': 'not_applicable', 'leases': []}
    path = Path(tempfile.gettempdir()) / f'ub-execute-parent-leases-{os.getuid()}.sqlite3'
    try:
        need(not path.is_symlink(), 'The parent lease database must not be a symlink.')
        if not path.exists():
            return {'verification': 'observed', 'leases': []}
        resources = _parent_resources(workspace)
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=0.05)) as db:
            rows = db.execute('SELECT resource,mode FROM leases WHERE resource IN (?,?,?)', tuple(resources)).fetchall()
        leases = [{'kind': resources[resource], 'mode': mode} for resource, mode in rows]
        return {'verification': 'observed', 'leases': sorted(leases, key=lambda item: (item['kind'], item['mode']))}
    except Exception as exc:
        return {'verification': 'unavailable', 'leases': [], 'category': type(exc).__name__}


def _lease_advice(evidence, action):
    if action.get('tool') not in {'task_claim', 'task_submit', 'task_accept', 'task_integrate'}:
        return action, []
    if evidence['verification'] == 'unavailable':
        return _action('diagnose'), [{'code': 'parent_lease_evidence_unavailable'}]
    if action.get('tool') == 'task_integrate' and any(item['kind'] == 'integration' for item in evidence['leases']):
        return _action('wait'), [{'code': 'parent_lease_conflict', 'resource_kind': 'integration'}]
    return action, []


def status(runtime, run_id, task_id):
    run, state = _load(runtime, run_id)
    task = _select_task(state['task'], task_id)
    blockers = _global_blockers(run, state)
    evidence, next_action = {'verification': 'unverified'}, _action('none')
    active = _active_jobs(state['job'])
    if run['status'] == 'active' and not blockers and task:
        evidence, task_blockers, next_action = _task_advice(runtime, run, task, state)
        blockers.extend(task_blockers)
        if active:
            next_action = _action('diagnose')
            blockers.append({'code': 'worker_liveness_unknown', 'action': 'Explicitly reconcile check workers.'})
    elif blockers:
        next_action = _action('diagnose')
    if run['status'] != 'active':
        next_action = _action('none')
    parent_leases = _parent_lease_evidence(state['workspace'])
    next_action, lease_blockers = _lease_advice(parent_leases, next_action)
    blockers.extend(lease_blockers)
    return {'version': 1, 'run_id': run_id, 'run_state': run['status'],
            'task': {'task_id': task.get('task_id'), 'state': task['status']} if task else None,
            'other_tasks': [{'task_id': value.get('task_id'), 'state': value['status']} for value in state['task'] if value != task],
            'active_jobs': active, 'blockers': blockers, 'evidence': evidence, 'parent_leases': parent_leases, 'loop_findings': loops(state),
            'next_action': next_action, 'advisory': 'Snapshot advice only. Every mutating tool rechecks its gates.'}


def _prepare_operation(runtime, run_id, operation):
    from . import tools
    need(isinstance(operation, dict) and set(operation) == {'tool', 'arguments'}, 'Use a tool and arguments for each batch operation.')
    name, arguments = operation['tool'], operation['arguments']
    need(isinstance(name, str) and name in BATCH_TOOLS, 'The tool is not allowed in a coordination batch.')
    need(isinstance(arguments, dict), 'Batch arguments must be an object.')
    arguments = dict(arguments)
    schema = tools._definition(name)['inputSchema']
    if 'run_id' in schema['properties']:
        need(arguments.get('run_id', run_id) == run_id, 'A batch operation belongs to another run.')
        arguments['run_id'] = run_id
    definition = tools._validate_tool_arguments(name, arguments)
    for key, value in arguments.items():
        tools._validate_value(key, value, definition['properties'][key]['type'])
    _operation_scope(runtime, run_id, arguments)
    return name, arguments


def _operation_scope(runtime, run_id, arguments):
    with runtime.store.read() as db:
        runtime._run(db, run_id)
        if arguments.get('task_id') is not None:
            runtime._task(db, run_id, arguments['task_id'])
        _agent_target_scope(runtime, db, run_id, arguments)
        for key, kind in [('job_id', 'job'), ('attempt_id', 'attempt'), ('activity_id', 'workflow_activity')]:
            if arguments.get(key):
                value = runtime.store.get(db, kind, arguments[key])
                need(value['run_id'] == run_id, 'A batch target belongs to another run.')


def _agent_target_scope(runtime, db, run_id, arguments):
    if 'target_id' not in arguments:
        return
    target, role = arguments['target_id'], arguments.get('role')
    if role == 'implementation':
        runtime._task(db, run_id, target)
    elif role == 'final_review':
        need(target == run_id, 'A batch agent target belongs to another run.')
    elif role in {'task_review', 'schema_review'}:
        kind = 'attempt' if role == 'task_review' else 'schema_proposal'
        value = runtime.store.get(db, kind, target)
        need(value['run_id'] == run_id, 'A batch agent target belongs to another run.')


def _batch_save(runtime, value):
    with runtime.store.transaction() as db:
        runtime.store.put(db, 'coordination_batch', value)


def batch(runtime, run_id, operations, reason):
    from . import tools
    text(reason, 'an action reason')
    need(isinstance(operations, list) and 1 <= len(operations) <= 20, 'Use 1 to 20 batch operations.')
    prepared = [_prepare_operation(runtime, run_id, operation) for operation in operations]
    audit = {'id': identifier('batch'), 'run_id': run_id, 'status': 'running', 'progress': []}
    _batch_save(runtime, audit)
    completed, failed_index, error = [], None, None
    for index, (name, arguments) in enumerate(prepared):
        try:
            result = tools.call(runtime, name, arguments)
        except Exception as exc:
            failed_index, error = index, {'category': type(exc).__name__}
            audit['progress'].append({'tool': name, 'outcome': 'failed', 'category': type(exc).__name__})
            break
        completed.append({'index': index, 'tool': name, 'result': result})
        progress = {'tool': name, 'outcome': 'succeeded'}
        if isinstance(result, dict) and isinstance(result.get('id'), str):
            progress['id'] = result['id']
        audit['progress'].append(progress)
        _batch_save(runtime, audit)
    audit['status'] = 'failed' if error else 'completed'
    _batch_save(runtime, audit)
    try:
        snapshot = runtime.workflow_status(run_id)
    except Exception as exc:
        snapshot = {'verification': 'unavailable', 'category': type(exc).__name__}
    return {'version': 1, 'id': audit['id'], 'run_id': run_id, 'completed': completed,
            'failed_index': failed_index, 'error': error, 'snapshot': snapshot, 'replay': 'Never replay completed operations automatically.'}
