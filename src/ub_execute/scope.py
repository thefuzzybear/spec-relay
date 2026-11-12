"""Add exact task paths with an audit record and fresh evidence requirements."""

from pathlib import Path, PurePosixPath
import time

from .contracts import names, need, text
from .processes import is_locked
from .store import identifier
from .workspace import git, inside, relative_path, selected


def allows(task, path):
    exact = task.get('scope_exact_paths', [])
    prefixes = [value for value in task.get('scope', []) if value not in exact]
    return path in exact or selected(path, prefixes)


def current_revision(task, record):
    return all(task.get(key) == record.get(key) for key in ('scope_revision', 'qualification_revision'))


def stamp_revision(task, record):
    for key in ('scope_revision', 'qualification_revision'):
        if task and key in task:
            record[key] = task[key]
    return record


def require_fresh_reviewer(runtime, db, run_id, attempt, reviewer_id):
    if 'scope_revision' not in attempt:
        return
    prior = runtime.store.list(db, 'review', run_id)
    reused = any(value['reviewer_id'] == reviewer_id and value['attempt_id'] == attempt['id']
                 and not current_revision(attempt, value) for value in prior)
    need(not reused, 'Use a fresh reviewer after scope amendment.')


def _validate_paths(paths):
    names(paths, 'additional scope paths')
    for path in paths:
        relative_path(path)
        need(str(PurePosixPath(path)) == path and not any(char in path for char in '*?[]'),
             'Scope amendments require canonical exact file paths without patterns.')


def _ancestors(task, by_id):
    pending = list(task.get('depends_on', []))
    seen = set()
    while pending:
        key = pending.pop()
        if key not in seen:
            seen.add(key)
            pending.extend(by_id[key].get('depends_on', []))
    return seen


def _ownership(task, tasks, paths):
    by_id = {value['task_id']: value for value in tasks}
    ancestors = _ancestors(task, by_id)
    ordered = []
    for other in tasks:
        if other['task_id'] == task['task_id']:
            continue
        overlaps = any(allows(other, path) or selected(value, [path])
                       for path in paths for value in other.get('scope', []))
        if not overlaps:
            continue
        related = other['task_id'] in ancestors or task['task_id'] in _ancestors(other, by_id)
        need(related, f"The scope amendment has an ownership conflict with task {other['task_id']}.")
        ordered.append(other['task_id'])
    return sorted(ordered)


def _attempt(runtime, db, run, task):
    if not task.get('attempts'):
        need(task['status'] == 'pending', 'The task has no current attempt.')
        return None
    attempt = runtime._attempt(db, run['id'], task['attempts'][-1])
    need(attempt['task_id'] == task['task_id'], 'The attempt belongs to another task.')
    if task['status'] == 'pending':
        need(attempt['status'] == 'abandoned', 'Reconcile the prior attempt before scope amendment.')
        return None
    need(attempt['status'] == task['status'], 'Reconcile the current task and attempt before scope amendment.')
    return attempt


def _idle_checks(runtime, db, run, task):
    attempts = set(task.get('attempts', []))
    for job in runtime.store.list_jobs(db, run['id']):
        if job.get('attempt_id') not in attempts:
            continue
        busy = job['status'] in {'queued', 'running'} or runtime._worker_alive(job)
        busy = busy or is_locked(Path(job['directory']) / 'command.lock')
        need(not busy, 'Finish or cancel and reconcile task checks before scope amendment.')


def _file_paths(run, attempt, task, paths):
    tree = attempt['worktree'] if attempt else run['worktree']
    for path in paths:
        need(not allows(task, path), 'The requested path is already in the task scope.')
        need(not inside(tree, path).is_dir(), 'Scope amendments add exact files, not directories.')
    return tree


def amend(runtime, run_id, task_id, paths, expected_scope, orchestrator_id, authorization, reason):
    _validate_paths(paths)
    names(expected_scope, 'expected task scope')
    text(orchestrator_id, 'an orchestrator agent ID')
    text(authorization, 'the scope authorization reference')
    text(reason, 'a scope amendment reason')
    with runtime.store.transaction() as db:
        run = runtime._run(db, run_id, active=True)
        need(not run.get('integrating_task'), 'Reconcile the pending integration before scope amendment.')
        task = runtime._task(db, run_id, task_id)
        need(task['status'] in {'pending', 'running', 'submitted', 'accepted'},
             'Only an unfinished task can receive a scope amendment.')
        need(task['scope'] == expected_scope, 'The task scope changed. Read task_context before another amendment.')
        attempt = _attempt(runtime, db, run, task)
        _idle_checks(runtime, db, run, task)
        tree = _file_paths(run, attempt, task, paths)
        ordered = _ownership(task, runtime.store.list(db, 'task', run_id), paths)
        record = _record(run, task, attempt, paths, orchestrator_id, authorization, ordered, tree)
        _apply(runtime, db, task, attempt, record)
        runtime.store.event(db, run_id, 'task_scope_amended', reason, record)
        return record


def _record(run, task, attempt, paths, orchestrator_id, authorization, ordered, tree):
    return dict(id=identifier('scope'), run_id=run['id'], task_id=task['task_id'],
                revision=task.get('scope_revision', 0) + 1, before_scope=list(task['scope']),
                after_scope=[*task['scope'], *paths], paths=list(paths), orchestrator_id=orchestrator_id,
                authorization=authorization, ordered_overlaps=ordered, created_at=time.time(),
                previous_status=task['status'], attempt_id=attempt['id'] if attempt else None,
                candidate_commit=git(tree, 'rev-parse', 'HEAD'), required_runtime='0.5.1')


def _apply(runtime, db, task, attempt, record):
    task.update(scope=record['after_scope'], scope_revision=record['revision'],
                scope_exact_paths=[*task.get('scope_exact_paths', []), *record['paths']])
    if attempt:
        task['status'] = 'running'
        attempt.update(status='running', scope_revision=record['revision'])
        runtime.store.put(db, 'attempt', attempt)
    runtime.store.put(db, 'task', task)
    runtime.store.put(db, 'scope_amendment', record)
