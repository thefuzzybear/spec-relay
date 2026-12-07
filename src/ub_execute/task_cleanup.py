"""Opt-in cleanup of integrated task checkouts with aggregate retention."""
import time
from pathlib import Path

from .cleanup import CleanupManager
from .cleanup_inventory import digest, git
from .contracts import text
from .store import WorkflowError, identifier


def policy(runtime, db, run_id):
    records = runtime.store.list(db, 'task_cleanup_policy', run_id)
    return records[0] if records else None


def enable(runtime, run_id, reason):
    text(run_id, 'the run ID')
    text(reason, 'the task cleanup authorization reason')
    with runtime.store.transaction() as db:
        run = runtime._run(db, run_id)
        if run['status'] not in {'active', 'complete'}:
            raise WorkflowError('Task cleanup requires an active or complete run.')
        if git(run['worktree'], 'rev-parse', 'HEAD') != run['integration_commit']:
            raise WorkflowError('The aggregate must match its recorded integration revision.')
        existing = policy(runtime, db, run_id)
        if existing:
            return existing
        if any(r.get('active') for r in runtime.store.list(db, 'cleanup_lease', run_id)):
            raise WorkflowError('Wait for active cleanup before enabling task cleanup.')
        record = {'id': run_id + '/task-cleanup', 'run_id': run_id,
                  'version': 1, 'aggregate': run['worktree'], 'retain_aggregate': True,
                  'authorized': True, 'created_at': time.time()}
        runtime.store.put(db, 'task_cleanup_policy', record)
        runtime.store.event(db, run_id, 'task_cleanup_enabled', reason, record)
    enqueue(runtime, run_id)
    return record


def permission(manager, db, run, resource):
    configured = policy(manager.runtime, db, run['id'])
    if configured is None:
        return False
    if not resource.get('attempt_id'):
        raise WorkflowError('The aggregate worktree is retained by the task cleanup policy.')
    if run['status'] not in {'active', 'complete'} or configured['aggregate'] != run['worktree']:
        raise WorkflowError('The task cleanup policy no longer matches this run.')
    if configured.get('v2_parent_state'):
        from .workflow_v2.parent_run import ParentRun
        from .workflow_v2.task_cleanup import validate_accepted, validate_aggregate
        parent = ParentRun(configured['v2_parent_state'], read_only=True)
        try:
            if parent.identity != configured['v2_parent_identity']:
                raise WorkflowError('The parent cleanup identity changed.')
            validate_aggregate(parent)
            attempt = manager.store.get(db, 'attempt', resource['attempt_id'])
            validate_accepted(parent, attempt['v2_binding'])
        finally:
            parent.close()
    # Accepted integration is authoritative even for cherry-picked task commits.
    manager._expected_head(db, run, resource)
    attempt = manager.store.get(db, 'attempt', resource['attempt_id'])
    task = manager.store.get(db, 'task', run['id'] + '/' + attempt['task_id'])
    integrated = task.get('integrated_commit')
    if not integrated or git(run['worktree'], 'rev-parse', 'HEAD') != run['integration_commit']:
        raise WorkflowError('The aggregate no longer matches its recorded integration revision.')
    git(run['worktree'], 'merge-base', '--is-ancestor', integrated, run['integration_commit'])
    return True


def guard_attempt(runtime, db, run_id, attempt_id):
    if attempt_id is None or policy(runtime, db, run_id) is None:
        return
    resource = next((r for r in runtime.store.list(db, 'cleanup_resource', run_id)
                     if r['id'] == attempt_id), None)
    leases = runtime.store.list(db, 'cleanup_lease', run_id)
    if (resource and resource.get('removed') or
            any(r['id'] == attempt_id and r.get('active') for r in leases)):
        raise WorkflowError('The task worktree is archived or reserved for cleanup.')


def _plan(manager, db, run):
    candidates, blocked = [], []
    leases = {r['id'] for r in manager.store.list(db, 'cleanup_lease', run['id']) if r.get('active')}
    for resource in manager._resources(db, run):
        if not resource.get('attempt_id') or resource.get('removed') or resource['id'] in leases:
            continue
        attempt = manager.store.get(db, 'attempt', resource['attempt_id'])
        task = manager.store.get(db, 'task', run['id'] + '/' + attempt['task_id'])
        if task['status'] != 'integrated' or attempt['status'] != 'accepted':
            continue
        item = {'resource_id': resource['id'], 'path': resource['path']}
        try:
            item['snapshot'] = manager._inspect(db, run, resource)
            item['digest'] = digest(item['snapshot'])
            candidates.append(item)
        except (WorkflowError, OSError, KeyError) as exc:
            blocked.append({**item, 'reason': str(exc)})
    return candidates, blocked


def enqueue(runtime, run_id):
    """Schedule eligible task removal without changing execution acceptance."""
    manager = CleanupManager(runtime)
    try:
        with runtime.store.read() as db:
            if policy(runtime, db, run_id) is None:
                return None
        with runtime.store.transaction() as db:
            if policy(runtime, db, run_id) is None:
                return None
            run = runtime.store.get(db, 'run', run_id)
            candidates, blocked = _plan(manager, db, run)
            if not candidates:
                return {'status': 'pending' if blocked else 'idle', 'blocked': blocked}
            plan = {'id': identifier('cleanup-plan'), 'run_id': run_id, 'candidates': candidates,
                    'blocked': [], 'created_at': time.time()}
            plan['digest'] = digest(plan)
            runtime.store.put(db, 'cleanup_plan', plan)
            runtime.store.event(db, run_id, 'task_cleanup_planned', 'Preserve and remove released integrated task worktrees.',
                                {'plan_id': plan['id'], 'digest': plan['digest']})
        return manager.apply(plan['id'], 'Apply the authorized per-task cleanup policy.')
    except Exception as exc:
        # Failure affects cleanup, never the accepted implementation result.
        try:
            with runtime.store.transaction() as db:
                runtime.store.event(db, run_id, 'task_cleanup_enqueue_failed', 'Preserve the task worktree.',
                                    {'error_type': type(exc).__name__})
        except Exception:
            pass  # A cleanup audit failure must not alter accepted execution.
        return {'status': 'blocked', 'error_type': type(exc).__name__}


def status(runtime, run_id):
    with runtime.store.read() as db:
        run = runtime._run(db, run_id)
        configured = policy(runtime, db, run_id)
        resources = runtime.store.list(db, 'cleanup_resource', run_id)
        tasks = runtime.store.list(db, 'task', run_id)
        jobs = runtime.store.list(db, 'cleanup', run_id)
        leases = runtime.store.list(db, 'cleanup_lease', run_id)
        by_id = {r['id']:r for r in resources}
        attempts = runtime.store.list(db,'attempt',run_id)
        remaining = [{'resource_id': a['id'], 'path': a['worktree'],
                      'ownership': by_id.get(a['id'],{}).get('ownership','unknown')}
                     for a in attempts if not by_id.get(a['id'],{}).get('removed')]
        exists = Path(run['worktree']).is_dir()
        try:
            current = exists and git(run['worktree'], 'rev-parse', 'HEAD') == run['integration_commit']
        except (WorkflowError, OSError):
            current = False
        return {'run_id': run_id, 'enabled': configured is not None, 'aggregate': run['worktree'],
                'aggregate_exists': exists, 'aggregate_current': current, 'remaining_task_worktrees': remaining,
                'removed': [r for r in resources if r.get('removed')], 'jobs': jobs,
                'cleanup_complete': bool(configured and not remaining and tasks and
                    not any(x.get('active') for x in leases) and
                    not any(x['status'] in {'queued','running'} for x in jobs) and
                    all(t['status'] == 'integrated' for t in tasks) and current)}
