"""Bridge accepted frozen V2 children to preservation-first task cleanup."""
from pathlib import Path

from .contracts import WorkflowError, digest_json
from .parent_run import _read, _publish
from ..cleanup import resource_manifest
from ..cleanup_inventory import exact_path, git_identity, registrations, git
from ..runtime import Runtime


def _config(parent):
    path = parent.directory / 'task-cleanup.json'
    if not path.exists() and not path.is_symlink():
        return None
    value = _read(path)
    if (not isinstance(value,dict) or set(value) != {'version','parent_identity','aggregate','aggregate_identity'} or
            type(value['version']) is not int or value['version'] != 1 or value['parent_identity'] != parent.identity):
        raise WorkflowError('The parent cleanup policy identity changed.')
    identity = value['aggregate_identity']
    if (not isinstance(value['aggregate'], str) or not Path(value['aggregate']).is_absolute() or
            not isinstance(identity, dict) or
            set(identity) != {'path_identity','common_identity','common_dir','git_dir','branch'} or
            any(not isinstance(identity[k], str) or not identity[k] for k in ('common_dir','git_dir','branch')) or
            any(not isinstance(identity[k], list) or len(identity[k]) != 2 or
                any(type(n) is not int for n in identity[k]) for k in ('path_identity','common_identity'))):
        raise WorkflowError('The parent cleanup policy is malformed.')
    return value


def _runtime(parent):
    path = parent.directory / 'task-cleanup-state'
    if path.is_symlink():
        raise WorkflowError('Task cleanup state cannot use a symlink.')
    return Runtime(str(path))


def _run_id(parent):
    return 'run-' + parent.identity[:24]


def configure(parent, aggregate_worktree, reason):
    if not isinstance(reason, str) or not reason.strip():
        raise WorkflowError('Provide the task cleanup authorization reason.')
    aggregate = exact_path(aggregate_worktree)
    identity = git_identity(aggregate)
    root = parent.package['repository_root']
    repo_identity = git_identity(root)
    listed = registrations(root)
    if (identity['common_dir'] != repo_identity['common_dir'] or
            str(aggregate) == listed[0]['worktree'] or
            not any(x.get('worktree') == str(aggregate) for x in listed) or
            not identity['branch'] or identity['branch'] == parent.package['admission_inputs']['policy'].get('integration_ref')):
        raise WorkflowError('The aggregate must be a separate registered branch worktree in the same repository.')
    value = {'version': 1, 'parent_identity': parent.identity, 'aggregate': str(aggregate),
             'aggregate_identity': {k: identity[k] for k in ('path_identity','common_identity','common_dir','git_dir','branch')}}
    prior = _config(parent)
    if prior is not None and prior != value:
        raise WorkflowError('The parent already binds a different aggregate cleanup policy.')
    runtime = _runtime(parent)
    run_id = _run_id(parent)
    if prior is None:
        with runtime.store.transaction() as db:
            run = {'id': run_id, 'status': 'active', 'repository': root, 'worktree': str(aggregate),
                   'base_commit': identity['head'], 'integration_commit': identity['head'],
                   'integration_branch': identity['branch'], 'integration_owned': False, 'bundle': {}}
            runtime.store.put(db, 'run', run)
            runtime.store.put(db, 'cleanup_resource', resource_manifest(run))
        # Only publish after the durable bridge state exists.
        _publish(parent.directory / 'task-cleanup.json', value)
    runtime.task_cleanup_enable(run_id, reason)
    with runtime.store.transaction() as db:
        record = runtime.store.list(db, 'task_cleanup_policy', run_id)[0]
        record.update(v2_parent_state=str(parent.directory), v2_parent_identity=parent.identity)
        runtime.store.put(db, 'task_cleanup_policy', record)
    return status(parent)


def track(parent, task_id, owner, fence, child_id):
    if _config(parent) is None:
        raise WorkflowError('Configure task cleanup before recording an owned task worktree.')
    prepared = parent.prepared.get(child_id)
    row = parent.coordinator.db.execute('SELECT owner,fence,state FROM parent_tasks WHERE id=?',(task_id,)).fetchone()
    if (prepared is None or prepared['task_id'] != task_id or prepared['owner'] != owner or
            row is None or row[0] != owner or row[1] != fence or row[2] not in ('claimed','dispatching')):
        raise WorkflowError('Task cleanup ownership requires the current prepared task claim.')
    root = exact_path(prepared['workflow']['repository_root'])
    configured = _config(parent)
    if (root == Path(configured['aggregate']) or parent.directory.is_relative_to(root) or
            Path(parent.package['repository_root']).resolve() == root):
        raise WorkflowError('An aggregate, parent repository, or evidence root cannot be a cleanup child.')
    identity = git_identity(root)
    if identity['common_dir'] != configured['aggregate_identity']['common_dir']:
        raise WorkflowError('The task worktree belongs to another Git repository.')
    listed = registrations(parent.package['repository_root'])
    if str(root) == listed[0]['worktree']:
        raise WorkflowError('The primary Git checkout cannot be a cleanup child.')
    runtime = _runtime(parent)
    run_id = _run_id(parent)
    attempt_id = 'attempt-' + digest_json({'task':task_id,'child':child_id,'fence':fence})[:24]
    with runtime.store.transaction() as db:
        old = [r for r in runtime.store.list(db,'attempt',run_id) if r['id'] == attempt_id]
        if old:
            if old[0]['v2_binding'] != {'task_id':task_id,'owner':owner,'fence':fence,'child_id':child_id}:
                raise WorkflowError('The cleanup child binding changed.')
            return old[0]
        if any(r['worktree'] == str(root) for r in runtime.store.list(db,'attempt',run_id)):
            raise WorkflowError('Another task already owns this cleanup worktree.')
        run = runtime.store.get(db,'run',run_id)
        attempt = {'id':attempt_id,'run_id':run_id,'task_id':task_id,'status':'running',
                   'worktree':str(root),'base_commit':identity['head'],
                   'v2_binding':{'task_id':task_id,'owner':owner,'fence':fence,'child_id':child_id}}
        runtime.store.put(db,'attempt',attempt)
        runtime.store.put(db,'task',{'id':run_id+'/'+task_id,'run_id':run_id,'status':'running','attempts':[attempt_id]})
        runtime.store.put(db,'cleanup_resource',resource_manifest(run,attempt))
    return attempt


def artifacts(parent, task_id, owner, fence, child_id, paths, reason):
    if _config(parent) is None:
        raise WorkflowError('Configure task cleanup before recording generated files.')
    binding = {'task_id':task_id,'owner':owner,'fence':fence,'child_id':child_id}
    row = parent.coordinator.db.execute('SELECT owner,fence,state FROM parent_tasks WHERE id=?',(task_id,)).fetchone()
    if row is None or row[0] != owner or row[1] != fence or row[2] not in ('claimed','dispatching','accepted'):
        raise WorkflowError('Generated file registration requires the current task claim.')
    runtime = _runtime(parent)
    with runtime.store.read() as db:
        attempts = [x for x in runtime.store.list(db,'attempt',_run_id(parent)) if x['v2_binding'] == binding]
    if len(attempts) != 1:
        raise WorkflowError('The task has no recorded cleanup ownership manifest.')
    return runtime.artifact_register(_run_id(parent),attempts[0]['id'],paths,reason)


def validate_accepted(parent, binding):
    row = parent.coordinator.db.execute('SELECT state,owner,fence,evidence FROM parent_tasks WHERE id=?',
                                        (binding['task_id'],)).fetchone()
    if row is None or row[0] != 'accepted' or row[1] != binding['owner'] or row[2] != binding['fence']:
        raise WorkflowError('Only the current accepted task claim permits cleanup.')
    from .contracts import strict_loads
    evidence = strict_loads(row[3])
    if (evidence['child_id'] != binding['child_id'] or
            parent._verify(binding['task_id'],binding['owner'],binding['child_id'],evidence['child_evidence']) is not True):
        raise WorkflowError('Current frozen acceptance evidence is required before task cleanup.')
    return parent.children[binding['child_id']]['workflow']['frozen_source']['snapshot']['source']['commit']


def validate_aggregate(parent):
    configured = _config(parent)
    identity = git_identity(configured['aggregate'])
    if any(identity[k] != value for k,value in configured['aggregate_identity'].items()):
        raise WorkflowError('The recorded aggregate worktree identity changed.')
    return identity


def sync(parent):
    configured = _config(parent)
    if configured is None:
        return None
    aggregate = configured['aggregate']
    identity = validate_aggregate(parent)
    from .integration_evidence import _frontier
    frontier = _frontier(parent)
    git(aggregate,'merge-base','--is-ancestor',identity['head'],frontier)
    if git(aggregate,'status','--porcelain','--untracked-files=normal'):
        raise WorkflowError('The aggregate contains changes; automatic advancement is blocked.')
    if identity['head'] != frontier:
        git(aggregate,'-c','core.hooksPath=/dev/null','-c','commit.gpgsign=false','merge','--ff-only',frontier)
    runtime = _runtime(parent)
    run_id = _run_id(parent)
    with runtime.store.transaction() as db:
        attempts = runtime.store.list(db,'attempt',run_id)
    validated = []
    for attempt in attempts:
        row = parent.coordinator.db.execute('SELECT state FROM parent_tasks WHERE id=?',(attempt['task_id'],)).fetchone()
        if row and row[0] == 'accepted':
            commit = validate_accepted(parent,attempt['v2_binding'])
            source = parent.prepared[attempt['v2_binding']['child_id']]['workflow']['repository_root']
            record = _read(parent.directory/'integrated-children'/(digest_json(attempt['v2_binding']['child_id'])+'.json'))
            child_head = record['child_commit']
            if Path(source).exists() and git(source,'rev-parse','HEAD') != child_head:
                raise WorkflowError('The child worktree no longer contains its accepted task commit.')
            git(aggregate,'merge-base','--is-ancestor',child_head,frontier)
            validated.append((attempt,child_head,commit))
    with runtime.store.transaction() as db:
        run = runtime.store.get(db,'run',run_id);run['integration_commit']=frontier;runtime.store.put(db,'run',run)
        for attempt,child_head,commit in validated:
            attempt.update(status='accepted',candidate_commit=child_head)
            runtime.store.put(db,'attempt',attempt)
            task = runtime.store.get(db,'task',run_id+'/'+attempt['task_id'])
            task.update(status='integrated',integrated_commit=commit);runtime.store.put(db,'task',task)
    return runtime


def release(parent, task_id, owner, fence, child_id, agent_id, reason):
    runtime = sync(parent)
    if runtime is None:
        raise WorkflowError('Task cleanup is not configured.')
    binding = {'task_id':task_id,'owner':owner,'fence':fence,'child_id':child_id}
    validate_accepted(parent,binding)
    with runtime.store.read() as db:
        attempts = [r for r in runtime.store.list(db,'attempt',_run_id(parent)) if r['v2_binding']==binding]
    if len(attempts) != 1:
        raise WorkflowError('The task has no recorded cleanup ownership manifest.')
    attempt = attempts[0]
    with runtime.store.read() as db:
        resource = runtime.store.get(db,'cleanup_resource',attempt['id'])
    if not resource.get('removed'):
        runtime.writer_release(_run_id(parent),attempt['id'],agent_id,reason)
    return status(parent)


def automatic(parent):
    try:
        if _config(parent) is None:
            return
        runtime = sync(parent)
        runtime._auto_task_cleanup(_run_id(parent))
    except Exception as exc:
        try:
            runtime = _runtime(parent)
            with runtime.store.transaction() as db:
                runtime.store.event(db,_run_id(parent),'task_cleanup_sync_blocked','Preserve all task worktrees.',
                                    {'error_type':type(exc).__name__})
        except Exception:
            pass  # Preserve the original integration result even if audit storage fails.


def status(parent):
    if _config(parent) is None:
        return {'enabled':False,'remaining_task_worktrees':[],'cleanup_complete':False}
    runtime = _runtime(parent)
    result = runtime.task_cleanup_status(_run_id(parent))
    with runtime.store.read() as db:
        attempts = runtime.store.list(db,'attempt',_run_id(parent))
    tracked = {x['v2_binding']['child_id'] for x in attempts}
    missing = [key for key in parent.prepared if key not in tracked]
    result['untracked_children'] = missing
    accepted = all(row['state'] == 'accepted' for row in parent.coordinator.status())
    from .integration_evidence import _frontier
    try:
        identity = validate_aggregate(parent)
        result['aggregate_current'] = identity['head'] == _frontier(parent)
    except (WorkflowError, OSError):
        result['aggregate_current'] = False
    result['cleanup_complete'] = result['cleanup_complete'] and accepted and not missing and result['aggregate_current']
    return result
