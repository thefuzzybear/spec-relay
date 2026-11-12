"""Explicit qualification on unchanged source with current per-case jobs."""

import hashlib
import json
import time

from .contracts import names, need, text
from .recovery import authority, pending_task
from .store import identifier, WorkflowError
from .workspace import git, inside, require_clean, fingerprint


def evidence_only(task):
    return bool(task.get('qualification_revision')) and task.get('qualification', {}).get('mode') == 'evidence_only'


def required_checks(task):
    extra = task['qualification']['checks'] if evidence_only(task) else {}
    return [*task['checks'], *extra]


def check_definition(run, task, check_id):
    extra = task['qualification']['checks'] if task and evidence_only(task) else {}
    need(check_id in run['bundle']['checks'] or check_id in extra, 'Unknown check ID.')
    return extra[check_id] if check_id in extra else run['bundle']['checks'][check_id]


def resolve_check(runtime, db, run, check_id, attempt_id):
    if check_id in run['bundle']['checks']:
        return run['bundle']['checks'][check_id]
    need(attempt_id is not None and check_id.startswith('qualification-'), 'Unknown check ID.')
    try:
        attempt = runtime._attempt(db, run['id'], attempt_id)
        task = runtime._task(db, run['id'], attempt['task_id'])
    except WorkflowError:
        raise WorkflowError('Unknown check ID.') from None
    return check_definition(run, task, check_id)


def stamp_case(task, job):
    if not evidence_only(task or {}):
        return
    mapping = task['qualification']['case_checks']
    case = next((key for key, value in mapping.items() if value == job['check_id']), None)
    if case is not None:
        job['qualification_case'] = case


def command_result(job):
    from .qualification_runners import result
    result(job)


def validate_registration(runtime, db, run, task):
    if not task or not evidence_only(task):
        return
    record = runtime.store.get(db, 'qualification_config', task['qualification_revision'])
    need(record['run_id'] == run['id'] and record['task_id'] == task['task_id']
         and record['qualification'] == task['qualification'], 'The qualification audit record does not match the task.')


def _manifest(tree, path, milestone):
    source = inside(tree, path)
    need(source.is_file() and source.stat().st_size <= 1024 * 1024, 'Provide a qualification manifest no larger than one MiB.')
    data = source.read_bytes()
    manifest = json.loads(data)
    stages = [item for item in manifest.get('milestones', []) if item.get('id') == milestone]
    need(len(stages) == 1, 'The manifest must contain exactly one selected milestone.')
    cases = stages[0].get('cases')
    names(cases, 'registered qualification cases')
    return cases, hashlib.sha256(data).hexdigest()


def _configuration(runtime, run, task, config):
    required = {'manifest', 'milestone', 'cases'}
    need(isinstance(config, dict) and required <= set(config) <= required | {'cargo_home', 'cargo_target_dir'},
         'Provide manifest, milestone, and case commands for qualification.')
    text(config['milestone'], 'the registered milestone')
    cases, digest = _manifest(run['worktree'], config['manifest'], config['milestone'])
    commands = config['cases']
    need(isinstance(commands, dict) and set(commands) == set(cases), 'Configure every registered case exactly once.')
    checks = {}
    for index, case in enumerate(cases):
        from .qualification_runners import definition
        check = definition(run['worktree'], case, commands[case])
        _cargo_paths(runtime, check, config)
        key = f'qualification-{index}'
        need(key not in run['bundle']['checks'], 'A qualification check ID conflicts with the saved bundle.')
        checks[key] = check
    return dict(mode='evidence_only', manifest=config['manifest'], manifest_digest=digest, base_commit=run['integration_commit'],
                milestone=config['milestone'], cases=cases, checks=checks,
                case_checks=dict(zip(cases, checks)), requirements=list(task['requirements']))


def _cargo_paths(runtime, check, config):
    from pathlib import Path
    for key in ('cargo_home', 'cargo_target_dir'):
        if key not in config:
            continue
        path = Path(config[key]).resolve()
        need(path.is_relative_to(runtime.store.root), 'Qualification Cargo paths must remain inside the private state directory.')
        need(check['qualification_runner'] == 'cargo_test', 'Cargo paths require Cargo qualification runners.')
        check['qualification_' + key] = str(path)


def command_environment(job, environment):
    if 'qualification_case' not in job or job['check'].get('qualification_runner') != 'cargo_test':
        return
    environment['CARGO_NET_OFFLINE'] = 'true'
    environment['CARGO_NET_RETRY'] = '0'
    for key in ('cargo_home', 'cargo_target_dir'):
        value = job['check'].get('qualification_' + key)
        if value:
            environment[key.upper()] = value


def configure(runtime, run_id, task_id, config, expected_attempts, orchestrator_id, authorization, reason,
              expected_qualification=None):
    authority(orchestrator_id, authorization, reason)
    with runtime.store.transaction() as db:
        run = runtime._run(db, run_id, active=True)
        task = pending_task(runtime, db, run, task_id, expected_attempts)
        require_clean(run['worktree'])
        need(git(run['worktree'], 'rev-parse', 'HEAD') == run['integration_commit'],
             'Reconcile the integration revision before configuring qualification.')
        need(task.get('qualification_revision') == expected_qualification,
             'Qualification is already configured or changed. Read task_context before another configuration.')
        validate_registration(runtime, db, run, task)
        qualification = _configuration(runtime, run, task, config)
        record = dict(id=identifier('qualification'), run_id=run_id, task_id=task_id,
                      qualification=qualification, orchestrator_id=orchestrator_id, authorization=authorization,
                      attempt_ids=list(task['attempts']), previous_qualification=expected_qualification,
                      created_at=time.time(), required_runtime='0.6.0')
        task.update(qualification=qualification, qualification_revision=record['id'])
        runtime.store.put(db, 'task', task)
        runtime.store.put(db, 'qualification_config', record)
        runtime.store.event(db, run_id, 'task_qualification_configured', reason, record)
        return record


def validate_dispatch(runtime, db, run, task):
    validate_registration(runtime, db, run, task)
    if evidence_only(task):
        need(task['qualification']['base_commit'] == run['integration_commit'],
             'The qualification plan is stale. Refresh its configuration before dispatch.')


def validate_candidate(run, task, attempt):
    if not evidence_only(task):
        return False
    tree = attempt['worktree']
    require_clean(tree)
    require_clean(run['worktree'])
    need(git(tree, 'rev-parse', 'HEAD') == attempt['base_commit'] == run['integration_commit'],
         'Qualification requires unchanged source at the current integration revision.')
    need(fingerprint(tree) == fingerprint(run['worktree']), 'The qualification source differs from the current integration tree.')
    config = task['qualification']
    need(config['base_commit'] == attempt['base_commit'], 'The qualification plan belongs to another source revision.')
    _, digest = _manifest(tree, config['manifest'], config['milestone'])
    need(digest == config['manifest_digest'], 'The qualification manifest changed. Reconcile the registered inputs.')
    return True
