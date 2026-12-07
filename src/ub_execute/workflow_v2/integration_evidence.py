"""Immutable local bindings for parent task integration evidence.

These records join a durable merge plan to the host-verified frozen child and
the current parent claim. They provide cooperative local integrity, not signed
or cryptographic authorization.
"""
import json
import re
import stat
from pathlib import Path

from .contracts import WorkflowError, canonical_bytes, digest_json

_PLAN_FIELDS = {'task_id', 'owner', 'fence', 'child_id', 'child_commit',
                'expected_old', 'ref', 'commit'}
_REQUEST_FIELDS = ('task_id', 'owner', 'fence', 'child_id', 'child_commit',
                   'expected_old', 'ref')
_HEX40 = re.compile(r'^[0-9a-f]{40}$')
_HEX64 = re.compile(r'^[0-9a-f]{64}$')


def request_id(plan_or_request):
    """Return the stable operation ID; the resulting merge commit is excluded."""
    if not isinstance(plan_or_request, dict):
        raise WorkflowError('Integration request must be an object.')
    fields = {key: plan_or_request.get(key) for key in _REQUEST_FIELDS}
    if (set(fields) - set(plan_or_request)
            or any(not isinstance(fields[key], str) or not fields[key].strip()
                   for key in ('task_id', 'owner', 'child_id', 'ref'))
            or type(fields['fence']) is not int or fields['fence'] <= 0
            or any(not isinstance(fields[key], str) or not _HEX40.fullmatch(fields[key])
                   for key in ('child_commit', 'expected_old'))):
        raise WorkflowError('Integration request identity fields are invalid.')
    return digest_json(fields)


def _private_directory(path, *, create=False):
    path = Path(path)
    if not path.is_absolute():
        raise WorkflowError('Integration evidence must use an absolute private path.')
    current = path
    while current != current.parent:
        if current.is_symlink():
            raise WorkflowError('Integration evidence paths cannot contain symlinks.')
        current = current.parent
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.is_dir() or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise WorkflowError('Integration evidence directories must be private.')
    return path.resolve(strict=True)


def _state_io():
    from .parent_run import _publish, _read
    return _read, _publish


def _git(root, *args):
    from .candidate_snapshot import _git as git
    return git(root, *args)


def _current_claim(parent, task_id, owner, fence, child_id):
    row = parent.coordinator.db.execute(
        'SELECT state,owner,fence,evidence FROM parent_tasks WHERE id=?', (task_id,)).fetchone()
    if row is None or row[1] != owner or row[2] != fence or row[0] not in ('dispatching', 'uncertain', 'accepted'):
        return False
    claim = parent.coordinator.db.execute(
        'SELECT 1 FROM parent_claims WHERE task_id=? AND owner=? AND fence=?',
        (task_id, owner, fence)).fetchone()
    if claim is None:
        return False
    raw = row[3]
    try:
        recorded = json.loads(raw) if raw else None
    except (TypeError, ValueError):
        return False
    if row[0] in ('dispatching', 'uncertain'):
        return isinstance(recorded, dict) and recorded.get('child_id') == child_id
    return (isinstance(recorded, dict) and recorded.get('child_id') == child_id
            and isinstance(recorded.get('child_evidence'), dict))


def _accepted_event_record(parent, event):
    sequence, task_id, fence, raw = event
    try:
        event_evidence = json.loads(raw)
    except (TypeError, ValueError):
        raise WorkflowError('The accepted integration event is malformed.')
    if not isinstance(event_evidence, dict) or set(event_evidence) != {'child_id', 'child_evidence'}:
        raise WorkflowError('The accepted integration event has invalid evidence fields.')
    child_id = event_evidence['child_id']
    if not isinstance(child_id, str) or not isinstance(event_evidence['child_evidence'], dict):
        raise WorkflowError('The accepted integration event has invalid child evidence.')
    row = parent.coordinator.db.execute(
        'SELECT state,owner,fence,evidence FROM parent_tasks WHERE id=?', (task_id,)).fetchone()
    if row is None or row[0] != 'accepted' or row[2] != fence:
        raise WorkflowError('The integration frontier no longer has its current accepted claim.')
    try:
        current_evidence = json.loads(row[3]) if row[3] else None
    except (TypeError, ValueError):
        current_evidence = None
    if current_evidence != event_evidence:
        raise WorkflowError('The accepted integration event differs from its current task row.')
    record_dir = _private_directory(Path(parent.directory) / 'integrated-children', create=False)
    read, _publish = _state_io()
    record = read(record_dir / (digest_json(child_id) + '.json'))
    body = {key: value for key, value in record.items() if key != 'record_sha256'}
    if (record.get('record_sha256') != digest_json(body)
            or record.get('schema') != 'workflow-v2-integrated-child-evidence'
            or type(record.get('version')) is not int or record['version'] != 1
            or record.get('task_id') != task_id or record.get('owner') != row[1]
            or record.get('fence') != fence or record.get('child_id') != child_id
            or record.get('child_evidence_sha256') != digest_json(event_evidence['child_evidence'])
            or not isinstance(record.get('source_commit'), str)
            or not _HEX40.fullmatch(record['source_commit'])):
        raise WorkflowError('The accepted integration frontier record is invalid.')
    return record['source_commit']


def _frontier(parent, *, before_sequence=None):
    baseline = parent.package.get('admission_inputs', {}).get('baseline', {}).get('git_sha')
    if not isinstance(baseline, str) or not _HEX40.fullmatch(baseline):
        raise WorkflowError('The approved repository baseline is unavailable.')
    query = ("SELECT sequence,task_id,fence,data FROM parent_events "
             "WHERE action IN ('accepted','reconciled_completed')")
    params = ()
    if before_sequence is not None:
        query += ' AND sequence<?'
        params = (before_sequence,)
    query += ' ORDER BY sequence DESC LIMIT 1'
    event = parent.coordinator.db.execute(query, params).fetchone()
    return baseline if event is None else _accepted_event_record(parent, event)


def _accepted_event_for(parent, task_id, fence):
    return parent.coordinator.db.execute(
        "SELECT sequence,task_id,fence,data FROM parent_events "
        "WHERE task_id=? AND fence=? AND action IN ('accepted','reconciled_completed') "
        'ORDER BY sequence DESC LIMIT 1', (task_id, fence)).fetchone()


def _safe_plan(parent, plan, *, reject_checked_out=False, require_integrated=True):
    if not isinstance(plan, dict) or set(plan) != _PLAN_FIELDS:
        raise WorkflowError('The integration plan has invalid fields.')
    operation_id = request_id(plan)
    package = parent.package
    policy = package.get('admission_inputs', {}).get('policy', {})
    if (plan['ref'] != policy.get('integration_ref')
            or not isinstance(package.get('repository_root'), str)):
        raise WorkflowError('The integration plan differs from approved policy.')
    if not isinstance(plan['commit'], str) or not _HEX40.fullmatch(plan['commit']):
        raise WorkflowError('The integration result must be a full Git commit ID.')
    task = next((item for item in package.get('tasks', []) if item.get('id') == plan['task_id']), None)
    prepared = parent.prepared.get(plan['child_id'])
    if (task is None or prepared is None or prepared.get('task_id') != plan['task_id']
            or prepared.get('owner') != plan['owner']):
        raise WorkflowError('The integration plan has no matching prepared child.')
    if not _current_claim(parent, plan['task_id'], plan['owner'], plan['fence'], plan['child_id']):
        raise WorkflowError('The integration plan has no current parent claim and fence.')
    current_row = parent.coordinator.db.execute(
        'SELECT state FROM parent_tasks WHERE id=?', (plan['task_id'],)).fetchone()
    state = current_row[0] if current_row else None
    if state == 'accepted':
        accepted_event = _accepted_event_for(parent, plan['task_id'], plan['fence'])
        if accepted_event is None:
            raise WorkflowError('The accepted integration has no current frontier event.')
        _accepted_event_record(parent, accepted_event)
        prior_frontier = _frontier(parent, before_sequence=accepted_event[0])
        if plan['expected_old'] != prior_frontier:
            raise WorkflowError('The integration plan does not start at its recorded parent frontier.')
        latest_frontier = _frontier(parent)
    else:
        latest_frontier = _frontier(parent)
        if plan['expected_old'] != latest_frontier:
            raise WorkflowError('The integration plan does not start at the recorded parent frontier.')
    from .execution_package import validate_integration_ref
    validate_integration_ref(package['repository_root'], plan['ref'],
                             reject_checked_out=reject_checked_out)
    root = package['repository_root']
    for commit in (plan['child_commit'], plan['expected_old'], plan['commit']):
        resolved = _git(root, 'rev-parse', '--verify', commit + '^{commit}').decode().strip()
        if resolved != commit:
            raise WorkflowError('The integration plan names a noncanonical Git commit.')
    parents = _git(root, 'show', '-s', '--format=%P', plan['commit']).decode().strip().split()
    if sorted(parents) != sorted(set((plan['expected_old'], plan['child_commit']))):
        raise WorkflowError('The integration commit parents differ from the expected base and child.')
    base = prepared['workflow']['input']['repository']['base_revision']
    base_commit = _git(root, 'rev-parse', '--verify', base + '^{commit}').decode().strip()
    _git(root, 'merge-base', '--is-ancestor', base_commit, plan['child_commit'])
    scope = set(task.get('scope', []))
    child_paths = _changed_paths(root, base_commit, plan['child_commit'])
    combined_paths = _changed_paths(root, plan['expected_old'], plan['commit'])
    if not child_paths <= scope or not combined_paths <= scope:
        raise WorkflowError('The integration changes paths outside the canonical task scope.')
    current = _git(root, 'rev-parse', '--verify', plan['ref']).decode().strip()
    if state == 'accepted':
        if current != latest_frontier:
            raise WorkflowError('The integration ref differs from the latest accepted frontier.')
        _git(root, 'merge-base', '--is-ancestor', plan['commit'], current)
    elif require_integrated:
        if current != plan['commit']:
            raise WorkflowError('The integration ref is not at this verified plan commit.')
    elif current != plan['expected_old']:
        raise WorkflowError('The integration ref changed before its preflight.')
    return operation_id, task, prepared


def _changed_paths(root, before, after):
    raw = _git(root, 'diff', '--no-renames', '--name-only', '-z', before, after)
    paths = set()
    for item in raw.split(b'\0'):
        if item:
            try:
                paths.add(item.decode('utf-8', errors='strict'))
            except UnicodeDecodeError as exc:
                raise WorkflowError('Integration diff contains a non-UTF-8 path.') from exc
    return paths


def _validate_result(parent, plan, result, *, require_child_binding):
    if (not isinstance(result, dict) or set(result) !=
            {'snapshot', 'status', 'frozen_workflow', 'evidence'}
            or not isinstance(result.get('status'), dict)
            or not isinstance(result.get('evidence'), dict)):
        raise WorkflowError('The verified integration result has invalid fields.')
    if result['status'].get('complete') is not True:
        raise WorkflowError('The frozen child evidence is incomplete.')
    view = result['frozen_workflow']
    if not isinstance(view, dict) or not isinstance(result.get('snapshot'), dict):
        raise WorkflowError('The frozen child view and snapshot must be objects.')
    from .frozen_workflow import frozen_status, validate_frozen_workflow
    validate_frozen_workflow(view)
    report = frozen_status(view)
    if (report['status'].get('complete') is not True
            or report['status'] != result['status']
            or result['snapshot'] != view['frozen_source']['snapshot']
            or result['snapshot']['source']['commit'] != plan['commit']):
        raise WorkflowError('The frozen integration result does not bind the planned source commit.')
    dependency_digest = result['snapshot'].get('record_bindings', {}).get('dependency_links_request_sha256')
    if not isinstance(dependency_digest, str) or not _HEX64.fullmatch(dependency_digest):
        raise WorkflowError('The frozen integration result does not bind its dependency-link request.')
    prepared = parent.prepared[plan['child_id']]
    workflow = prepared['workflow']
    expected_evidence = {'workflow_hash': workflow['workflow_hash'], 'head': report['status']['head'],
                         'candidate': report['status']['candidate'],
                         'compiled_sha256': digest_json(workflow),
                         'snapshot_sha256': result['snapshot']['manifest_sha256']}
    if result['evidence'] != expected_evidence:
        raise WorkflowError('The child evidence does not match the prepared workflow and frozen status.')
    existing = parent.children.get(plan['child_id'])
    if require_child_binding and existing is None:
        raise WorkflowError('The integrated child is not bound in the resumed parent.')
    if existing is not None and (existing.get('task_id') != plan['task_id']
                                 or existing.get('workflow') != view):
        raise WorkflowError('The parent child binding differs from the verified integration result.')
    return expected_evidence


def _record_body(plan, operation_id, verified, evidence):
    dependency_digest = verified['result']['snapshot']['record_bindings']['dependency_links_request_sha256']
    return {'schema': 'workflow-v2-integrated-child-evidence', 'version': 1,
            'request_id': operation_id, 'task_id': plan['task_id'], 'owner': plan['owner'],
            'fence': plan['fence'], 'child_id': plan['child_id'], 'operation_id': operation_id,
            'child_commit': plan['child_commit'], 'expected_old': plan['expected_old'], 'ref': plan['ref'],
            'dependency_links_request_sha256': dependency_digest,
            'plan_sha256': digest_json(plan), 'verified_sha256': digest_json(verified),
            'child_evidence_sha256': digest_json(evidence), 'source_commit': plan['commit']}


def publish_integration_binding(parent, plan, result):
    """Publish an immutable evidence binding after CAS and before coordinator accept."""
    operation_id, _task, _prepared = _safe_plan(parent, plan, reject_checked_out=True)
    evidence = _validate_result(parent, plan, result, require_child_binding=False)
    read, publish = _state_io()
    parent_dir = _private_directory(Path(parent.directory), create=False)
    plans_dir = _private_directory(parent_dir / 'integrations', create=False)
    record_dir = _private_directory(parent_dir / 'integrated-children', create=True)
    plan_path = plans_dir / f'{operation_id}.json'
    verified_path = plans_dir / f'{operation_id}-verified.json'
    record_path = record_dir / (digest_json(plan['child_id']) + '.json')
    recorded_plan = read(plan_path)
    verified = read(verified_path)
    if (recorded_plan != plan or not isinstance(verified, dict)
            or set(verified) != {'plan_sha256', 'result'}
            or verified.get('plan_sha256') != digest_json(plan)
            or verified.get('result') != result):
        raise WorkflowError('The persisted integration plan or verified seal result changed.')
    record = _record_body(plan, operation_id, verified, evidence)
    record['record_sha256'] = digest_json(record)
    if record_path.exists():
        if read(record_path) != record:
            raise WorkflowError('An integrated child identity is already bound to other evidence.')
    else:
        publish(record_path, record)
    return record


def validate_integration_plan(parent, plan):
    """Preflight lineage and scope before a caller advances the integration ref."""
    operation_id, _task, _prepared = _safe_plan(parent, plan, require_integrated=False)
    return operation_id


def verify_integration_binding(parent, task_id, owner, child_id, evidence):
    """Return true only when the immutable integration binding is still current."""
    try:
        if not isinstance(evidence, dict):
            return False
        directory = _private_directory(Path(parent.directory), create=False)
        records = _private_directory(directory / 'integrated-children', create=False)
        path = records / (digest_json(child_id) + '.json')
        read, _publish = _state_io()
        record = read(path)
        if (not isinstance(record, dict) or record.get('schema') != 'workflow-v2-integrated-child-evidence'
                or type(record.get('version')) is not int or record['version'] != 1):
            return False
        body = {key: value for key, value in record.items() if key != 'record_sha256'}
        if record.get('record_sha256') != digest_json(body):
            return False
        if (record.get('task_id') != task_id or record.get('owner') != owner
                or record.get('child_id') != child_id
                or record.get('child_evidence_sha256') != digest_json(evidence)):
            return False
        operation_id = request_id({
            'task_id': record['task_id'], 'owner': record['owner'], 'fence': record['fence'],
            'child_id': record['child_id'], 'child_commit': record.get('child_commit'),
            'expected_old': record.get('expected_old'), 'ref': record.get('ref')})
        if operation_id != record['request_id'] or operation_id != record['operation_id']:
            return False
        plans_dir = _private_directory(directory / 'integrations', create=False)
        plan = read(plans_dir / f'{operation_id}.json')
        verified = read(plans_dir / f'{operation_id}-verified.json')
        if (digest_json(plan) != record.get('plan_sha256')
                or digest_json(verified) != record.get('verified_sha256')
                or verified.get('plan_sha256') != digest_json(plan)):
            return False
        if verified.get('result') is None:
            return False
        result = verified['result']
        _safe_plan(parent, plan)
        checked = _validate_result(parent, plan, result, require_child_binding=True)
        expected_record = _record_body(plan, operation_id, verified, checked)
        expected_record['record_sha256'] = digest_json(expected_record)
        return (expected_record == record and checked == evidence
                and _current_claim(parent, task_id, owner, record['fence'], child_id))
    except (WorkflowError, OSError, ValueError, TypeError, KeyError, AttributeError):
        return False
