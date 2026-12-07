"""Explicit parent operations shared by the additive CLI and MCP tools."""
import json
import math
import os
from pathlib import Path
import sqlite3

from .contracts import WorkflowError, digest_json, sha256, strict_loads
from .parent_run import ParentRun, _read


def package_compile(package_dir, repository_root, options=None):
    from .execution_package import compile_execution_package
    options = {} if options is None else options
    allowed = {'projections','approval','authority_receipt','policy','baseline','parent_capabilities'}
    if not isinstance(options,dict) or set(options)-allowed:
        raise WorkflowError('Package compilation options contain unknown fields.')
    return compile_execution_package(package_dir,repository_root,**options)


def parent_status(state_dir):
    if not isinstance(state_dir,str) or not state_dir or '\x00' in state_dir:
        raise WorkflowError('The parent state directory must be an absolute path.')
    directory = Path(state_dir)
    if not directory.is_absolute() or directory.is_symlink() or not directory.is_dir():
        raise WorkflowError('The parent state directory does not exist.')
    database = directory/'parent.sqlite3'
    if database.is_symlink() or not database.is_file():
        raise WorkflowError('The parent database does not exist.')
    parent = ParentRun(state_dir,read_only=True)
    try:
        return {**parent.status(),'planning_blockers':parent.package['blockers']}
    finally:
        parent.close()



def _loads_evidence_json(raw):
    """Parse referenced evidence JSON without the canonical integer-only profile."""
    try:
        return json.loads(raw, object_pairs_hook=_evidence_pairs, parse_float=_parse_evidence_float,
                          parse_constant=_reject_evidence_constant)
    except WorkflowError:
        raise
    except (TypeError, ValueError, UnicodeDecodeError) as exc:
        raise WorkflowError("Referenced evidence is not valid JSON") from exc


def _evidence_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise WorkflowError("Referenced evidence contains a duplicate key")
        result[key] = value
    return result


def _reject_evidence_constant(value):
    raise WorkflowError("Referenced evidence contains a non-finite number")


def _parse_evidence_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise WorkflowError("Referenced evidence contains a non-finite number")
    return number


def _record_files(root, workflow, state):
    """Collect explicit private references, never the whole private directory."""
    from .state import _read as read_journal
    records = read_journal(state,workflow['workflow_hash'])
    pending = [workflow,records]
    found = {state.relative_to(root).as_posix():state.read_bytes()}
    approval_digest = workflow['input']['spec']['approval_ref'].removeprefix('sha256:')
    from .contracts import sha256
    for path in (root/'.state').glob('*.json'):
        if path.is_file() and not path.is_symlink() and sha256(path.read_bytes()) == approval_digest:
            found[path.relative_to(root).as_posix()] = path.read_bytes()
    while pending:
        item = pending.pop()
        if isinstance(item,dict):
            pending.extend(item.values())
            continue
        if isinstance(item,list):
            pending.extend(item)
            continue
        if not isinstance(item,str) or len(item)>4096:
            continue
        path = Path(item)
        if not path.is_absolute():
            if not item.startswith('.state/'):
                continue
            path = root/path
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        if not rel.as_posix().startswith('.state/'):
            continue
        if '..' in rel.parts or path.is_symlink() or root not in path.resolve().parents:
            raise WorkflowError('A private child record path is unsafe.')
        current = root
        for part in rel.parts:
            current = current/part
            if current.is_symlink():
                raise WorkflowError('A private child record path contains a symlink.')
        if path.is_dir() and (path/'code-context.sqlite3').is_file():
            path = path/'code-context.sqlite3'
            rel = path.relative_to(root)
        if not path.is_file() or rel.as_posix() in found:
            continue
        if path.stat().st_size > 64*1024*1024:
            raise WorkflowError('A private child record exceeds the snapshot limit.')
        raw = path.read_bytes()
        found[rel.as_posix()] = raw
        if path.suffix == '.json':
            # Runner reports can contain fractional timing values. These are
            # valid evidence data, but not valid canonical journal values.
            pending.append(_loads_evidence_json(raw))
    return found


def seal_child(parent, child_id, commit, dependency_links=None):
    from .snapshot_execution import capture_snapshot
    from .frozen_workflow import bind_frozen_workflow, frozen_status
    from .compile import validate_compiled_workflow
    prepared = parent.prepared.get(child_id)
    if prepared is None:
        raise WorkflowError('The original prepared child is not registered.')
    existing = parent.children.get(child_id)
    if existing is not None:
        from .snapshot_execution import validate_snapshot
        view = existing['workflow']
        snapshot = view['frozen_source']['snapshot']
        if snapshot.get('record_bindings',{}).get('dependency_links_request_sha256') != digest_json(dependency_links or {}):
            raise WorkflowError('The frozen child binds different dependency paths.')
        if snapshot['source']['commit'] != commit or not validate_snapshot(snapshot,parent.directory/'snapshots'):
            raise WorkflowError('The child identity already binds another or invalid frozen candidate.')
        status = frozen_status(view)['status']
        workflow = prepared['workflow']
        return {'snapshot':snapshot,'status':status,'frozen_workflow':view,
                'evidence':{'workflow_hash':workflow['workflow_hash'],'head':status['head'],
                    'candidate':status['candidate'],'compiled_sha256':digest_json(workflow),
                    'snapshot_sha256':snapshot['manifest_sha256']}}
    workflow = prepared['workflow']
    root = validate_compiled_workflow(workflow)
    state = Path(prepared['state_path'])
    import fcntl
    lock_path = state.with_suffix(state.suffix+'.lock')
    if lock_path.is_symlink():
        raise WorkflowError('The original child journal lock is unsafe.')
    with lock_path.open('a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        files = _record_files(root,workflow,state)
        journal_relative = state.relative_to(root).as_posix()
        package = parent.package
        binding = {'package_sha256':package['package_sha256'],
                   'approval_sha256':digest_json({'approval':package['admission_inputs']['approval'],
                         'authority_receipt':package['admission_inputs']['authority_receipt']}),
                   'policy_sha256':package['policy_sha256'],'evidence_sha256':digest_json({p:sha256(raw) for p,raw in files.items()})}
        snapshot = capture_snapshot(str(root),commit,binding,str(parent.directory/'snapshots'),
                   record_bindings={'base_workflow':workflow,'base_compiled_sha256':digest_json(workflow),
                                    'journal_relative':journal_relative,
                                    'dependency_links_request_sha256':digest_json(dependency_links or {})},
                   record_files=files,dependency_links=dependency_links)
        if _record_files(root,workflow,state) != files:
            raise WorkflowError('Child evidence changed during snapshot capture.')
    view = bind_frozen_workflow(workflow,snapshot,journal_relative)
    report = frozen_status(view)
    status = report['status']
    evidence = {'workflow_hash':workflow['workflow_hash'],'head':status['head'],
                'candidate':status['candidate'],'compiled_sha256':digest_json(workflow),
                'snapshot_sha256':snapshot['manifest_sha256']}
    # Capture is observational. Integration publishes a binding only after its
    # complete verified candidate reaches the approved ref.
    return {'snapshot':snapshot,'evidence':evidence,'status':status,'frozen_workflow':view}


def integrate_child(parent, task_id, owner, fence, child_id, child_commit, expected_old, dependency_links):
    """Integrate only a frozen, verified merge with a durable CAS intent."""
    from .candidate_snapshot import _git
    from .snapshot_execution import compare_and_swap_ref
    from .parent_run import _publish
    from .integration_evidence import request_id,publish_integration_binding,validate_integration_plan
    from .frozen_workflow import frozen_status
    row = next((item for item in parent.coordinator.status() if item['id']==task_id),None)
    if row is None or row['owner'] != owner or row['fence'] != fence or row['state'] not in ('dispatching','uncertain','accepted'):
        raise WorkflowError('The integration task claim is stale.')
    prepared = parent.prepared.get(child_id)
    if prepared is None or prepared['task_id'] != task_id or prepared['owner'] != owner:
        raise WorkflowError('The integration child binding is invalid.')
    policy = parent.package['admission_inputs']['policy']
    reference = policy.get('integration_ref')
    if not isinstance(reference,str):
        raise WorkflowError('The approved policy has no integration ref.')
    import re
    if any(not isinstance(value,str) or re.fullmatch(r'[a-f0-9]{40}',value) is None for value in (child_commit,expected_old)):
        raise WorkflowError('Integration requires exact Git commit identities.')
    root = parent.package['repository_root']
    task = next(item for item in parent.package['tasks'] if item['id']==task_id)
    base = prepared['workflow']['input']['repository']['base_revision']
    changes = _git(root,'diff','--no-renames','--name-only','-z',base,child_commit).split(b'\0')
    try:
        outside_scope = any(name.decode('utf-8') not in task['scope'] for name in changes if name)
    except UnicodeDecodeError as exc:
        raise WorkflowError('The child commit contains a non-UTF-8 path.') from exc
    if outside_scope:
        raise WorkflowError('The child commit changes a path outside its approved task scope.')
    heads = _git(root,'worktree','list','--porcelain').decode('utf-8').splitlines()
    if 'branch '+reference in heads:
        raise WorkflowError('Integration cannot update a checked-out branch ref.')
    plans = parent.directory/'integrations'
    plans.mkdir(mode=0o700,exist_ok=True)
    if plans.is_symlink():
        raise WorkflowError('Integration records cannot use a symlink.')
    request = {'task_id':task_id,'owner':owner,'fence':fence,'child_id':child_id,
               'child_commit':child_commit,'expected_old':expected_old,'ref':reference}
    operation_id = request_id(request)
    path = plans/(operation_id+'.json')
    verified_path = plans/(operation_id+'-verified.json')
    if row['state'] == 'accepted' and not path.exists():
        raise WorkflowError('The accepted task has no matching integration intent.')
    if path.exists():
        plan = _read(path)
        if set(plan) != set(request)|{'commit'} or any(plan.get(key)!=value for key,value in request.items()):
            raise WorkflowError('The integration intent belongs to another operation.')
        commit = plan['commit']
    else:
        current = _git(root,'rev-parse','--verify',reference).decode().strip()
        if current != expected_old:
            raise WorkflowError('The integration ref changed before merge planning.')
        tree = _git(root,'merge-tree','--write-tree',expected_old,child_commit).decode().splitlines()[0]
        if re.fullmatch(r'[a-f0-9]{40}',tree) is None:
            raise WorkflowError('The candidate merge tree is invalid.')
        commit = _git(root,'-c','user.name=Spec Relay','-c','user.email=spec-relay@localhost',
                      '-c','commit.gpgsign=false','commit-tree',tree,'-p',expected_old,'-p',child_commit,
                      '-m','Integrate verified '+task_id).decode().strip()
        plan = {**request,'commit':commit}
        _publish(path,plan)
    # Freeze and verify the actual combined tree before moving the integration ref.
    if verified_path.exists():
        verified = _read(verified_path)
        if (not isinstance(verified,dict) or set(verified) != {'plan_sha256','result'} or
                verified['plan_sha256'] != digest_json(plan)):
            raise WorkflowError('The verified integration record does not match its intent.')
        result = verified['result']
        if (not isinstance(result,dict) or result.get('snapshot',{}).get('source',{}).get('commit') != commit or
                result['snapshot'].get('record_bindings',{}).get('dependency_links_request_sha256') != digest_json(dependency_links or {}) or
                result.get('status') != frozen_status(result['frozen_workflow'])['status']):
            raise WorkflowError('The verified integration evidence changed.')
    else:
        if row['state'] == 'accepted':
            raise WorkflowError('The accepted task has no matching verified integration record.')
        validate_integration_plan(parent,plan)
        result = seal_child(parent,child_id,commit,dependency_links)
    if result['status'].get('complete') is not True:
        raise WorkflowError('The combined candidate requires fresh child evidence before integration.')
    if not verified_path.exists():
        _publish(verified_path,{'plan_sha256':digest_json(plan),'result':result})
    if row['state'] == 'accepted':
        recorded = parent.coordinator.db.execute('SELECT evidence FROM parent_tasks WHERE id=?',(task_id,)).fetchone()
        if (recorded is None or strict_loads(recorded[0]) != {'child_id':child_id,'child_evidence':result['evidence']} or
                parent._verify(task_id,owner,child_id,result['evidence']) is not True):
            raise WorkflowError('The accepted integration no longer has current verified evidence.')
        from .task_cleanup import automatic
        automatic(parent)
        return {'integration':plan,'child_evidence':result['evidence'],'parent_status':parent.status(),'replayed':True}
    current = _git(root,'rev-parse','--verify',reference).decode().strip()
    if current == expected_old:
        validate_integration_plan(parent,plan)
        compare_and_swap_ref(root,reference,expected_old,commit)
    elif current != commit:
        import subprocess
        ancestry = subprocess.run(['git','--no-replace-objects','-C',root,'merge-base','--is-ancestor',commit,current],
                                 stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
        if ancestry.returncode != 0:
            raise WorkflowError('The integration ref does not match the durable intent.')
    publish_integration_binding(parent,plan,result)
    parent.bind_child(task_id,child_id,result['frozen_workflow'])
    if row['state'] == 'uncertain':
        parent.coordinator.reconcile(task_id,owner,fence,'completed',result['evidence'])
    else:
        parent.coordinator.accept(task_id,owner,fence,child_id,result['evidence'])
    from .task_cleanup import automatic
    automatic(parent)
    return {'integration':plan,'child_evidence':result['evidence'],'parent_status':parent.status()}


def _accepted_evidence(parent):
    rows=parent.coordinator.db.execute("SELECT id,owner,fence,evidence FROM parent_tasks WHERE state='accepted' ORDER BY id").fetchall()
    return digest_json([{'task_id':r[0],'owner':r[1],'fence':r[2],'evidence':strict_loads(r[3])} for r in rows])


def final_snapshot(parent, dependency_links, output_links):
    from .candidate_snapshot import _git
    from .snapshot_execution import capture_snapshot,validate_snapshot
    from .parent_run import _publish
    if parent.coordinator.completion()['tasks_complete'] is not True:
        raise WorkflowError('Every canonical task must pass before final snapshot creation.')
    package=parent.package
    policy=package['admission_inputs']['policy']
    reference=policy.get('integration_ref')
    if not isinstance(reference,str):
        raise WorkflowError('The final candidate has no approved integration ref.')
    commit=_git(package['repository_root'],'rev-parse','--verify',reference).decode().strip()
    evidence=_accepted_evidence(parent)
    request_binding = {'execution_package_sha256':parent.identity,'accepted_evidence_sha256':evidence,
                       'dependency_links':dependency_links,'output_links':output_links}
    marker=parent.directory/('final-snapshot-'+commit+'.json')
    if marker.exists():
        snapshot=_read(marker)
        if snapshot.get('record_bindings',{}).get('final_snapshot_request') != request_binding:
            raise WorkflowError('The previous final snapshot binds different evidence or execution paths.')
        if not validate_snapshot(snapshot,parent.directory/'final-snapshots'):
            raise WorkflowError('The previous final snapshot changed.')
        return snapshot
    snapshot=capture_snapshot(package['repository_root'],commit,
        {'package_sha256':package['package_sha256'],'policy_sha256':package['policy_sha256'],
         'approval_sha256':digest_json({'approval':package['admission_inputs']['approval'],
                                      'authority_receipt':package['admission_inputs']['authority_receipt']}),
         'evidence_sha256':evidence},str(parent.directory/'final-snapshots'),
        record_bindings={'parent_execution_package_sha256':parent.identity,'final_snapshot_request':request_binding},
        dependency_links=dependency_links,output_links=output_links)
    _publish(marker,snapshot)
    return snapshot


def finalize_parent(parent,snapshot,check_manifest,check_results,review_reports,walkthrough):
    from .candidate_snapshot import _git
    from .final_acceptance import validate_final_acceptance
    from .parent_run import _publish
    reference=parent.package['admission_inputs']['policy'].get('integration_ref')
    if not isinstance(reference,str):
        raise WorkflowError('The final candidate has no approved integration ref.')
    current=_git(parent.package['repository_root'],'rev-parse','--verify',reference).decode().strip()
    if snapshot.get('source',{}).get('commit') != current:
        raise WorkflowError('The final snapshot is not the current integrated candidate.')
    report=validate_final_acceptance({'coordinator':parent.coordinator,'execution_package':parent.package,
              'accepted_evidence_sha256':_accepted_evidence(parent),'private_artifact_root':str(parent.directory)},
              snapshot,check_manifest,check_results,review_reports,walkthrough)
    if report['full_spec_accepted'] is True:
        # Store all inputs so current status can revalidate every gate later.
        result={'snapshot':snapshot,'check_manifest':check_manifest,'check_results':check_results,
                'review_reports':review_reports,'walkthrough':walkthrough,'report':report}
        name='final-acceptance-'+digest_json(result)+'.json'
        path=parent.directory/name
        if path.exists():
            if _read(path) != result:
                raise WorkflowError('Final acceptance record content changed.')
        else:
            _publish(path,result)
        report={**report,'record_path':str(path)}
    return report


def current_final_acceptance(parent):
    """Recheck saved acceptance against the current graph, ref, and artifacts."""
    from .candidate_snapshot import _git
    from .final_acceptance import validate_final_acceptance
    markers = sorted(parent.directory.glob('final-acceptance-*.json'))
    if not markers:
        return None
    reference = parent.package['admission_inputs']['policy'].get('integration_ref')
    if not isinstance(reference,str):
        return None
    current = _git(parent.package['repository_root'],'rev-parse','--verify',reference).decode().strip()
    for path in markers:
        value = _read(path)
        if not isinstance(value,dict) or set(value) != {'snapshot','check_manifest','check_results','review_reports','walkthrough','report'}:
            raise WorkflowError('A final acceptance record has invalid fields.')
        if path.name != 'final-acceptance-'+digest_json(value)+'.json':
            raise WorkflowError('A final acceptance record changed.')
        if value['snapshot']['source']['commit'] != current:
            continue
        report = validate_final_acceptance({'coordinator':parent.coordinator,'execution_package':parent.package,
                  'accepted_evidence_sha256':_accepted_evidence(parent),'private_artifact_root':str(parent.directory)},
                  value['snapshot'],value['check_manifest'],value['check_results'],
                  value['review_reports'],value['walkthrough'])
        if report['full_spec_accepted'] is True:
            return {**report,'record_path':str(path)}
    return None


def run_final_check(parent,snapshot,check_id):
    from .snapshot_execution import run_check,validate_snapshot
    from .final_acceptance import _final_contract
    from .parent_run import _publish
    contract,error = _final_contract(parent.package['admission_inputs']['policy'])
    if error is not None:
        raise WorkflowError(error['reason'])
    marker = parent.directory/('final-snapshot-'+snapshot.get('source',{}).get('commit','')+'.json')
    if not marker.is_file() or _read(marker) != snapshot or not validate_snapshot(snapshot,parent.directory/'final-snapshots'):
        raise WorkflowError('The final check requires the registered frozen snapshot.')
    fields = ('id','argv','cwd','environment','timeout_seconds','writable_paths','read_paths')
    manifest = {'schema':'workflow-v2-check-manifest','bindings':snapshot['source']['bindings'],
                'checks':[{key:item[key] for key in fields} for item in contract['checks']]}
    check = next((item for item in contract['checks'] if item['id']==check_id),None)
    if check is None:
        raise WorkflowError('The final check is outside the approved contract.')
    result = run_check(snapshot,check_id,manifest,writable_paths=check['writable_paths'],
                       read_paths=check['read_paths'],timeout_seconds=check['timeout_seconds'])
    record = {'check_manifest':manifest,'result':result}
    _publish(parent.directory/('final-check-'+digest_json(record)+'.json'),record)
    return record


_FIELDS = {
    'create':{'package':dict},
    'claim':{'task_id':str,'owner':str,'claim_key':str},
    'scaffold_planned':{'task_id':str,'owner':str,'fence':int,'repository_root':str,'paths':list},
    'reserve_call':{'task_id':str,'call_key':str,'role':str,'agent_id':str,'requested_model':str,'resources':dict},
    'register_prepared':{'task_id':str,'child_id':str,'workflow':dict,'state_path':str,'owner':str,'contract_review':dict,'source_reads':list},
    'dispatch':{'task_id':str,'owner':str,'fence':int,'child_id':str},
    'seal_child':{'child_id':str,'commit':str,'dependency_links':dict},
    'accept':{'task_id':str,'owner':str,'fence':int,'child_id':str,'child_evidence':dict},
    'mark_uncertain':{'task_id':str,'owner':str,'fence':int},
    'reconcile':{'task_id':str,'owner':str,'fence':int,'outcome':str,'evidence':dict},
    'retry':{'task_id':str,'owner':str,'fence':int,'diagnosis':dict},
    'integrate':{'task_id':str,'owner':str,'fence':int,'child_id':str,'child_commit':str,'expected_old':str,'dependency_links':dict},
    'task_cleanup_configure':{'aggregate_worktree':str,'reason':str},
    'task_cleanup_track':{'task_id':str,'owner':str,'fence':int,'child_id':str},
    'task_cleanup_artifacts':{'task_id':str,'owner':str,'fence':int,'child_id':str,'paths':list,'reason':str},
    'task_cleanup_release':{'task_id':str,'owner':str,'fence':int,'child_id':str,'agent_id':str,'reason':str},
    'task_cleanup_status':{},
    'task_cleanup_sweep':{},
    'final_snapshot':{'dependency_links':dict,'output_links':dict},
    'final_check':{'snapshot':dict,'check_id':str},
    'finalize':{'snapshot':dict,'check_manifest':dict,'check_results':list,'review_reports':list,'walkthrough':dict},
}


def parent_action(state_dir, operation, request):
    fields = _FIELDS.get(operation) if isinstance(operation,str) else None
    optional = {'resources':dict} if operation == 'dispatch' else {}
    if (fields is None or not isinstance(request,dict) or not set(fields) <= set(request) or
            set(request)-set(fields)-set(optional)):
        raise WorkflowError('Parent operation fields are missing or unknown.')
    if any(type(request[key]) is not kind for key,kind in {**fields,**optional}.items() if key in request):
        raise WorkflowError('A parent operation argument has the wrong type.')
    if operation == 'create':
        parent = ParentRun.create(state_dir,request['package'])
        try:
            return parent.status()
        finally:
            parent.close()
    parent = ParentRun(state_dir)
    try:
        if operation.startswith('task_cleanup_'):
            from . import task_cleanup
            name = operation.removeprefix('task_cleanup_')
            if name == 'sweep':
                task_cleanup.automatic(parent)
                return task_cleanup.status(parent)
            return getattr(task_cleanup, name)(parent, **request)
        if operation == 'claim':
            return parent.coordinator.claim(**request)
        if operation == 'scaffold_planned':
            from .planned_files import scaffold_planned
            return scaffold_planned(parent,**request)
        if operation == 'reserve_call':
            return parent.reserve_call(**request)
        if operation == 'register_prepared':
            return parent.register_prepared_child(**request)
        if operation == 'dispatch':
            return parent.dispatch(**request)
        if operation == 'seal_child':
            return seal_child(parent,**request)
        if operation == 'integrate':
            return integrate_child(parent,**request)
        if operation == 'final_snapshot':
            return final_snapshot(parent,**request)
        if operation == 'final_check':
            return run_final_check(parent,**request)
        if operation == 'finalize':
            return finalize_parent(parent,**request)
        if operation == 'accept':
            parent.coordinator.accept(**request)
        elif operation == 'mark_uncertain':
            parent.coordinator.mark_uncertain(**request)
        elif operation == 'reconcile':
            parent.coordinator.reconcile(**request)
        elif operation == 'retry':
            parent.coordinator.retry(**request)
        return parent.status()
    finally:
        parent.close()
