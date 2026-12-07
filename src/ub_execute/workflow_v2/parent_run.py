"""Durable local parent runs with host-bound frozen child verification."""
from copy import deepcopy
import json
import os
from pathlib import Path
import stat
import tempfile

from .contracts import WorkflowError, canonical_bytes, digest_json, strict_loads
from .parent_coordinator import ParentCoordinator
from .parent_status_verifier import FrozenV2StatusVerifier


def _state_directory(value, *, create=False):
    if not isinstance(value, str) or not Path(value).is_absolute() or '\x00' in value:
        raise WorkflowError('Parent state must use an absolute private directory.')
    path = Path(value)
    current = path
    while current != current.parent:
        if current.is_symlink():
            raise WorkflowError('Parent state cannot use symlinks.')
        current = current.parent
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.is_dir():
        raise WorkflowError('Parent state must be a directory.')
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise WorkflowError('Parent state directory permissions must be private.')
    return path.resolve()


def _read(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
        raise WorkflowError('Parent state artifact is unavailable or unsafe.')
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise WorkflowError('Parent state artifact permissions must be private.')
    return strict_loads(path.read_bytes())


def _publish(path, value):
    raw = canonical_bytes(value) + b'\n'
    fd,temporary = tempfile.mkstemp(prefix='.parent-publish-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        # Publish complete bytes without replacing an immutable prior record.
        os.link(temporary,path,follow_symlinks=False)
        directory = os.open(path.parent,os.O_RDONLY | getattr(os,'O_DIRECTORY',0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.unlink(temporary)


def _require_acceptance_links(package):
    blocking = {'task_requirement_acceptance_missing','acceptance_criterion_unlinked'}
    if (any(item.get('code') in blocking for item in package['blockers']) or
            any(link.get('acceptance_link_status') != 'linked' or not link.get('acceptance')
                for task in package['tasks'] for link in task['requirement_links'])):
        raise WorkflowError('Every canonical acceptance criterion and task requirement needs an explicit task link.')
    prerequisite_codes = {'repository_baseline_unbound','approved_budget_missing',
                          'budget_task_set_mismatch','invalid_task_budget','integration_ref_invalid'}
    if any(item.get('code') in prerequisite_codes for item in package['blockers']):
        raise WorkflowError('The approved repository baseline and execution budget must be valid.')


class ParentRun:
    """Use native Codex owners with a durable graph and immutable evidence.

    Creation admits artifact setup. Product dispatch still needs a prepared,
    adopted child. No method starts an agent or grants external authority.
    """
    @classmethod
    def create(cls, state_dir, package):
        from .execution_package import validate_execution_package
        validate_execution_package(package)
        _require_acceptance_links(package)
        directory = _state_directory(state_dir,create=True)
        value = deepcopy(package)
        claimed = value.pop('execution_package_sha256', None)
        if (value.get('schema') != 'bog-forge-execution-package' or value.get('version') != 1 or
                claimed != digest_json(value) or value.get('approval_verified') is not True or
                value.get('host_receipt_bound') is not True):
            raise WorkflowError('An exact approved execution package is required.')
        if not isinstance(value.get('tasks'), list) or not value['tasks']:
            raise WorkflowError('The execution package has no tasks.')
        if any(b.get('code') == 'unresolved_product_decision' for b in value.get('blockers', [])):
            raise WorkflowError('An unresolved product decision prevents parent admission.')
        path = directory / 'execution-package.json'
        if path.exists():
            if _read(path) != package:
                raise WorkflowError('The parent already binds another execution package.')
        else:
            _publish(path, package)
        policy = package['admission_inputs']['policy']
        reference = policy.get('integration_ref')
        if reference is not None and not (directory/'parent.sqlite3').exists():
            from .execution_package import validate_integration_ref
            from .snapshot_execution import compare_and_swap_ref
            from .candidate_snapshot import _git
            import subprocess
            root = package['repository_root']
            validate_integration_ref(root,reference)
            current = subprocess.run(['git','--no-replace-objects','-C',root,'rev-parse','--verify',reference],
                                     capture_output=True,text=True,timeout=10)
            baseline = package['admission_inputs']['baseline']['git_sha']
            if current.returncode:
                compare_and_swap_ref(root,reference,'0'*40,baseline)
            elif current.stdout.strip() != baseline:
                raise WorkflowError('The integration ref already belongs to another execution.')
        return cls(state_dir)

    def __init__(self, state_dir, *, read_only=False):
        self.directory = _state_directory(state_dir)
        self.package = _read(self.directory / 'execution-package.json')
        from .execution_package import validate_execution_package
        validate_execution_package(self.package)
        body = dict(self.package)
        claimed = body.pop('execution_package_sha256', None)
        if digest_json(body) != claimed or body.get('approval_verified') is not True or body.get('host_receipt_bound') is not True:
            raise WorkflowError('The admitted parent package changed.')
        self.identity = claimed
        self.children = {}
        self.prepared = {}
        bindings = self.directory / 'children'
        if not read_only:
            bindings.mkdir(mode=0o700, exist_ok=True)
        if not bindings.is_dir():
            raise WorkflowError('Parent child bindings are unavailable.')
        if bindings.is_symlink():
            raise WorkflowError('Parent child bindings cannot use a symlink.')
        if stat.S_IMODE(bindings.stat().st_mode) & 0o077:
            raise WorkflowError('Parent child bindings permissions must be private.')
        for path in sorted(bindings.glob('*.json')):
            item = _read(path)
            if (not isinstance(item, dict) or set(item) != {'child_id', 'task_id', 'workflow', 'binding_sha256'} or
                    item['binding_sha256'] != digest_json({k:v for k,v in item.items() if k != 'binding_sha256'})):
                raise WorkflowError('A parent child binding changed.')
            if item['child_id'] in self.children:
                raise WorkflowError('Duplicate parent child binding.')
            self.children[item['child_id']] = item
        prepared = self.directory / 'prepared'
        if not read_only:
            prepared.mkdir(mode=0o700, exist_ok=True)
        if not prepared.is_dir():
            raise WorkflowError('Parent preparation bindings are unavailable.')
        if prepared.is_symlink():
            raise WorkflowError('Parent preparation bindings cannot use a symlink.')
        if stat.S_IMODE(prepared.stat().st_mode) & 0o077:
            raise WorkflowError('Parent preparation bindings permissions must be private.')
        for path in sorted(prepared.glob('*.json')):
            item = _read(path)
            body = {key:value for key,value in item.items() if key != 'binding_sha256'}
            if item.get('binding_sha256') != digest_json(body):
                raise WorkflowError('A parent preparation binding changed.')
            self.prepared[item['child_id']] = item
        tasks = self.package['tasks']
        graph = []
        limits = {}
        for task in tasks:
            scope = task['scope']
            # Manual evidence tasks still receive a private coordination resource.
            # This path is a lock identity and does not grant a product write.
            resources = scope or ['.state/manual-evidence/' + task['id']]
            graph.append({'id':task['id'], 'dependencies':task['dependencies'], 'paths':resources})
            budget = task.get('budget')
            if (not isinstance(budget, dict) or type(budget.get('max_attempts')) is not int or
                    not 1 <= budget['max_attempts'] <= 5):
                raise WorkflowError('Every parent task needs its approved finite dispatch budget.')
            limits[task['id']] = budget['max_attempts']
        database = self.directory / 'parent.sqlite3'
        if database.is_symlink():
            raise WorkflowError('Parent database cannot use a symlink.')
        self.coordinator = ParentCoordinator(str(database), graph, verify_completion=self._verify,
                       verify_reconciliation=self._reconcile_effects, task_limits=limits,
                       max_active_tasks=2, execution_binding=self.identity, read_only=read_only)

    def close(self):
        self.coordinator.close()

    def _verify(self, task_id, owner, child_id, evidence):
        binding = self.children.get(child_id)
        if not binding or binding['task_id'] != task_id:
            return False
        from .integration_evidence import verify_integration_binding
        if verify_integration_binding(self,task_id,owner,child_id,evidence) is not True:
            return False
        snapshot = binding['workflow'].get('frozen_source', {}).get('snapshot', {})
        authority = snapshot.get('source', {}).get('bindings', {})
        if (authority.get('package_sha256') != self.package['package_sha256'] or
                authority.get('approval_sha256') != digest_json({'approval':self.package['admission_inputs']['approval'],
                    'authority_receipt':self.package['admission_inputs']['authority_receipt']}) or
                authority.get('policy_sha256') != self.package['policy_sha256']):
            return False
        policy = self.package['admission_inputs']['policy']
        reference = policy.get('integration_ref')
        if not isinstance(reference,str):
            return False
        import subprocess
        result = subprocess.run(['git','--no-replace-objects','-C',self.package['repository_root'],
                                 'merge-base','--is-ancestor',snapshot['source']['commit'],reference],
                                 stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
        if result.returncode != 0:
            return False
        return FrozenV2StatusVerifier({child_id:binding['workflow']})(task_id, owner, child_id, evidence)

    def _reconcile_effects(self, task_id, owner, child_id, outcome, evidence):
        # A completed sandboxed check proves only that check process ended.
        # There is no trusted host launch identity adapter to prove that the
        # dispatched implementation worker and its descendants are quiescent,
        # or that they caused no external effects. Keep every uncertain claim
        # locked until such an adapter exists. Completed outcomes use _verify.
        return False

    def bind_child(self, task_id, child_id, frozen_workflow):
        from .frozen_workflow import validate_frozen_workflow
        if not isinstance(child_id, str) or not child_id.strip():
            raise WorkflowError('A child identity is required.')
        task = next((x for x in self.package['tasks'] if x['id'] == task_id), None)
        if task is None:
            raise WorkflowError('The child task is outside the parent graph.')
        prepared = self.prepared.get(child_id)
        if prepared is None or prepared['task_id'] != task_id:
            raise WorkflowError('The child lacks its original prepared dispatch binding.')
        original = {key:value for key,value in frozen_workflow.items() if key != 'frozen_source'}
        if original != prepared['workflow']:
            raise WorkflowError('The frozen child replaces its original compiled definition.')
        validate_frozen_workflow(frozen_workflow)
        child_tasks = frozen_workflow['input']['tasks']
        if (len(child_tasks) != 1 or child_tasks[0]['id'] != task_id or
                sorted(child_tasks[0]['scope']) != sorted(task['scope']) or
                child_tasks[0]['requirement_ids'] != task['requirement_ids']):
            raise WorkflowError('The child projection differs from its approved parent task.')
        expected = task.get('projection')
        if expected is not None and expected != frozen_workflow['input']:
            raise WorkflowError('The child input differs from the approved projection.')
        item = {'child_id':child_id, 'task_id':task_id, 'workflow':deepcopy(frozen_workflow)}
        item['binding_sha256'] = digest_json(item)
        path = self.directory / 'children' / (digest_json(child_id) + '.json')
        if path.exists():
            if _read(path) != item:
                raise WorkflowError('The child identity is already bound to another candidate.')
        else:
            _publish(path, item)
        self.children[child_id] = item
        return {'child_id':child_id,'binding_sha256':item['binding_sha256'],'registered':True}

    def register_prepared_child(self, task_id, child_id, workflow, state_path, owner, contract_review, source_reads):
        _require_acceptance_links(self.package)
        from .compile import validate_compiled_workflow
        from .state import workflow_status
        from .defaults import effective_state_workflow
        from .state import _read as read_journal
        if not isinstance(child_id, str) or not child_id.strip() or not isinstance(owner, str) or not owner.strip():
            raise WorkflowError('The original child and owner identities are required.')
        if 'frozen_source' in workflow:
            raise WorkflowError('Product dispatch requires the original prepared child.')
        root = validate_compiled_workflow(workflow)
        task = next((item for item in self.package['tasks'] if item['id'] == task_id), None)
        tasks = workflow['input']['tasks']
        if (task is None or len(tasks) != 1 or tasks[0]['id'] != task_id or
                sorted(tasks[0]['scope']) != sorted(task['scope']) or
                tasks[0]['requirement_ids'] != task['requirement_ids']):
            raise WorkflowError('The prepared child differs from its approved task.')
        for link in task['requirement_links']:
            requirement = next((item for item in workflow['input']['requirements'] if item['id'] == link['requirement_id']), None)
            if requirement is None or digest_json(requirement['statement']) != link['statement_sha256']:
                raise WorkflowError('The prepared child changes the approved requirement text.')
        state = Path(state_path)
        if not state.is_absolute() or state.is_symlink() or root not in state.resolve().parents:
            raise WorkflowError('The original child journal must remain inside its repository.')
        records = read_journal(state, workflow['workflow_hash'])
        effective = effective_state_workflow(workflow, records, root)
        status = workflow_status(workflow, state)
        if (effective is workflow or not effective['input'].get('safeguards_profile') or
                status['required_gates'].get('retrieval_pass') is not True or
                status['owner_agent_id'] != owner):
            raise WorkflowError('Current preparation, safeguards, adoption, and owner bindings are required.')
        coverage = self._context_coverage(workflow,records,root,source_reads)
        expected_fields = {'schema','version','task_id','reviewer_agent_id','owner_agent_id','profile_revision',
                           'requirement_text_sha256','approved_contract_ids','decision'}
        profile = effective['input']['safeguards_profile']
        requirements = {item['id']:digest_json(item['statement']) for item in workflow['input']['requirements']}
        contracts = sorted(item['id'] for item in profile['proof_contracts'])
        if (not isinstance(contract_review,dict) or set(contract_review) != expected_fields or
                contract_review.get('schema') != 'workflow-v2-contract-review' or type(contract_review.get('version')) is not int or
                contract_review['version'] != 1 or contract_review.get('task_id') != task_id or
                contract_review.get('owner_agent_id') != owner or contract_review.get('decision') != 'approved' or
                not isinstance(contract_review.get('reviewer_agent_id'),str) or not contract_review['reviewer_agent_id'] or
                contract_review['reviewer_agent_id'] == owner or contract_review.get('profile_revision') != profile['profile_revision'] or
                contract_review.get('requirement_text_sha256') != requirements or
                contract_review.get('approved_contract_ids') != contracts):
            raise WorkflowError('An independent requirement-to-oracle contract review is required.')
        item = {'task_id':task_id,'child_id':child_id,'owner':owner,'workflow':deepcopy(workflow),
                'state_path':str(state),'execution_package_sha256':self.identity,'contract_review':deepcopy(contract_review),
                'source_reads':deepcopy(source_reads),'context_coverage':coverage}
        item['binding_sha256'] = digest_json(item)
        path = self.directory / 'prepared' / (digest_json(child_id)+'.json')
        if path.exists():
            if _read(path) != item:
                raise WorkflowError('The child already has a different preparation binding.')
        else:
            _publish(path,item)
        self.prepared[child_id] = item
        return {'child_id':child_id,'registered':True,'current_status':status}

    def _context_coverage(self, workflow, records, root, source_reads):
        from .defaults import _reference
        from .code_context import _read_generation
        from .context_coverage import verify_context_coverage
        event = next((row['event'] for row in reversed(records)
                      if row['event'].get('type') in ('adopt_defaults','refresh_context')),None)
        if event is None:
            raise WorkflowError('The prepared child has no current context adoption.')
        artifact = _reference(root,event['artifact_ref'])
        receipt = artifact['retrieval_receipt']
        _,metadata = _read_generation(root,Path(receipt['index_state_dir']),receipt['generation_sha256'])
        required = [{'path':span['path'],'source_sha256':next(
                    item['source_sha256'] for item in metadata['files'] if item['path']==span['path']),
                    'start_line':span['start_line'],'end_line':span['end_line']}
                    for span in metadata.get('unsupported_chunks',[])]
        if not required and source_reads == []:
            return {'valid':True,'discovery_only':True,'required_spans':[],
                    'coverage_sha256':digest_json({'required_spans':[],'receipt_sha256s':[]})}
        return verify_context_coverage(str(root),source_reads,required)

    def dispatch(self, task_id, owner, fence, child_id, resources=None):
        _require_acceptance_links(self.package)
        from .state import workflow_status
        prepared = self.prepared.get(child_id)
        if prepared is None or prepared['task_id'] != task_id or prepared['owner'] != owner:
            raise WorkflowError('The dispatch has no matching prepared child and owner.')
        from .task_cleanup import _config, _runtime, _run_id
        if _config(self) is not None:
            runtime = _runtime(self)
            with runtime.store.read() as db:
                owned = runtime.store.list(db, 'attempt', _run_id(self))
            if not any(x.get('v2_binding') == {'task_id':task_id,'owner':owner,'fence':fence,'child_id':child_id} for x in owned):
                raise WorkflowError('Register task cleanup ownership before dispatch.')
        status = workflow_status(prepared['workflow'],prepared['state_path'])
        if status['owner_agent_id'] != owner or status['required_gates'].get('retrieval_pass') is not True:
            raise WorkflowError('The prepared child is no longer current for dispatch.')
        from .state import _read as read_journal
        self._context_coverage(prepared['workflow'],read_journal(Path(prepared['state_path']),
                               prepared['workflow']['workflow_hash']),Path(prepared['workflow']['repository_root']),
                               prepared['source_reads'])
        self.reserve_call(task_id,'dispatch:'+str(fence)+':'+child_id,'implementation',owner,
                          prepared['workflow']['input']['routing']['implementation_owner'],
                          {} if resources is None else resources)
        self.coordinator.dispatch_intent(task_id,owner,fence,child_id)
        return {'task_id':task_id,'owner':owner,'fence':fence,'child_id':child_id,'state':'dispatching'}

    def reserve_call(self,task_id,call_key,role,agent_id,requested_model,resources):
        from .parent_budget import reserve_assignment
        task = next((item for item in self.package['tasks'] if item['id']==task_id),None)
        if task is None or not isinstance(resources,dict) or set(resources)-{'tokens','spend_microusd','seconds'}:
            raise WorkflowError('The assignment task or resource reservation is invalid.')
        budget = task['budget']
        return reserve_assignment(str(self.directory/'parent.sqlite3'),task_id,call_key,role,agent_id,
                   requested_model,max_calls=budget['max_calls'],max_tokens=budget.get('max_tokens'),
                   max_spend_microusd=budget.get('spend_microusd'),max_seconds=budget.get('max_seconds'),
                   reserve_tokens=resources.get('tokens'),reserve_spend_microusd=resources.get('spend_microusd'),
                   reserve_seconds=resources.get('seconds'))

    def status(self):
        tasks = self.coordinator.status()
        attempts = {row[0]:row[1] for row in self.coordinator.db.execute('SELECT task_id,dispatches FROM parent_attempts')}
        report = {'schema':'workflow-v2-parent-status','version':1,'execution_package_sha256':self.identity,
                'tasks':[{**task,'dispatches':attempts[task['id']]} for task in tasks],
                'accepted_tasks':sum(task['state']=='accepted' for task in tasks),
                'total_tasks':len(tasks),'full_spec_accepted':False,
                'next_gate':'combined_revision_acceptance' if all(t['state']=='accepted' for t in tasks) else 'task_execution'}
        from .parent_api import current_final_acceptance
        final = current_final_acceptance(self)
        if final is not None:
            report['full_spec_accepted'] = True
            report['next_gate'] = 'complete'
            report['final_acceptance'] = final
        return report
