"""Default preparation and append-only adoption for workflow-v2 runs."""
from copy import deepcopy
from pathlib import Path
import os

from .compile import compile_workflow, validate_compiled_workflow
from .contracts import WorkflowError, canonical_bytes, digest_json, filesystem_path, normalized_repo_path, sha256, strict_loads

ARTIFACT_SCHEMA = 'workflow-v2-defaults-overlay'
ADOPTION_SCHEMA_VERSION = 1


def _reference(root, reference, label='Defaults overlay'):
    root = Path(root).resolve()
    if not isinstance(reference, dict) or set(reference) != {'path', 'sha256'}:
        raise WorkflowError(f'{label} reference fields are invalid')
    relative = normalized_repo_path(reference['path'], f'{label} path')
    digest = reference['sha256']
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
        raise WorkflowError(f'{label} digest is invalid')
    if Path(relative).name != f'{digest}.json':
        raise WorkflowError(f'{label} must use a content-addressed path')
    target = root / relative
    if target.is_symlink() or root not in target.resolve().parents or not target.is_file():
        raise WorkflowError(f'{label} file is missing or unsafe')
    raw = target.read_bytes()
    if sha256(raw) != digest:
        raise WorkflowError(f'{label} file does not match its digest')
    value = strict_loads(raw)
    if not isinstance(value, dict):
        raise WorkflowError(f'{label} file must contain an object')
    return value


def _overlay_from_event(base, event, root):
    if event.get('type') != 'adopt_defaults':
        return None
    required = {'type', 'version', 'base_workflow_hash', 'artifact_ref', 'task_id', 'owner_agent_id',
                'candidate_hash', 'expected_head'}
    if set(event) != required or type(event.get('version')) is not int or event['version'] != ADOPTION_SCHEMA_VERSION:
        raise WorkflowError('Defaults adoption event fields are invalid')
    if event['base_workflow_hash'] != base['workflow_hash']:
        raise WorkflowError('Defaults adoption does not bind the base workflow')
    artifact = _reference(root, event['artifact_ref'])
    fields = {'schema', 'version', 'base_workflow_hash', 'task_id', 'safeguards_profile', 'retrieval_receipt'}
    if set(artifact) != fields or artifact.get('schema') != ARTIFACT_SCHEMA or type(artifact.get('version')) is not int or artifact['version'] != 1:
        raise WorkflowError('Defaults overlay fields are invalid')
    if artifact['base_workflow_hash'] != base['workflow_hash'] or artifact['task_id'] != event['task_id']:
        raise WorkflowError('Defaults overlay does not bind this workflow and task')
    task_ids = {item['id'] for item in base['input']['tasks']}
    if event['task_id'] not in task_ids:
        raise WorkflowError('Defaults adoption names an unknown task')
    if not isinstance(artifact['retrieval_receipt'], dict):
        raise WorkflowError('Defaults overlay needs a semantic retrieval receipt')
    return artifact


def _apply_context_refresh(base, event, root, overlay, records):
    required = {'type', 'version', 'base_workflow_hash', 'artifact_ref', 'owner_agent_id', 'expected_head'}
    if set(event) != required or type(event.get('version')) is not int or event['version'] != 1:
        raise WorkflowError('Context refresh event fields are invalid')
    row = next(row for row in records if row['event'] is event or row['event'] == event)
    prior = records[:row['sequence'] - 1]
    head = prior[-1]['record_hash'] if prior else None
    if event.get('expected_head') != head or event.get('base_workflow_hash') != base['workflow_hash']:
        raise WorkflowError('Context refresh head or base binding is invalid')
    owner = next((r['event'].get('owner_agent_id') for r in reversed(prior) if r['event'].get('type') == 'candidate'), None)
    if not owner or event.get('owner_agent_id') != owner:
        raise WorkflowError('Context refresh must keep the original implementation owner')
    artifact = _reference(root, event['artifact_ref'], 'Context refresh')
    fields = {'schema', 'version', 'base_workflow_hash', 'task_id', 'safeguards_profile', 'retrieval_receipt'}
    if (set(artifact) != fields or artifact.get('schema') != ARTIFACT_SCHEMA or
            artifact.get('base_workflow_hash') != base['workflow_hash'] or
            artifact.get('safeguards_profile') != overlay['safeguards_profile'] or artifact.get('task_id') != overlay['task_id']):
        raise WorkflowError('Context refresh cannot change the adopted safeguards profile')
    receipt = artifact.get('retrieval_receipt')
    if (not isinstance(receipt, dict) or receipt.get('semantic_state') != 'unqualified' or receipt.get('dense_used') is not True or
            not isinstance(receipt.get('generation_sha256'), str) or not isinstance(receipt.get('profile_sha256'), str)):
        raise WorkflowError('Context refresh needs current dense retrieval evidence')
    return artifact


def _retrieval_receipt_current(receipt, root):
    """Check the adopted index generation and its source bytes without network access."""
    if (not isinstance(receipt, dict) or receipt.get('semantic_state') != 'unqualified' or
            receipt.get('dense_used') is not True or not isinstance(receipt.get('generation_sha256'), str) or
            not isinstance(receipt.get('profile_sha256'), str)):
        return False
    try:
        from .code_context import _freshness, _read_generation
        state = root / '.state' / 'workflow-v2-code-index'
        generation, metadata = _read_generation(root, state, receipt['generation_sha256'])
        active, _ = _read_generation(root, state, None)
        if generation != active or metadata.get('profile_sha256') != receipt['profile_sha256']:
            return False
        files = metadata.get('files')
        if not isinstance(files, list):
            return False
        current_paths = set()
        for item in files:
            if not isinstance(item, dict) or not isinstance(item.get('path'), str) or not isinstance(item.get('source_sha256'), str):
                return False
            current_paths.add(item['path'])
            if _freshness(root, item['path'], item['source_sha256']) != 'current':
                return False
        declared = receipt.get('scoped_paths')
        return isinstance(declared, list) and set(declared) <= current_paths
    except (OSError, WorkflowError, ValueError, TypeError):
        return False


def effective_state_workflow(base, records, root=None):
    """Return the validated effective workflow selected by the journal."""
    root = Path(root or validate_compiled_workflow(base)).resolve()
    adoptions = [row['event'] for row in records if row['event'].get('type') == 'adopt_defaults']
    if len(adoptions) > 1:
        raise WorkflowError('A workflow can adopt defaults only once')
    if not adoptions:
        return base
    event = adoptions[0]
    artifact = _overlay_from_event(base, event, root)
    overlay = artifact
    # The event must follow the exact journal head and candidate that it names.
    row = next(row for row in records if row['event'] is event or row['event'] == event)
    prior = records[:row['sequence'] - 1]
    prior_head = prior[-1]['record_hash'] if prior else None
    if event['expected_head'] != prior_head:
        raise WorkflowError('Defaults adoption journal head binding is invalid')
    owner = next((r['event'].get('owner_agent_id') for r in reversed(prior) if r['event'].get('type') == 'candidate'), None)
    candidate = next((r['event'].get('candidate_hash') for r in reversed(prior) if r['event'].get('type') == 'candidate'), None)
    if ((owner is None and candidate is not None) or (owner is not None and event['owner_agent_id'] != owner) or
            event['candidate_hash'] != candidate):
        raise WorkflowError('Defaults adoption must bind the current candidate and original owner')
    for refresh_row in records[row['sequence']:]:
        if refresh_row['event'].get('type') == 'refresh_context':
            overlay = _apply_context_refresh(base, refresh_row['event'], root, overlay, records)
    value = deepcopy(base['input'])
    value['safeguards_profile'] = artifact['safeguards_profile']
    effective = compile_workflow(value, root)
    return effective


def prepare_workflow(workflow_input, repository_root, task_id, state_path, *, safeguards_profile=None,
                     profile_path=None, parser_cache_dir=None, paths=None):
    """Return a setup report with explicit blockers for unavailable defaults."""
    base = compile_workflow(workflow_input, repository_root)
    root = Path(base['repository_root'])
    task = next((item for item in base['input']['tasks'] if item['id'] == task_id), None)
    if task is None:
        raise WorkflowError('Unknown task id')
    state_file = Path(filesystem_path(state_path, 'Workflow state path'))
    if state_file.exists():
        from .state import _read
        records = _read(state_file, base['workflow_hash'])
        active = effective_state_workflow(base, records, root)
        if safeguards_profile is None and active is not base:
            safeguards_profile = active['input'].get('safeguards_profile')
    profile_path = profile_path or os.environ.get('SPEC_RELAY_V2_PROFILE_PATH')
    parser_cache_dir = parser_cache_dir or os.environ.get('SPEC_RELAY_V2_PARSER_CACHE')
    blockers = []
    required_defaults = ['requirement-linked safeguards profile', 'semantic code retrieval profile and current index']
    if safeguards_profile is None:
        if base['input'].get('safeguards_profile') is not None:
            safeguards_profile = base['input']['safeguards_profile']
        else:
            blockers.append({'id': 'safeguards_profile', 'reason': 'No reviewed safeguards profile was supplied. Proof contracts and oracles cannot be inferred safely.'})
    elif base['input'].get('safeguards_profile') is not None and safeguards_profile != base['input']['safeguards_profile']:
        blockers.append({'id': 'safeguards_profile', 'reason': 'Preparation cannot replace safeguards already frozen in the workflow input.'})
    retrieval = None
    if not profile_path:
        blockers.append({'id': 'embedding_profile', 'reason': 'SPEC_RELAY_V2_PROFILE_PATH is unset and no profile path was supplied.'})
    elif not parser_cache_dir:
        blockers.append({'id': 'embedding_parser_cache', 'reason': 'SPEC_RELAY_V2_PARSER_CACHE is unset and no parser cache was supplied.'})
    else:
        # Indexing and embedding are explicit setup actions. Status and transition
        # reads never perform network requests or write index state.
        from .code_context import code_index, search_code
        from .code_context import _tracked_paths
        tracked, _ = _tracked_paths(str(root), None)
        candidates = set(paths or task['scope'])
        candidates.update(path for check in base['input']['checks'] for path in check['inputs'])
        candidates.update(item['path'] for item in base['input']['context'] if item['required'])
        source_exts = {'.py', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'}
        scoped = sorted(path for path in candidates if path in tracked and Path(path).suffix.lower() in source_exts)
        unindexed = sorted(candidates - set(scoped))
        if not scoped:
            blockers.append({'id': 'semantic_index', 'reason': 'No tracked task or required-context source files are available for indexing.'})
        indexed = code_index(str(root), str(root / '.state' / 'workflow-v2-code-index'), str(profile_path),
                             str(parser_cache_dir), paths=scoped) if scoped else {}
        if indexed.get('semantic_state') != 'unqualified':
            blockers.append({'id': 'semantic_index', 'reason': indexed.get('semantic_reason', 'A qualified semantic index is unavailable.')})
        else:
            query = f"Task {task_id}: {task['description']}"
            result = search_code(str(root), str(root / '.state' / 'workflow-v2-code-index'), query,
                                 profile_path=str(profile_path), parser_cache_dir=str(parser_cache_dir))
            if result.get('semantic_state') != 'unqualified' or not result.get('dense_used') or not result.get('hits'):
                blockers.append({'id': 'semantic_retrieval', 'reason': result.get('semantic_reason', 'Semantic retrieval returned no qualified results.')})
            else:
                retrieval = {'semantic_state': result.get('semantic_state'), 'dense_used': result.get('dense_used'),
                             'profile_path': str(profile_path), 'profile_sha256': indexed.get('profile_sha256'),
                             'generation_sha256': indexed.get('generation_sha256'),
                             'query_sha256': sha256(query.encode('utf-8')),
                             'result_ids': [item.get('chunk_id') for item in result['hits']],
                             'scoped_paths': scoped, 'unindexed_paths': unindexed}
    effective = None
    if safeguards_profile is not None:
        value = deepcopy(base['input'])
        value['safeguards_profile'] = safeguards_profile
        try:
            effective = compile_workflow(value, root)
        except WorkflowError as exc:
            blockers.append({'id': 'safeguards_profile', 'reason': str(exc)})
    proposal_ref = None
    if effective is not None and retrieval is not None and not blockers:
        artifact = {'schema': ARTIFACT_SCHEMA, 'version': 1, 'base_workflow_hash': base['workflow_hash'],
                    'task_id': task_id, 'safeguards_profile': safeguards_profile,
                    'retrieval_receipt': retrieval}
        raw = canonical_bytes(artifact)
        digest = sha256(raw)
        directory = root / '.state' / 'workflow-v2-defaults'
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        target = directory / f'{digest}.json'
        if not target.exists():
            target.write_bytes(raw)
            target.chmod(0o600)
        proposal_ref = {'path': target.relative_to(root).as_posix(), 'sha256': digest}
    status = None
    if effective is not None:
        from .state import workflow_status
        status = workflow_status(base, state_path)
    return {'schema': 'workflow-v2-defaults-preparation', 'version': 1,
            'status': 'ready' if effective is not None and retrieval is not None and not blockers else 'blocked',
            'base_compiled': base, 'effective_compiled': effective, 'task_id': task_id,
            'required_defaults': required_defaults, 'blocking_needs': blockers,
            'retrieval_receipt': retrieval, 'proposal_ref': proposal_ref, 'status_before_adoption': status}


def adopt_workflow(workflow_input, repository_root, task_id, state_path, *, proposal_ref,
                   expected_head, idempotency_key, owner_agent_id):
    """Append a validated defaults overlay to the existing workflow journal."""
    base = compile_workflow(workflow_input, repository_root)
    root = Path(validate_compiled_workflow(base))
    artifact = _reference(root, proposal_ref)
    if artifact.get('task_id') != task_id or artifact.get('base_workflow_hash') != base['workflow_hash']:
        raise WorkflowError('Defaults proposal does not bind the requested workflow and task')
    if (base['input'].get('safeguards_profile') is not None and
            artifact.get('safeguards_profile') != base['input']['safeguards_profile']):
        raise WorkflowError('Adoption cannot weaken or replace safeguards already frozen in the workflow input')
    receipt = artifact.get('retrieval_receipt')
    if (not isinstance(receipt, dict) or receipt.get('semantic_state') != 'unqualified' or receipt.get('dense_used') is not True
            or not receipt.get('generation_sha256') or not receipt.get('profile_sha256')):
        raise WorkflowError('Adoption needs a qualified semantic retrieval receipt')
    value = deepcopy(base['input'])
    value['safeguards_profile'] = artifact['safeguards_profile']
    compile_workflow(value, root)
    from .state import _head, _read, record_transition
    path = Path(filesystem_path(state_path, 'Workflow state path'))
    records = _read(path, base['workflow_hash'])
    if _head(records) != expected_head:
        raise WorkflowError('Transition head is stale')
    owner = next((r['event'].get('owner_agent_id') for r in reversed(records) if r['event'].get('type') == 'candidate'), None)
    candidate = next((r['event'].get('candidate_hash') for r in reversed(records) if r['event'].get('type') == 'candidate'), None)
    if owner is not None and owner_agent_id != owner:
        raise WorkflowError('Defaults adoption must keep the recorded implementation owner')
    owner = owner or owner_agent_id
    adopted = next((record['event'] for record in records if record['event'].get('type') == 'adopt_defaults'), None)
    if adopted is not None:
        existing = _overlay_from_event(base, adopted, root)
        if artifact['safeguards_profile'] != existing['safeguards_profile']:
            raise WorkflowError('Context refresh cannot change the adopted safeguards profile')
        event = {'type': 'refresh_context', 'version': 1, 'base_workflow_hash': base['workflow_hash'],
                 'artifact_ref': proposal_ref, 'owner_agent_id': owner, 'expected_head': expected_head}
    else:
        event = {'type': 'adopt_defaults', 'version': ADOPTION_SCHEMA_VERSION,
                 'base_workflow_hash': base['workflow_hash'], 'artifact_ref': proposal_ref,
                 'task_id': task_id, 'owner_agent_id': owner, 'candidate_hash': candidate,
                 'expected_head': expected_head}
    result = record_transition(base, state_path, expected_head, idempotency_key, event)
    return {'event': event, 'artifact_ref': proposal_ref, **result}
