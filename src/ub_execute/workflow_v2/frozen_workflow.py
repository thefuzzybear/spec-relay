"""Read original V2 evidence through a content-bound frozen source namespace.

The original definition and journal remain unchanged. Only physical evidence
reads move to the private snapshot. This is not an authorization signature.
"""
from copy import deepcopy
from pathlib import Path

from .contracts import WorkflowError, canonical_bytes, digest_json, normalized_repo_path


def _base_fields(workflow):
    return {key: deepcopy(value) for key, value in workflow.items() if key != 'frozen_source'}


def bind_frozen_workflow(workflow, snapshot, journal_relative):
    from .compile import validate_compiled_workflow
    from .snapshot_execution import validate_snapshot
    original = _base_fields(workflow)
    if 'frozen_source' in workflow:
        raise WorkflowError('A frozen workflow cannot be rebound again.')
    relative = normalized_repo_path(journal_relative, 'Frozen journal path')
    if not validate_snapshot(snapshot, Path(snapshot['workspace']).parent):
        raise WorkflowError('The frozen source manifest is invalid.')
    bindings = snapshot.get('record_bindings', {})
    if (bindings.get('base_compiled_sha256') != digest_json(original) or
            bindings.get('base_workflow') != original or bindings.get('journal_relative') != relative):
        raise WorkflowError('The snapshot does not bind this child definition and journal.')
    value = {**original, 'frozen_source': {'schema': 'workflow-v2-frozen-read-view', 'version': 1,
             'snapshot': snapshot, 'base_compiled_sha256': digest_json(original), 'journal_relative': relative}}
    validate_compiled_workflow(value)
    return value


def compile_in_read_namespace(value, root, source_workflow):
    from .compile import compile_workflow
    frozen = source_workflow.get('frozen_source')
    if frozen is None:
        return compile_workflow(value, root)
    rebased = deepcopy(value)
    rebased['repository']['root'] = str(root)
    compiled = compile_workflow(rebased, root)
    compiled['input'] = deepcopy(value)
    compiled['repository_root'] = source_workflow['repository_root']
    compiled['workflow_hash'] = digest_json(value)
    compiled['frozen_source'] = deepcopy(frozen)
    return compiled


def validate_frozen_workflow(workflow):
    from .compile import compile_workflow
    from .snapshot_execution import validate_snapshot
    from .state import _read
    frozen = workflow.get('frozen_source')
    if (not isinstance(frozen, dict) or set(frozen) != {'schema', 'version', 'snapshot', 'base_compiled_sha256', 'journal_relative'} or
            frozen['schema'] != 'workflow-v2-frozen-read-view' or type(frozen['version']) is not int or frozen['version'] != 1):
        raise WorkflowError('The frozen workflow binding is invalid.')
    snapshot = frozen['snapshot']
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get('workspace'), str):
        raise WorkflowError('The frozen source manifest is invalid.')
    root = Path(snapshot['workspace'])
    if not validate_snapshot(snapshot, root.parent):
        raise WorkflowError('The frozen source manifest is invalid.')
    bindings = snapshot.get('record_bindings', {})
    base = bindings.get('base_workflow')
    if (not isinstance(base, dict) or 'frozen_source' in base or
            digest_json(base) != frozen['base_compiled_sha256'] or
            bindings.get('base_compiled_sha256') != frozen['base_compiled_sha256'] or
            bindings.get('journal_relative') != frozen['journal_relative']):
        raise WorkflowError('The frozen base definition changed.')
    relative = normalized_repo_path(frozen['journal_relative'], 'Frozen journal path')
    journal = root / relative
    if journal.is_symlink() or not journal.is_file():
        raise WorkflowError('The frozen child journal is missing.')
    records = _read(journal, base['workflow_hash'])
    value = workflow.get('input')
    if not isinstance(value, dict) or workflow.get('repository_root') != base.get('repository_root'):
        raise WorkflowError('The frozen logical repository changed.')
    expected_input = deepcopy(base['input'])
    allowed_profiles = [expected_input.get('safeguards_profile')]
    for row in records:
        event = row['event']
        if event.get('type') in {'adopt_defaults', 'refresh_context', 'amend_native_contracts'}:
            from .defaults import _reference
            artifact = _reference(root, event['artifact_ref'])
            allowed_profiles.append(artifact.get('safeguards_profile', artifact.get('amended_profile')))
    proposed = deepcopy(value)
    profile = proposed.pop('safeguards_profile', None)
    expected_input.pop('safeguards_profile', None)
    if proposed != expected_input or profile not in allowed_profiles:
        raise WorkflowError('The frozen view changes the recorded execution contract.')
    amendment_metadata = None
    if 'native_amendment' in workflow:
        amendments = [row['event'] for row in records if row['event'].get('type') == 'amend_native_contracts']
        reference = workflow['native_amendment'].get('artifact_ref') if isinstance(workflow['native_amendment'], dict) else None
        if len(amendments) != 1 or reference != amendments[0].get('artifact_ref'):
            raise WorkflowError('Frozen native amendment metadata does not match the child journal.')
        from .native_amendments import validate_effective_amendment_metadata
        validate_effective_amendment_metadata(workflow, root)
        amendment_metadata = deepcopy(workflow['native_amendment'])
    rebased = deepcopy(value)
    rebased['repository']['root'] = str(root)
    fresh = compile_workflow(rebased, root)
    expected = {**fresh, 'input': value, 'workflow_hash': digest_json(value),
                'repository_root': base['repository_root']}
    if amendment_metadata is not None:
        expected['native_amendment'] = amendment_metadata
    if canonical_bytes(expected) != canonical_bytes(_base_fields(workflow)):
        raise WorkflowError('The frozen compiled definition does not match its source.')
    return root


def physical_read_path(workflow, path, root):
    candidate = Path(path)
    if not isinstance(workflow,dict) or 'frozen_source' not in workflow:
        return candidate
    origin = Path(workflow['repository_root'])
    if candidate.is_absolute():
        try:
            relative = candidate.relative_to(origin)
        except ValueError as exc:
            raise WorkflowError('The evidence path escapes the original repository.') from exc
    else:
        relative = candidate
    name = normalized_repo_path(relative.as_posix(), 'Frozen evidence path')
    return Path(root) / name


def frozen_status(workflow):
    from .state import workflow_status
    root = validate_frozen_workflow(workflow)
    status = workflow_status(workflow, root / workflow['frozen_source']['journal_relative'])
    return {'schema': 'workflow-v2-frozen-status', 'version': 1,
            'snapshot_sha256': workflow['frozen_source']['snapshot']['manifest_sha256'],
            'base_compiled_sha256': workflow['frozen_source']['base_compiled_sha256'], 'status': status}
