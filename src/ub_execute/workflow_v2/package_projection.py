"""Validate explicitly supplied task projections without granting authority."""
from pathlib import Path

from .compile import compile_workflow
from .contracts import WorkflowError, digest_json, exact_keys, normalized_repo_path
from .package_readiness import _load, _symlink_component, inspect_package


def _declared_paths(task):
    tdd = task.get('tdd', {})
    if not isinstance(tdd, dict):
        raise WorkflowError('Canonical task TDD contract is invalid')
    files = []
    for entries in (task.get('targetFiles'), task.get('testFiles', []), tdd.get('testFiles', [])):
        if not isinstance(entries, list):
            raise WorkflowError('Canonical task file list is invalid')
        for item in entries:
            if not isinstance(item, dict):
                raise WorkflowError('Canonical task file entry is invalid')
            files.append(normalized_repo_path(item.get('path'), 'canonical task file'))
    return sorted(set(files))


def validate_projections(package_dir, repository_root, projections):
    """Check canonical links and compile supplied inputs; do not adopt or dispatch."""
    report = inspect_package(package_dir, repository_root)
    root = Path(repository_root).resolve()
    package = Path(package_dir).resolve()
    exact_keys(projections, {'schema', 'version', 'spec_sha256', 'task_pack_sha256', 'inputs'}, 'projection set')
    if projections['schema'] != 'bog-forge-v2-task-projections' or type(projections['version']) is not int or projections['version'] != 1:
        raise WorkflowError('Projection schema or version is unsupported')
    projection_digest = digest_json(projections)
    if (projections['spec_sha256'] != report['artifact_sha256']['spec.json'] or
            projections['task_pack_sha256'] != report['artifact_sha256']['tasks.json']):
        raise WorkflowError('Projection set does not bind current canonical artifacts')
    inputs = projections['inputs']
    if not isinstance(inputs, dict) or set(inputs) != {task['task_id'] for task in report['tasks']}:
        raise WorkflowError('Projection set must contain exactly the canonical tasks')
    spec, spec_hash = _load(package, 'spec.json')
    pack, pack_hash = _load(package, 'tasks.json')
    if spec_hash != projections['spec_sha256'] or pack_hash != projections['task_pack_sha256']:
        raise WorkflowError('Canonical package changed during projection validation')
    canonical_requirements = {item['id']: item for item in spec['requirements']}
    canonical_tasks = {item['id']: item for item in pack['tasks']}
    readiness_tasks = {item['task_id']: item for item in report['tasks']}
    compiled = []
    for task_id in sorted(inputs):
        value = inputs[task_id]
        source = canonical_tasks[task_id]
        for blocker in readiness_tasks[task_id]['blockers']:
            if blocker['code'] == 'target_symlink':
                raise WorkflowError(f'Task {task_id} has a symlink target')
        expected_scope = _declared_paths(source)
        for path in expected_scope:
            if _symlink_component(root, path):
                raise WorkflowError(f'Task {task_id} has a symlink target')
        tdd = source.get('tdd', {})
        if not expected_scope or tdd.get('kind') == 'manual':
            compiled.append({'task_id': task_id, 'status': 'blocked',
                             'blockers': readiness_tasks[task_id]['blockers'] + [
                                 {'code': 'manual_task_unsupported',
                                  'reason': 'Manual tasks need a supported evidence contract.'}]})
            continue
        if not isinstance(value, dict) or not isinstance(value.get('tasks'), list) or len(value['tasks']) != 1:
            raise WorkflowError('Each projection must contain exactly one task')
        task = value['tasks'][0]
        if not isinstance(task, dict) or task.get('id') != task_id or task.get('depends_on') != []:
            raise WorkflowError('Projection task id or dependency shape is invalid')
        if task.get('requirement_ids') != source['requirementIds']:
            raise WorkflowError('Projection requirement links differ from the canonical task')
        scope = task.get('scope')
        if not isinstance(scope, list) or any(not isinstance(p, str) for p in scope) or sorted(scope) != expected_scope:
            raise WorkflowError('Projection scope differs from the canonical task')
        requirements = value.get('requirements')
        if not isinstance(requirements, list) or any(not isinstance(item, dict) or not isinstance(item.get('id'), str) for item in requirements):
            raise WorkflowError('Projection requirements are invalid')
        if len(requirements) != len(source['requirementIds']) or {item.get('id') for item in requirements} != set(source['requirementIds']):
            raise WorkflowError('Projection requirements differ from canonical links')
        for item in requirements:
            canonical = canonical_requirements[item['id']]
            expected = canonical.get('behavior', canonical.get('text'))
            if not isinstance(expected, str) or item.get('statement') != expected:
                raise WorkflowError('Projection requirement text differs from the canonical requirement')
        spec_binding = value.get('spec')
        canonical_spec = package.relative_to(root).as_posix() + '/spec.json'
        if not isinstance(spec_binding, dict) or spec_binding.get('path') != canonical_spec or spec_binding.get('sha256') != projections['spec_sha256']:
            raise WorkflowError('Projection spec binding differs from the canonical package')
        if not isinstance(value.get('safeguards_profile'), dict):
            raise WorkflowError('Projection requires an explicit safeguards profile')
        result = compile_workflow(value, str(root))
        compiled.append({'task_id': task_id, 'status': 'structure_validated',
                         'input_sha256': digest_json(value), 'workflow_hash': result['workflow_hash'],
                         'blockers': readiness_tasks[task_id]['blockers']})
    if (_load(package, 'spec.json')[1] != spec_hash or _load(package, 'tasks.json')[1] != pack_hash
            or digest_json(projections) != projection_digest):
        raise WorkflowError('Package or projections changed during validation')
    final_report = inspect_package(package_dir, repository_root)
    if final_report != report:
        raise WorkflowError('Package readiness changed during validation')
    for task_id, source in canonical_tasks.items():
        if any(_symlink_component(root, path) for path in _declared_paths(source)):
            raise WorkflowError(f'Task {task_id} has a symlink target after validation')
    # The legacy compiler validates a spec-only approval record. It does not bind
    # policy, task pack, independent semantic review, or a user identity.
    return {'schema': 'bog-forge-v2-projection-validation', 'version': 1,
            'status': 'blocked_not_authorized', 'authority_verified': False,
            'semantic_oracle_review_verified': False, 'runtime_preparation': 'not_evaluated',
            'spec_sha256': projections['spec_sha256'], 'task_pack_sha256': projections['task_pack_sha256'],
            'projection_set_sha256': projection_digest, 'tasks': compiled,
            'readiness_blockers': report['blockers'],
            'blocking_needs': ['approval_envelope_not_verified', 'independent_oracle_review_not_verified',
                               'semantic_links_not_verified', 'path_checks_are_not_fenced',
                               'parent_coordinator_not_admitted', 'runtime_preparation_not_evaluated']}
