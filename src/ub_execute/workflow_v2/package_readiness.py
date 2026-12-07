"""Read-only diagnostics for canonical Bog Forge packages.

This report is not an approval, executable input, or permission to dispatch.
"""
from pathlib import Path, PurePosixPath
import hashlib
import json
import re

from .contracts import WorkflowError, normalized_repo_path, strict_loads

_MAX_BYTES = 8 * 1024 * 1024
_MAX_TASKS = 4096


def _load(root, name, required=True):
    path = root / name
    for parent in (root / part for part in Path(name).parents if str(part) != '.'):
        if parent.is_symlink():
            raise WorkflowError(f"Package artifact is unavailable or unsafe: {name}")
    if not path.exists() and not required:
        return None, None
    if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_BYTES:
        raise WorkflowError(f"Package artifact is unavailable or unsafe: {name}")
    raw = path.read_bytes()
    try:
        value = strict_loads(raw.decode('utf-8'))
    except UnicodeDecodeError as exc:
        raise WorkflowError(f"Package artifact is not UTF-8: {name}") from exc
    return value, hashlib.sha256(raw).hexdigest()


def _symlink_component(root, relative):
    current = root
    for part in PurePosixPath(relative).parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def inspect_package(package_dir, repository_root=None):
    """Inspect package structure without creating state or granting authority."""
    if not isinstance(package_dir, str) or not package_dir or '\x00' in package_dir:
        raise WorkflowError('Package directory must be an absolute path')
    root = Path(package_dir)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise WorkflowError('Package directory must be an existing absolute directory')
    repository = None
    if repository_root is not None:
        if not isinstance(repository_root, str) or not repository_root or '\x00' in repository_root:
            raise WorkflowError('Repository root must be an absolute path')
        repository = Path(repository_root)
        if not repository.is_absolute() or repository.is_symlink() or not repository.is_dir():
            raise WorkflowError('Repository root must be an existing absolute directory')
        try:
            relative = root.relative_to(repository)
        except ValueError as exc:
            raise WorkflowError('Package directory must be inside the repository') from exc
        if _symlink_component(repository, relative.as_posix()):
            raise WorkflowError('Package directory cannot use a repository symlink')
        repository = repository.resolve()
    root = root.resolve()
    if repository is not None and root != repository and repository not in root.parents:
        raise WorkflowError('Package directory must be inside the repository')
    spec, spec_hash = _load(root, 'spec.json')
    pack, task_hash = _load(root, 'tasks.json')
    if not isinstance(spec, dict) or not isinstance(pack, dict):
        raise WorkflowError('Spec and task pack must be objects')
    requirements = spec.get('requirements')
    tasks = pack.get('tasks')
    if not isinstance(requirements, list) or not requirements or not isinstance(tasks, list) or not 0 < len(tasks) <= _MAX_TASKS:
        raise WorkflowError('Package needs bounded, non-empty requirements and tasks')
    def ids(items, label):
        result = set()
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get('id'), str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', item['id']):
                raise WorkflowError(f'{label} must have a safe id')
            if item['id'] in result:
                raise WorkflowError(f'{label} ids must be unique')
            result.add(item['id'])
        return result
    requirement_ids = ids(requirements, 'Requirement')
    task_ids = ids(tasks, 'Task')
    graph = {}
    task_results = []
    for task in tasks:
        task_id = task['id']
        dependencies = task.get('dependencies')
        refs = task.get('requirementIds')
        targets = task.get('targetFiles')
        if (not isinstance(dependencies, list) or any(not isinstance(x, str) for x in dependencies)
                or len(set(dependencies)) != len(dependencies) or not set(dependencies) <= task_ids):
            raise WorkflowError(f'Task {task_id} has invalid dependencies')
        if not isinstance(refs, list) or not refs or any(not isinstance(x, str) for x in refs) or not set(refs) <= requirement_ids:
            raise WorkflowError(f'Task {task_id} has invalid requirement links')
        if not isinstance(targets, list):
            raise WorkflowError(f'Task {task_id} has invalid target files')
        paths, path_blockers = [], []
        for target in targets:
            if not isinstance(target, dict):
                raise WorkflowError(f'Task {task_id} has an invalid target file')
            raw_path = target.get('path')
            if (not isinstance(raw_path, str) or not raw_path or '\x00' in raw_path or '\\' in raw_path
                    or PurePosixPath(raw_path).is_absolute() or any(x in ('', '.', '..') for x in raw_path.split('/'))):
                raise WorkflowError(f'Task {task_id} has an unsafe target path')
            try:
                normalized_repo_path(raw_path, 'task target')
            except WorkflowError:
                path_blockers.append({'code': 'runtime_path_unsupported',
                                      'reason': 'The runtime does not accept this target path.', 'path': raw_path})
            if repository is not None and _symlink_component(repository, raw_path):
                path_blockers.append({'code': 'target_symlink',
                                      'reason': 'The target path uses a repository symlink.', 'path': raw_path})
            paths.append(raw_path)
        if len(paths) != len(set(paths)):
            raise WorkflowError(f'Task {task_id} has duplicate target files')
        graph[task_id] = dependencies
        task_results.append({'task_id': task_id, 'depends_on': dependencies, 'requirement_ids': refs,
                             'write_paths': paths, 'status': 'blocked',
                             'blockers': path_blockers + [{'code': 'executable_contract_unverified',
                                           'reason': 'The package compiler cannot yet validate executable proof and standards contracts.'}]})
    visited, active = set(), set()
    def visit(node):
        if node in active:
            raise WorkflowError('Task dependencies contain a cycle')
        if node in visited:
            return
        active.add(node)
        for predecessor in graph[node]:
            visit(predecessor)
        active.remove(node)
        visited.add(node)
    try:
        for node in graph:
            visit(node)
    except RecursionError as exc:
        raise WorkflowError('Task dependency graph exceeds the traversal limit') from exc
    map_value, handoff_hash = _load(root, 'spec-relay-v2/handoff.json', required=False)
    blockers = []
    if map_value is None:
        blockers.append({'code': 'handoff_missing', 'reason': 'The package has no Spec Relay V2 handoff.'})
    elif not isinstance(map_value, dict) or map_value.get('schema') != 'bog-forge-spec-relay-v2-handoff' or map_value.get('version') != 1 or map_value.get('example_only') is not False:
        blockers.append({'code': 'handoff_unsupported', 'reason': 'The handoff does not match the supported planning schema.'})
    else:
        # A schema match alone never proves valid artifact bindings or execution readiness.
        blockers.append({'code': 'handoff_bindings_unverified', 'reason': 'The handoff artifact bindings and executable contracts need validation.'})
    decisions = spec.get('decisions', [])
    if not isinstance(decisions, list):
        raise WorkflowError('Package decisions must be a list')
    for decision in decisions:
        if not isinstance(decision, dict) or not isinstance(decision.get('id'), str) or not isinstance(decision.get('status'), str):
            raise WorkflowError('Package decision is invalid')
        if decision['status'].lower() in ('proposed', 'open', 'unresolved', 'blocked', 'pending'):
            blockers.append({'code': 'decision_unresolved', 'decision_id': decision['id'],
                             'reason': 'The product decision needs an approved disposition.'})
    blockers.append({'code': 'approval_not_checked', 'reason': 'This report does not verify approval or grant execution authority.'})
    if repository is None:
        blockers.append({'code': 'repository_not_checked', 'reason': 'Target paths were not checked against a repository root.'})
    blockers.append({'code': 'execution_compiler_unavailable', 'reason': 'Executable task projections and runtime contracts are not yet validated.'})
    return {'schema': 'bog-forge-package-readiness-report', 'version': 1, 'status': 'blocked',
            'runtime_status': 'not_evaluated', 'package_dir': str(root),
            'repository_root': str(repository) if repository is not None else None,
            'artifact_sha256': {'spec.json': spec_hash, 'tasks.json': task_hash,
                                'spec-relay-v2/handoff.json': handoff_hash},
            'blockers': blockers, 'tasks': task_results}
