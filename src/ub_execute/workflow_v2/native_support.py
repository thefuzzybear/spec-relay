"""Validate exact Git-bound support files for native proof runs."""
import hashlib
from pathlib import Path
import re

from .contracts import WorkflowError, normalized_repo_path

MAX_SUPPORT_FILES = 128
MAX_SUPPORT_BYTES = 8 * 1024 * 1024
_FORBIDDEN_PARTS = {'.git', '.state', 'node_modules', 'dist', 'build', 'coverage', 'generated', 'private', 'credentials', 'secrets'}
_SOURCE_SUFFIXES = {'.cjs', '.cts', '.css', '.html', '.js', '.json', '.jsx', '.mjs', '.mts', '.scss', '.ts', '.tsx', '.vue', '.yaml', '.yml'}


def _git(root, *args):
    from .candidate_snapshot import _git as git_read
    return git_read(root, *args)


def source_commit(workflow, repository_root):
    """Return the full commit bound to a normal or frozen workflow."""
    if 'frozen_source' in workflow:
        commit = workflow['frozen_source']['snapshot']['source']['commit']
        source_root = Path(workflow['repository_root'])
    else:
        source_root = Path(repository_root)
        commit = _git(source_root, 'rev-parse', '--verify', 'HEAD^{commit}').decode('ascii').strip()
    try:
        top = Path(_git(source_root, 'rev-parse', '--show-toplevel').decode('utf-8').strip()).resolve()
    except (UnicodeDecodeError, OSError) as exc:
        raise WorkflowError('Native support source repository is invalid.') from exc
    if top != source_root.resolve():
        raise WorkflowError('Native support source root must be the Git repository root.')
    if not re.fullmatch(r'[0-9a-f]{40,64}', commit):
        raise WorkflowError('Native support source commit is invalid.')
    return source_root, commit


def _tree_blob(source_root, commit, relative):
    rows = _git(source_root, '--literal-pathspecs', 'ls-tree', '-z', commit, '--', relative).split(b'\0')
    matches = []
    for row in rows:
        if not row:
            continue
        try:
            header, name = row.split(b'\t', 1)
            mode, kind, object_id = header.decode('ascii').split(' ')
        except (ValueError, UnicodeDecodeError) as exc:
            raise WorkflowError('Native support Git entry is invalid.') from exc
        if name == relative.encode('utf-8'):
            matches.append((mode, kind, object_id))
    if len(matches) != 1 or matches[0][0] not in {'100644', '100755'} or matches[0][1] != 'blob':
        raise WorkflowError('Native support files must be regular tracked Git files.')
    mode, kind, object_id = matches[0]
    data = _git(source_root, 'cat-file', 'blob', object_id)
    if len(data) > MAX_SUPPORT_BYTES:
        raise WorkflowError('Native support files exceed the total size limit.')
    return object_id, data


def _validate_path(relative):
    normalized = normalized_repo_path(relative, 'Native support path')
    if len(normalized.encode('utf-8')) > 1024:
        raise WorkflowError('Native support path exceeds the length limit.')
    parts = Path(normalized).parts
    lowered = [part.lower() for part in parts]
    if (any(part in _FORBIDDEN_PARTS for part in lowered) or
            any(part.startswith('.env') or part.endswith(('.pem', '.key', '.p12', '.pfx')) for part in lowered) or
            any(term in part for part in lowered for term in ('credential', 'secret', 'private'))):
        raise WorkflowError('Native support paths cannot include private or generated files.')
    if Path(normalized).suffix.lower() not in _SOURCE_SUFFIXES:
        raise WorkflowError('Native support files must be source or configuration files.')
    return normalized


def _no_symlink_components(root, relative):
    current = Path(root)
    for component in Path(relative).parts:
        current = current / component
        if current.is_symlink():
            raise WorkflowError('Native support paths cannot contain symlinks.')


def validate_support_files(workflow, root, support_inputs, *, verify_worktree=True):
    """Return stable support hashes after exact path, Git, and size checks."""
    if not isinstance(support_inputs, (list, tuple)) or not support_inputs or len(support_inputs) > MAX_SUPPORT_FILES:
        raise WorkflowError('Native support files must be a bounded path list.')
    paths = [_validate_path(path) for path in support_inputs]
    if len(paths) != len(set(paths)):
        raise WorkflowError('Native support paths must be unique.')
    profile = workflow['input'].get('safeguards_profile', {})
    contract_inputs, targets = set(), set()
    for contract in profile.get('proof_contracts', []):
        native = contract.get('native_runner', {})
        contract_inputs.update(native.get('inputs', []))
        targets.update(contract.get('target_paths', []))
    all_inputs = contract_inputs | targets
    for path in paths:
        if any(path == other or Path(other) in Path(path).parents or Path(path) in Path(other).parents for other in all_inputs):
            raise WorkflowError('Native support paths cannot overlap proof inputs or targets.')

    source_root, commit = source_commit(workflow, root)
    hashes, total = {}, 0
    for relative in paths:
        _object_id, data = _tree_blob(source_root, commit, relative)
        total += len(data)
        if total > MAX_SUPPORT_BYTES:
            raise WorkflowError('Native support files exceed the total size limit.')
        source = source_root / relative
        _no_symlink_components(source_root, relative)
        if source.is_symlink() or not source.is_file():
            raise WorkflowError('Native support files must be existing regular files.')
        if source.stat().st_size > MAX_SUPPORT_BYTES:
            raise WorkflowError('Native support files exceed the total size limit.')
        if verify_worktree and source.read_bytes() != data:
            raise WorkflowError('Native support file differs from its recorded Git object.')
        physical = Path(root) / relative
        if 'frozen_source' in workflow and physical.exists():
            _no_symlink_components(root, relative)
            if physical.is_symlink() or not physical.is_file() or physical.stat().st_size > MAX_SUPPORT_BYTES or physical.read_bytes() != data:
                raise WorkflowError('Native support file differs from the frozen source commit.')
        hashes[relative] = hashlib.sha256(data).hexdigest()
    return {'source_commit': commit, 'files': hashes, 'bytes': total,
            'contents': {path: _tree_blob(source_root, commit, path)[1] for path in paths}}


def verify_support_binding(workflow, root, source_commit_value, hashes):
    """Check evidence support paths against the current Git and physical source."""
    if not isinstance(hashes, dict) or not hashes or len(hashes) > MAX_SUPPORT_FILES:
        return False
    try:
        source_root, current_commit = source_commit(workflow, root)
        if 'frozen_source' in workflow:
            physical_root = Path(root)
            current_commit = workflow['frozen_source']['snapshot']['source']['commit']
        else:
            physical_root = Path(root)
        if not re.fullmatch(r'[0-9a-f]{40,64}', source_commit_value):
            return False
        _git(source_root, 'merge-base', '--is-ancestor', source_commit_value, current_commit)
        recorded, current = {}, {}
        recorded_total = current_total = 0
        for relative, expected_hash in hashes.items():
            relative = _validate_path(relative)
            _object_id, recorded_data = _tree_blob(source_root, source_commit_value, relative)
            _current_object_id, current_data = _tree_blob(source_root, current_commit, relative)
            recorded_total += len(recorded_data)
            current_total += len(current_data)
            if recorded_total > MAX_SUPPORT_BYTES or current_total > MAX_SUPPORT_BYTES:
                return False
            physical = physical_root / relative
            _no_symlink_components(physical_root, relative)
            if physical.is_symlink() or not physical.is_file():
                return False
            if physical.stat().st_size > MAX_SUPPORT_BYTES:
                return False
            physical_data = physical.read_bytes()
            recorded[relative] = hashlib.sha256(recorded_data).hexdigest()
            current[relative] = hashlib.sha256(current_data).hexdigest()
            if (recorded[relative] != expected_hash or current[relative] != expected_hash or
                    hashlib.sha256(physical_data).hexdigest() != expected_hash):
                return False
        return current == hashes
    except (WorkflowError, OSError, ValueError, TypeError):
        return False
