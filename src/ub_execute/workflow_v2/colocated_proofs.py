"""Restricted immutable input bindings for co-located Python implementations."""
import ast
import os
from pathlib import Path
import sys

from .contracts import WorkflowError, digest_json, normalized_repo_path, sha256

MAX_FILES = 4096
MAX_BYTES = 64 * 1024 * 1024
_DYNAMIC_NAMES = {'eval', 'exec', 'compile', '__import__', 'globals', 'locals', 'vars', 'getattr', 'setattr', 'delattr', '__builtins__'}
_DYNAMIC_ATTRIBUTES = {'__dict__', '__code__', '__globals__', '__getattribute__', '__subclasses__', '__builtins__', '__class__', '__base__', 'mro', 'modules', 'f_globals', 'f_locals', 'f_code', 'gi_frame', 'cwd', 'getcwd'} | _DYNAMIC_NAMES
_UNSAFE_IMPORTS = {'ctypes', 'cffi', 'mmap', 'fcntl', 'posix', 'nt', '_posixsubprocess'}
_MUTATING_METHODS = {'add', 'append', 'clear', 'discard', 'extend', 'insert', 'pop', 'remove', 'reverse', 'setdefault', 'sort', 'update'}
_UNBOUND_INPUT_CALLS = {'open', 'input'}
_UNBOUND_INPUT_ATTRIBUTES = {
    'access', 'environ', 'exists', 'getenv', 'glob', 'is_dir', 'is_file', 'is_symlink', 'isdir',
    'isfile', 'lexists', 'lstat', 'listdir', 'open', 'read', 'read_bytes', 'read_text', 'realpath',
    'resolve', 'scandir', 'stat', 'walk', 'walkdir',
}


def _source(data, path):
    try:
        return ast.parse(data.decode('utf-8'), filename=path)
    except (UnicodeDecodeError, SyntaxError, ValueError) as exc:
        raise WorkflowError('Co-located proof source must be valid UTF-8 Python') from exc


def _files(root, paths):
    files, total = {}, 0
    for relative in sorted(set(paths)):
        relative = normalized_repo_path(relative, 'Co-located proof input')
        source = root / relative
        if source.is_symlink() or source.absolute() != source.resolve() or not source.exists() or root not in source.resolve().parents:
            raise WorkflowError('Co-located proof input is missing or unsafe')
        pending = [source]
        while pending:
            item = pending.pop()
            if item.is_symlink() or root not in item.resolve().parents:
                raise WorkflowError('Co-located proof inputs cannot contain symlinks')
            if item.is_dir():
                pending.extend(sorted(item.iterdir()))
            elif item.is_file():
                name = item.relative_to(root).as_posix()
                if '__pycache__' in item.parts or item.suffix == '.pyc':
                    continue
                if name in files:
                    continue
                size = item.stat().st_size
                total += size
                if len(files) >= MAX_FILES or total > MAX_BYTES:
                    raise WorkflowError('Co-located proof inputs exceed the resource limit')
                files[name] = item.read_bytes()
            else:
                raise WorkflowError('Co-located proof input is not a regular file')
    return files


def _search_roots(root, check):
    directories = [root if check['cwd'] == '.' else root / check['cwd']]
    for value in check['environment'].get('PYTHONPATH', '').split(os.pathsep):
        if value:
            path = Path(value)
            directories.append(path if path.is_absolute() else directories[0] / path)
    argv = check['argv']
    for flag in ('-s', '--start-directory'):
        if flag in argv and argv.index(flag) + 1 < len(argv):
            directories.append(directories[0] / argv[argv.index(flag) + 1])
    for directory in directories:
        if directory.is_symlink() or not directory.is_dir() or (directory.resolve() != root and root not in directory.resolve().parents):
            raise WorkflowError('Co-located proof import roots must stay inside the repository')
    return sorted(set(path.resolve() for path in directories))


def _local_imports(root, check, files, start):
    """Reject undeclared local imports and unsupported dynamic dependency lookup."""
    roots = _search_roots(root, check)
    pending, seen = [start], set()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        if path not in files:
            raise WorkflowError('Co-located proof imports an undeclared local source')
        module = _source(files[path], path)
        for node in ast.walk(module):
            if isinstance(node, ast.Name) and node.id in _DYNAMIC_NAMES or isinstance(node, ast.Attribute) and node.attr in _DYNAMIC_ATTRIBUTES:
                raise WorkflowError('Co-located proof does not support dynamic reflection or code loading')
            if isinstance(node, (ast.Import, ast.ImportFrom)) and any(alias.name in _DYNAMIC_ATTRIBUTES for alias in node.names):
                raise WorkflowError('Co-located proof does not support dynamic reflection or code loading')
            if isinstance(node, ast.ImportFrom) and any(alias.name == '*' for alias in node.names):
                raise WorkflowError('Co-located proof does not support wildcard imports')
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in {'__getattr__', '__getattribute__'}:
                raise WorkflowError('Co-located proof does not support dynamic reflection or code loading')
            if isinstance(node, ast.Import):
                imports = [(alias.name, 0, True) for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                imports = [(node.module or '', node.level, True)]
                imports.extend(((node.module + '.' if node.module else '') + alias.name, node.level, False)
                               for alias in node.names if alias.name != '*')
            else:
                continue
            for name, level, required in imports:
                if name.split('.')[0] in _UNSAFE_IMPORTS:
                    raise WorkflowError('Co-located proof cannot import native filesystem or process escape modules')
                if name.split('.')[0] in {'importlib', 'inspect', 'runpy'}:
                    raise WorkflowError('Co-located proof does not support dynamic reflection or code loading')
                search = roots
                if level:
                    base = (root / path).parent
                    for _ in range(level - 1):
                        base = base.parent
                    search = [base]
                found = []
                for directory in search:
                    base = directory.joinpath(*name.split('.')) if name else directory
                    choices = [base.with_suffix('.py'), base / '__init__.py']
                    found.extend(candidate for candidate in choices if candidate.is_file())
                if any(candidate.absolute() != candidate.resolve() for candidate in found):
                    raise WorkflowError('Co-located proof imports cannot use symlinks')
                unique = {candidate.resolve() for candidate in found}
                if len(unique) > 1:
                    raise WorkflowError('Co-located proof import resolution is ambiguous')
                if unique:
                    target = unique.pop()
                    if root not in target.parents:
                        raise WorkflowError('Co-located proof import escapes the repository')
                    relative = target.relative_to(root).as_posix()
                    if relative not in files or (root / relative).is_symlink():
                        raise WorkflowError('Co-located proof imports an undeclared local source')
                    pending.append(relative)
                    # Package initializers also determine import behavior.
                    parent = target.parent
                    while parent != root and parent not in roots:
                        initializer = parent / '__init__.py'
                        if not initializer.is_file():
                            raise WorkflowError('Co-located proof does not support namespace packages')
                        if initializer.is_file():
                            relative = initializer.relative_to(root).as_posix()
                            if relative not in files:
                                raise WorkflowError('Co-located proof imports an undeclared package initializer')
                            pending.append(relative)
                        parent = parent.parent
                elif required and (level or name.split('.')[0] not in sys.stdlib_module_names):
                    raise WorkflowError('Co-located proof import is unresolved or outside its supported dependency boundary')
    return seen


def _projection(data, path, names):
    module = _source(data, path)
    selected = []
    test_aliases = set()
    module_bindings = set()
    mutable_bindings = set()
    for statement in module.body:
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target] if isinstance(statement, ast.AnnAssign) else []
        for target in targets:
            if isinstance(target, ast.Name):
                module_bindings.add(target.id)
                value = statement.value
                if isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)):
                    mutable_bindings.add(target.id)
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            for alias in statement.names:
                module_bindings.add(alias.asname or alias.name.split('.')[0])
    for node in ast.walk(module):
        if isinstance(node, ast.Import):
            test_aliases.update(alias.asname or alias.name.split('.')[0] for alias in node.names if alias.name.split('.')[0] in {'unittest', 'pytest'})
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.split('.')[0] in {'unittest', 'pytest'}:
            test_aliases.update(alias.asname or alias.name for alias in node.names)
    for name in names:
        matches = [node for node in module.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name]
        if len(matches) != 1 or name.startswith('test') or name in {'load_tests', 'setUp', 'tearDown', 'setUpClass', 'tearDownClass'}:
            raise WorkflowError('Co-located proof selector must name one module implementation function')
        node = matches[0]
        for child in ast.walk(node):
            if child is not node and isinstance(child, (ast.Import, ast.ImportFrom)):
                raise WorkflowError('Co-located proof cannot mask imports')
            if isinstance(child, ast.Assert) or isinstance(child, ast.Attribute) and child.attr.startswith('assert'):
                raise WorkflowError('Co-located proof cannot mask assertions')
            if isinstance(child, ast.Name) and child.id in test_aliases:
                raise WorkflowError('Co-located implementation cannot change test machinery')
            assignments = child.targets if isinstance(child, (ast.Assign, ast.Delete)) else [child.target] if isinstance(child, (ast.AugAssign, ast.AnnAssign)) else []
            if any(isinstance(target, (ast.Attribute, ast.Subscript)) for target in assignments):
                raise WorkflowError('Co-located implementation cannot change shared object bindings')
            if isinstance(child, (ast.Attribute, ast.Subscript)) and isinstance(child.ctx, (ast.Store, ast.Del)):
                raise WorkflowError('Co-located implementation cannot change shared object bindings')
            if isinstance(child, ast.Name) and child.id == 'AssertionError':
                raise WorkflowError('Co-located proof cannot mask assertions')
            if isinstance(child, (ast.Global, ast.Nonlocal)):
                raise WorkflowError('Co-located implementation cannot change global bindings')
            if isinstance(child, ast.Call):
                if isinstance(child.func, ast.Name) and child.func.id in _UNBOUND_INPUT_CALLS:
                    raise WorkflowError('Co-located implementation cannot read undeclared runtime inputs')
                if isinstance(child.func, ast.Attribute) and child.func.attr in _UNBOUND_INPUT_ATTRIBUTES:
                    raise WorkflowError('Co-located implementation cannot read undeclared runtime inputs')
                if isinstance(child.func, ast.Attribute) and child.func.attr in _MUTATING_METHODS:
                    base = child.func.value
                    while isinstance(base, (ast.Attribute, ast.Subscript, ast.Call)):
                        base = base.value if hasattr(base, 'value') else base.func
                    if isinstance(base, ast.Name) and base.id in module_bindings:
                        raise WorkflowError('Co-located implementation cannot mutate module-level state')
            if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)) and child.id in module_bindings:
                raise WorkflowError('Co-located implementation cannot change global bindings')
        selected.append(node)
    lines = data.splitlines(keepends=True)
    offsets, total = [], 0
    for line in lines:
        offsets.append(total)
        total += len(line)
    def offset(line, column):
        if not 1 <= line <= len(lines) or not 0 <= column <= len(lines[line - 1].rstrip(b'\r\n')):
            raise WorkflowError('Co-located implementation span is invalid')
        return offsets[line - 1] + column
    spans, trace = [], []
    for node in selected:
        first, last = node.body[0], node.body[-1]
        start, end = offset(first.lineno, first.col_offset), offset(last.end_lineno, last.end_col_offset)
        if start >= end:
            raise WorkflowError('Co-located implementation span is empty')
        spans.append((start, end, node.name))
        trace.append({'name': node.name, 'start_line': first.lineno, 'end_line': last.end_lineno})
    projected, previous = bytearray(), 0
    for start, end, name in sorted(spans):
        if start < previous:
            raise WorkflowError('Co-located implementation spans overlap')
        projected.extend(data[previous:start])
        projected.extend(b'<workflow-v2-implementation:' + name.encode('ascii') + b'>')
        previous = end
    projected.extend(data[previous:])
    return bytes(projected), sorted(trace, key=lambda item: item['name'])


def _validate_case_metadata_access(data, path, case_id):
    """Reject metadata probes in the selected test body. Runtime paths stay private."""
    module = _source(data, path)
    method_name = case_id.rsplit('.', 1)[-1]
    matches = [node for node in ast.walk(module)
               if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == method_name]
    if len(matches) != 1:
        raise WorkflowError('Co-located proof case selector must name one test method')
    forbidden = {'access', 'exists', 'is_dir', 'is_file', 'is_symlink', 'isdir', 'isfile',
                 'lexists', 'lstat', 'listdir', 'realpath', 'resolve', 'scandir', 'stat', 'walk', 'walkdir'}
    for node in ast.walk(module):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name in forbidden:
                    raise WorkflowError('Co-located proof does not support metadata input aliases')
    for node in ast.walk(matches[0]):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in forbidden:
            raise WorkflowError('Co-located proof case cannot inspect unbound filesystem metadata')


def binding_snapshot(contract, test_path, check, root, *, source_override=None):
    """Bind every declared input, masking only frozen implementation selectors."""
    binding = contract.get('colocated_binding')
    if binding is None:
        return None
    if not isinstance(binding, dict) or set(binding) not in ({'version', 'mutable_functions'}, {'version', 'mutable_functions', 'red_source_snapshot'}) or type(binding['version']) is not int or binding['version'] != 1:
        raise WorkflowError('Co-located proof binding fields are invalid')
    names = binding['mutable_functions']
    if not isinstance(names, list) or not names or any(not isinstance(name, str) or not name.isascii() or not name.isidentifier() for name in names) or len(set(names)) != len(names):
        raise WorkflowError('Co-located proof implementation selectors are invalid')
    if contract['target_paths'] != [test_path] or not test_path.endswith('.py'):
        raise WorkflowError('Co-located proof must target exactly its linked Python source')
    paths = [*check['inputs'], contract['fixture']['path'], contract['oracle']['path']]
    red_reference = binding.get('red_source_snapshot')
    if 'red_source_snapshot' in binding:
        if not isinstance(red_reference, dict) or set(red_reference) != {'path', 'sha256'}:
            raise WorkflowError('Co-located red source snapshot reference is invalid')
        snapshot_path = normalized_repo_path(red_reference['path'], 'Co-located red source snapshot')
        if snapshot_path == test_path:
            raise WorkflowError('Co-located red source snapshot must use a separate immutable path')
        paths.append(snapshot_path)
    files = _files(root, paths)
    if test_path not in files:
        raise WorkflowError('Co-located proof test source is not a declared input')
    if source_override is not None:
        files[test_path] = source_override
    red_projected = None
    if red_reference is not None:
        snapshot_path = red_reference['path']
        snapshot_data = files.get(snapshot_path)
        if snapshot_data is None or sha256(snapshot_data) != red_reference['sha256']:
            raise WorkflowError('Co-located red source snapshot digest does not match')
        if snapshot_path != f'.state/workflow-v2-proof-sources/{red_reference["sha256"]}.py':
            raise WorkflowError('Co-located red source snapshot path is invalid')
        current_projection, _ = _projection(files[test_path], test_path, names)
        red_projected, _ = _projection(snapshot_data, test_path, names)
        if current_projection != red_projected:
            raise WorkflowError('Co-located red source snapshot changes immutable source')
    _local_imports(root, check, files, test_path)
    _validate_case_metadata_access(files[test_path], test_path, contract['case_id'])
    projected, spans = _projection(files[test_path], test_path, names)
    inputs = {path: sha256(projected if path == test_path else data) for path, data in sorted(files.items())}
    from .checks import _hash_path, _resolve_executable, _runtime_digest
    from .checks import _runtime_paths
    invocation, executable, environment = _resolve_executable(check, root)
    execution = {'check': check, 'invocation': str(invocation), 'executable_sha256': _hash_path(executable),
                 'environment': environment, 'runtime': _runtime_digest(root), 'python': sys.version}
    runtime_files, runtime_roots = set(), set()
    for runtime_path in _runtime_paths(root).values():
        if runtime_path.is_dir():
            if runtime_path.resolve() == root or root in runtime_path.resolve().parents:
                runtime_files.update(item.relative_to(root).as_posix() for item in runtime_path.rglob('*')
                                     if item.is_file() and '__pycache__' not in item.parts and item.suffix != '.pyc')
            else:
                runtime_roots.add(str(runtime_path.resolve()))
                runtime_files.update(str(item.resolve()) for item in runtime_path.rglob('*')
                                     if item.is_file() and '__pycache__' not in item.parts and item.suffix != '.pyc')
        else:
            if runtime_path.resolve() == root or root in runtime_path.resolve().parents:
                runtime_files.add(runtime_path.relative_to(root).as_posix())
            else:
                runtime_files.add(str(runtime_path.resolve()))
                runtime_roots.add(str(runtime_path.resolve().parent))
    return {'sha256': digest_json({'binding': binding, 'declared_inputs': sorted(set(paths)), 'files': inputs, 'execution': execution}),
            'target_spans': spans, 'read_only_paths': sorted(set(files) | runtime_files | {'proof-adapter/sitecustomize.py'}),
            'runtime_roots': sorted(runtime_roots)}


def source_file_hash(data, path):
    """Match checks._hash_path for one archived file under its original name."""
    import hashlib
    return hashlib.sha256(Path(path).name.encode('utf-8') + b'\0' + data + b'\0').hexdigest()


def archive_source(root, data):
    """Keep the exact executed source in an immutable, private snapshot."""
    if len(data) > 8 * 1024 * 1024:
        raise WorkflowError('Co-located proof source snapshot exceeds the resource limit')
    digest = sha256(data)
    relative = f'.state/workflow-v2-proof-sources/{digest}.py'
    directory = root / '.state/workflow-v2-proof-sources'
    if directory.absolute() != directory.resolve():
        raise WorkflowError('Co-located proof snapshot directory is unsafe')
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = root / relative
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    except FileExistsError:
        if target.is_symlink() or not target.is_file() or target.read_bytes() != data:
            raise WorkflowError('Co-located proof source snapshot is unsafe or corrupt')
    else:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
    return {'path': relative, 'sha256': digest}


def read_source_snapshot(root, reference):
    if not isinstance(reference, dict) or set(reference) != {'path', 'sha256'}:
        raise WorkflowError('Co-located proof source snapshot reference is invalid')
    digest = reference['sha256']
    if not isinstance(digest, str) or len(digest) != 64 or any(char not in '0123456789abcdef' for char in digest):
        raise WorkflowError('Co-located proof source snapshot digest is invalid')
    if reference['path'] != f'.state/workflow-v2-proof-sources/{digest}.py':
        raise WorkflowError('Co-located proof source snapshot path is invalid')
    target = root / reference['path']
    if target.absolute() != target.resolve() or not target.is_file() or target.stat().st_size > 8 * 1024 * 1024:
        raise WorkflowError('Co-located proof source snapshot is missing or unsafe')
    data = target.read_bytes()
    if sha256(data) != digest:
        raise WorkflowError('Co-located proof source snapshot digest does not match')
    return data


def phase_binding(contract, snapshot, spans, adapter_sha, runner_environment):
    actual_environment = dict(runner_environment)
    actual_environment['WORKFLOW_V2_TARGET_SPANS'] = json_spans(spans)
    return {'source_snapshot': snapshot, 'target_spans': spans,
            'span_binding_sha256': digest_json({'source_snapshot': snapshot, 'binding': contract['colocated_binding'],
                                               'target_spans': spans, 'adapter_sha256': adapter_sha}),
            'execution_environment_sha256': digest_json(actual_environment)}


def json_spans(spans):
    import json
    return json.dumps(spans)


def archived_red_build_id(workflow_hash, candidate_hash, runner_sha, source_sha, snapshot):
    """Identify the executed red source and its collection runtime."""
    return digest_json({'kind': 'archived-red-v1', 'workflow_hash': workflow_hash,
                        'candidate_hash': candidate_hash, 'runner_sha256': runner_sha,
                        'source_sha256': source_sha, 'source_snapshot': snapshot})


def validate_phase_binding(item, contract, test_path, check, root, current_binding, adapter_sha, runner_environment):
    """Rebuild attribution from the archived source instead of trusting positions."""
    try:
        observed = item.get('colocated_execution')
        if not isinstance(observed, dict) or set(observed) != {'source_snapshot', 'target_spans', 'span_binding_sha256', 'execution_environment_sha256'}:
            return False
        data = read_source_snapshot(root, observed['source_snapshot'])
        phase = item.get('phase')
        current = (root / test_path).read_bytes()
        # The red phase runs against the archived red source. Other phases
        # report the current repository source in their target hash fields.
        expected_target_hash = digest_json({
            test_path: source_file_hash(data if phase == 'red' else current, test_path)
        })
        if (item.get('target_source_sha256') != expected_target_hash or
                item.get('target_source_sha256_after') != expected_target_hash):
            return False
        if phase == 'known-bad':
            challenge = contract['challenge']
            before, after = challenge['before_text'].encode('utf-8'), challenge['after_text'].encode('utf-8')
            if current.count(before) != 1 or data != current.replace(before, after, 1):
                return False
            if item.get('challenged_target_source_sha256') != source_file_hash(data, test_path):
                return False
            if item.get('test_source_sha256') != source_file_hash(current, test_path):
                return False
        elif phase == 'red':
            reference = contract['colocated_binding'].get('red_source_snapshot')
            if reference is not None and data != read_source_snapshot(root, reference):
                return False
        elif phase in {'green', 'known-good'} and data != current:
            return False
        if phase != 'known-bad' and item.get('test_source_sha256') != source_file_hash(data, test_path):
            return False
        executed_sha = source_file_hash(data, test_path)
        if (item.get('executed_test_source_sha256') != executed_sha or
                item.get('executed_test_source_sha256_after') != executed_sha):
            return False
        root_sha = item.get('root_test_source_sha256')
        if (not isinstance(root_sha, str) or len(root_sha) != 64 or
                any(char not in '0123456789abcdef' for char in root_sha) or
                root_sha != item.get('root_test_source_sha256_after')):
            return False
        if phase in {'green', 'known-good', 'known-bad'} and root_sha != source_file_hash(current, test_path):
            return False
        reference = contract['colocated_binding'].get('red_source_snapshot')
        if phase == 'red' and reference is None and root_sha != executed_sha:
            return False
        if phase == 'red' and reference is not None:
            expected_build = archived_red_build_id(item['workflow_hash'], item['candidate_hash'],
                item['runner_sha256'], expected_target_hash, observed['source_snapshot'])
        elif phase == 'known-bad':
            expected_build = digest_json({'workflow_hash': item['workflow_hash'],
                'source_sha256': expected_target_hash, 'challenge': contract['challenge']['id']})
        else:
            expected_build = item['candidate_hash']
        if item.get('build_id') != expected_build:
            return False
        archived = binding_snapshot(contract, test_path, check, root, source_override=data)
        if archived['sha256'] != current_binding['sha256']:
            return False
        return observed == phase_binding(contract, observed['source_snapshot'], archived['target_spans'], adapter_sha, runner_environment)
    except (WorkflowError, OSError, TypeError, ValueError, KeyError):
        return False
