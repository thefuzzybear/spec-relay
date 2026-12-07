"""Default preparation and append-only adoption for workflow-v2 runs."""
from copy import deepcopy
from pathlib import Path
import os
import secrets
import sqlite3

from .compile import compile_workflow, validate_compiled_workflow
from .contracts import WorkflowError, canonical_bytes, digest_json, filesystem_path, normalized_repo_path, sha256, strict_loads

ARTIFACT_SCHEMA = 'workflow-v2-defaults-overlay'
ADOPTION_SCHEMA_VERSION = 1
MAX_PRIVATE_ARTIFACT_BYTES = 1_048_576


def _index_state_dir(root, base_workflow_hash, task_id):
    """Give each workflow task an independent active index generation."""
    scope = sha256(f'{base_workflow_hash}:{task_id}'.encode('utf-8'))
    return Path(root) / '.state' / 'workflow-v2-defaults-index' / scope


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
    if (target.is_symlink() or root not in target.resolve().parents or not target.is_file() or
            target.stat().st_mode & 0o077 or target.stat().st_size > MAX_PRIVATE_ARTIFACT_BYTES):
        raise WorkflowError(f'{label} file is missing or unsafe')
    raw = target.read_bytes()
    if sha256(raw) != digest:
        raise WorkflowError(f'{label} file does not match its digest')
    value = strict_loads(raw)
    if not isinstance(value, dict):
        raise WorkflowError(f'{label} file must contain an object')
    return value


def _publish_private_artifact(root, raw, digest):
    """Publish complete private bytes atomically without replacing a winner."""
    root = Path(root).resolve()
    state_dir = root / '.state'
    if state_dir.is_symlink():
        raise WorkflowError('Defaults state directory must not be a symlink')
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not state_dir.is_dir() or root not in state_dir.resolve().parents:
        raise WorkflowError('Defaults state directory must remain inside the repository')
    directory = state_dir / 'workflow-v2-defaults'
    if directory.is_symlink():
        raise WorkflowError('Defaults artifact directory must not be a symlink')
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not directory.is_dir() or directory.resolve().parent != state_dir.resolve():
        raise WorkflowError('Defaults artifact directory must remain inside the repository')
    target = directory / f'{digest}.json'
    reference = {'path': target.relative_to(root).as_posix(), 'sha256': digest}
    temporary = directory / f'.{digest}.{os.getpid()}.{secrets.token_hex(12)}.tmp'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    temporary_owned = False
    try:
        descriptor = os.open(temporary, flags, 0o600)
        temporary_owned = True
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, target)
        except FileExistsError:
            _reference(root, reference)
        else:
            directory_descriptor = os.open(directory, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
            try:
                os.fsync(directory_descriptor)
            finally:
                os.close(directory_descriptor)
        _reference(root, reference)
        return reference
    except OSError as exc:
        raise WorkflowError('Defaults artifact could not be published atomically') from exc
    finally:
        if temporary_owned:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def _safe_state_path(root, state_path):
    path = Path(filesystem_path(state_path, 'Workflow state path'))
    resolved = path.resolve()
    root = Path(root).resolve()
    if path.is_symlink() or (resolved != root and root not in resolved.parents):
        raise WorkflowError('Workflow state path must remain inside the repository')
    return path


def _overlay_from_event(base, event, root):
    if event.get('type') != 'adopt_defaults':
        return None
    required = {'type', 'version', 'base_workflow_hash', 'artifact_ref', 'task_id', 'owner_agent_id',
                'candidate_hash', 'expected_head'}
    if set(event) != required or type(event.get('version')) is not int or event['version'] != ADOPTION_SCHEMA_VERSION:
        raise WorkflowError('Defaults adoption event fields are invalid')
    if event['base_workflow_hash'] != base['workflow_hash']:
        raise WorkflowError('Defaults adoption does not bind the base workflow')
    if len(base['input']['tasks']) != 1:
        raise WorkflowError('Defaults adoption currently supports exactly one task per workflow')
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
    effective_input = deepcopy(base['input'])
    effective_input['safeguards_profile'] = artifact['safeguards_profile']
    from .frozen_workflow import compile_in_read_namespace
    compile_in_read_namespace(effective_input, root, base)
    task = next(item for item in base['input']['tasks'] if item['id'] == event['task_id'])
    missing_languages = _missing_standards_coverage(artifact['safeguards_profile'], task)
    if missing_languages:
        raise WorkflowError(f"Defaults adoption lacks task standards profiles for: {', '.join(missing_languages)}")
    return artifact


def _task_query(workflow, task_id):
    task = next((item for item in workflow['input']['tasks'] if item['id'] == task_id), None)
    if task is None:
        raise WorkflowError('Defaults retrieval receipt names an unknown task')
    return f"Task {task_id}: {task['description']}"


def _retrieval_candidates(task, paths):
    candidates = set(task['scope'])
    if paths:
        candidates.update(paths)
    return candidates


def _missing_standards_coverage(safeguards_profile, task):
    """Return scoped languages that lack an applicable validated profile."""
    from .standards import EXTENSIONS
    scoped_extensions = {Path(path).suffix.lower() for path in task['scope']}
    required = {language for language, extensions in EXTENSIONS.items() if scoped_extensions & extensions}
    configured = {profile['language'] for profile in safeguards_profile['standards_profiles']
                  if task['id'] in profile['task_ids']}
    return sorted(required - configured)


def _parser_coverage(metadata, scoped_paths):
    """Check per-file parser state and retain explicit partial-span reports."""
    files = metadata.get('files') if isinstance(metadata, dict) else None
    unsupported_chunks = metadata.get('unsupported_chunks', []) if isinstance(metadata, dict) else []
    if not isinstance(files, list) or not isinstance(unsupported_chunks, list):
        return [], ['index metadata has no per-file parser records']
    by_path = {item.get('path'): item for item in files if isinstance(item, dict) and isinstance(item.get('path'), str)}
    coverage, issues = [], []
    for path in scoped_paths:
        item = by_path.get(path)
        if (item is None or not isinstance(item.get('source_sha256'), str) or
                not isinstance(item.get('language'), str)):
            issues.append(path)
            continue
        parser_state = item.get('parser_state')
        spans = [span for span in unsupported_chunks if isinstance(span, dict) and span.get('path') == path]
        valid_spans = [span for span in spans if type(span.get('start_line')) is int and span['start_line'] > 0 and
                       type(span.get('end_line')) is int and span['end_line'] >= span['start_line'] and
                       isinstance(span.get('status'), str) and span['status']]
        usable = parser_state == 'parsed' or (isinstance(parser_state, str) and parser_state.startswith('cached-'))
        partial = parser_state == 'partial-unsupported-chunks' and spans and len(valid_spans) == len(spans)
        if not usable and not partial:
            issues.append(path)
            continue
        coverage.append({'path': path, 'parser_state': parser_state, 'unsupported_spans': [
            {'start_line': span['start_line'], 'end_line': span['end_line'], 'status': span['status']}
            for span in valid_spans]})
    return coverage, issues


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
    if owner is None:
        owner = next((r['event'].get('owner_agent_id') for r in prior if r['event'].get('type') == 'adopt_defaults'), None)
    if not owner or event.get('owner_agent_id') != owner:
        raise WorkflowError('Context refresh must keep the original implementation owner')
    artifact = _reference(root, event['artifact_ref'], 'Context refresh')
    fields = {'schema', 'version', 'base_workflow_hash', 'task_id', 'safeguards_profile', 'retrieval_receipt'}
    if (set(artifact) != fields or artifact.get('schema') != ARTIFACT_SCHEMA or
            type(artifact.get('version')) is not int or artifact.get('version') != 1 or
            artifact.get('base_workflow_hash') != base['workflow_hash'] or
            artifact.get('safeguards_profile') != overlay['safeguards_profile'] or artifact.get('task_id') != overlay['task_id']):
        raise WorkflowError('Context refresh cannot change the adopted safeguards profile')
    receipt = artifact.get('retrieval_receipt')
    if (not isinstance(receipt, dict) or receipt.get('semantic_state') != 'unqualified' or receipt.get('dense_used') is not True or
            not isinstance(receipt.get('generation_sha256'), str) or not isinstance(receipt.get('profile_sha256'), str)):
        raise WorkflowError('Context refresh needs current dense retrieval evidence')
    if receipt.get('query_sha256') != sha256(_task_query(base, overlay['task_id']).encode('utf-8')):
        raise WorkflowError('Context refresh retrieval receipt does not bind the adopted task')
    return artifact


def _retrieval_receipt_current(receipt, root, *, expected_query=None, origin_root=None):
    """Check the adopted index generation and its source bytes without network access."""
    required = {'semantic_state', 'dense_used', 'profile_path', 'profile_file_sha256', 'profile_sha256',
                'parser_cache_dir', 'parser_identities', 'generation_sha256', 'query_sha256',
                'result_ids', 'scoped_paths', 'unindexed_paths', 'index_state_dir'}
    if (not isinstance(receipt, dict) or set(receipt) != required or receipt.get('semantic_state') != 'unqualified' or
            receipt.get('dense_used') is not True or not all(isinstance(receipt.get(key), str) for key in
            ('profile_path', 'profile_file_sha256', 'profile_sha256', 'parser_cache_dir', 'generation_sha256')) or
            not isinstance(receipt.get('parser_identities'), list) or not isinstance(receipt.get('result_ids'), list) or
            not receipt['result_ids'] or len(receipt['result_ids']) > 5 or
            any(not isinstance(item, str) or not item for item in receipt['result_ids']) or
            len(set(receipt['result_ids'])) != len(receipt['result_ids'])):
        return False
    if expected_query is not None and (not isinstance(expected_query, str) or
            receipt.get('query_sha256') != sha256(expected_query.encode('utf-8'))):
        return False
    try:
        from .code_context import _close_readonly_database, _freshness, _profile, _read_generation, _readonly_database
        profile_path = Path(receipt['profile_path'])
        parser_path = Path(receipt['parser_cache_dir'])
        state = Path(receipt['index_state_dir'])
        if origin_root is not None:
            state = Path(root) / state.relative_to(Path(origin_root))
            for name in ('profile_path','parser_path'):
                path = profile_path if name == 'profile_path' else parser_path
                try:
                    relative = path.relative_to(Path(origin_root))
                except ValueError:
                    continue
                if name == 'profile_path':
                    profile_path = Path(root)/relative
                else:
                    parser_path = Path(root)/relative
        if (not state.is_absolute() or state.is_symlink() or not state.is_dir() or
                Path(root).resolve() not in state.resolve().parents or
                state.resolve().parent.name != 'workflow-v2-defaults-index'):
            return False
        if (not profile_path.is_absolute() or profile_path.is_symlink() or not profile_path.is_file() or
                profile_path.stat().st_size > MAX_PRIVATE_ARTIFACT_BYTES or
                sha256(profile_path.read_bytes()) != receipt['profile_file_sha256'] or
                not parser_path.is_absolute() or parser_path.is_symlink() or not parser_path.is_dir()):
            return False
        parsed_profile, _, _ = _profile(str(profile_path))
        if parsed_profile is None or parsed_profile.sha256 != receipt['profile_sha256']:
            return False
        generation, metadata = _read_generation(root, state, receipt['generation_sha256'])
        active, _ = _read_generation(root, state, None)
        if (generation != active or metadata.get('profile_sha256') != receipt['profile_sha256'] or
                metadata.get('parser_identities') != receipt['parser_identities'] or
                not isinstance(metadata.get('embedding_snapshot_sha256'), str) or not metadata.get('embedding_snapshot_sha256')):
            return False
        files = metadata.get('files')
        if not isinstance(files, list):
            return False
        from .code_context import _parser_identity
        languages = {item.get('language') for item in files if isinstance(item, dict)}
        if any(not isinstance(language, str) for language in languages):
            return False
        parser_identities = sorted({_parser_identity(language, str(parser_path)) for language in languages})
        if parser_identities != receipt['parser_identities']:
            return False
        current_paths = set()
        for item in files:
            if not isinstance(item, dict) or not isinstance(item.get('path'), str) or not isinstance(item.get('source_sha256'), str):
                return False
            current_paths.add(item['path'])
            if _freshness(root, item['path'], item['source_sha256']) != 'current':
                return False
        declared = receipt.get('scoped_paths')
        if not isinstance(declared, list) or set(declared) - current_paths:
            return False
        _, parser_issues = _parser_coverage(metadata, declared)
        if parser_issues:
            return False
        result_ids = receipt['result_ids']
        connection = _readonly_database(state / 'code-context.sqlite3')
        try:
            marks = ','.join('?' for _ in result_ids)
            rows = connection.execute(
                f"SELECT c.chunk_id,ec.profile_sha256 FROM chunks c "
                f"JOIN chunk_embedding ce ON ce.generation_sha256=c.generation_sha256 AND ce.chunk_id=c.chunk_id "
                f"JOIN embedding_cache ec ON ec.cache_key=ce.cache_key AND ec.chunk_sha256=c.chunk_sha256 "
                f"WHERE c.generation_sha256=? AND c.chunk_id IN ({marks})",
                (generation, *result_ids)).fetchall()
        finally:
            _close_readonly_database(connection)
        return len(rows) == len(result_ids) and {row[0] for row in rows} == set(result_ids) and all(row[1] == receipt['profile_sha256'] for row in rows)
    except (OSError, sqlite3.Error, WorkflowError, ValueError, TypeError):
        return False


def _safeguards_requirements(workflow, task):
    tasks = {item['id']: item for item in workflow['input']['tasks']}
    tests = {item['id']: item for item in workflow['input']['tests']}
    checks = workflow['input']['checks']
    requirements = []
    for requirement in workflow['input']['requirements']:
        if task['id'] not in requirement['task_ids']:
            continue
        linked_tests = [tests[test_id] for test_id in requirement['test_ids'] if test_id in task['test_ids']]
        target_paths = sorted({path for task_id in requirement['task_ids'] for path in tasks[task_id]['scope']})
        test_paths = {test['path'] for test in linked_tests}
        def eligible(check):
            if not test_paths <= set(check['inputs']) or not set(target_paths) <= set(check['inputs']):
                return False
            if check['kind'] == 'unittest':
                return True
            argv = check['argv']
            return (check['kind'] == 'command' and check['runner'] == 'command' and check['cwd'] == '.'
                    and (check['report'] == {'format': 'exit-zero', 'minimum_tests': 0}
                         or check['report']['format'] == 'vitest-json' and check['report']['minimum_tests'] >= 1)
                    and len(argv) >= 4 and Path(argv[0]).name in {'node', 'node.exe'}
                    and 'vitest' in Path(argv[1]).as_posix().lower() and argv[2] == 'run'
                    and test_paths <= set(argv)
                    and not any(arg.startswith('--passWithNoTests') for arg in argv))
        eligible_checks = [check['id'] for check in checks if eligible(check)]
        extensions = {Path(path).suffix.lower() for path in target_paths}
        adapters = []
        if any(Path(test['path']).suffix.lower() == '.py' for test in linked_tests):
            adapters.append('python-unittest')
        if extensions & {'.ts', '.tsx'}:
            adapters.append('native-vitest')
        requirements.append({'requirement_id': requirement['id'], 'statement': requirement['statement'],
                             'linked_tests': [{'test_id': test['id'], 'path': test['path'], 'behavior': test['behavior']} for test in linked_tests],
                             'owned_target_paths': target_paths, 'eligible_check_ids': eligible_checks,
                             'supported_adapters': adapters,
                             'missing_fields': ['case_id', 'independent fixture', 'independent oracle',
                                                'expected behavior', 'calibration', 'safe fault challenge']})
    return requirements


def effective_state_workflow(base, records, root=None):
    """Return the validated effective workflow selected by the journal."""
    root = Path(root or validate_compiled_workflow(base)).resolve()
    adoptions = [row['event'] for row in records if row['event'].get('type') == 'adopt_defaults']
    if len(adoptions) > 1:
        raise WorkflowError('A workflow can adopt defaults only once')
    overlay = None
    if adoptions:
        event = adoptions[0]
        overlay = _overlay_from_event(base, event, root)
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
        start = row['sequence']
    else:
        start = 0
    amendments = [entry for entry in records[start:] if entry['event'].get('type') == 'amend_native_contracts']
    if len(amendments) > 1:
        raise WorkflowError('A workflow can amend native contracts only once')
    amendment_metadata = None
    for refresh_row in records[start:]:
        kind = refresh_row['event'].get('type')
        if kind == 'amend_native_contracts':
            from .native_amendments import _validate_amendment_artifact
            artifact = _validate_amendment_artifact(base, root, refresh_row['event'], records[:refresh_row['sequence'] - 1])
            overlay = overlay or {'safeguards_profile': base['input'].get('safeguards_profile')}
            overlay = {**overlay, 'safeguards_profile': artifact['amended_profile']}
            amendment_metadata = {'artifact_ref': refresh_row['event']['artifact_ref'],
                                  'base_workflow_hash': base['workflow_hash'],
                                  'support_inputs': artifact['support_inputs'],
                                  'config_path': artifact['config_path'],
                                  'source_commit': artifact['source_commit'],
                                  'test_sources': artifact['test_sources'],
                                  'review_ref': artifact['review_ref'],
                                  'changes_sha256': artifact['changes_sha256']}
        elif kind == 'refresh_context' and overlay is not None:
            overlay = _apply_context_refresh(base, refresh_row['event'], root, overlay, records)
    if overlay is None:
        return base
    value = deepcopy(base['input'])
    value['safeguards_profile'] = overlay['safeguards_profile']
    from .frozen_workflow import compile_in_read_namespace
    effective = compile_in_read_namespace(value, root, base)
    if amendment_metadata is not None:
        effective['native_amendment'] = amendment_metadata
    return effective


def prepare_workflow(workflow_input, repository_root, task_id, state_path, *, safeguards_profile=None,
                     profile_path=None, parser_cache_dir=None, paths=None):
    """Return a setup report with explicit blockers for unavailable defaults."""
    if not isinstance(workflow_input, dict) or not isinstance(task_id, str) or not task_id.strip():
        raise WorkflowError('Workflow input and task id are invalid')
    base = compile_workflow(workflow_input, repository_root)
    root = Path(base['repository_root'])
    state_path = _safe_state_path(root, state_path)
    if profile_path is not None and not isinstance(profile_path, str):
        raise WorkflowError('Retrieval profile path must be text or null')
    if parser_cache_dir is not None and not isinstance(parser_cache_dir, str):
        raise WorkflowError('Parser cache path must be text or null')
    if paths is not None and (not isinstance(paths, list) or any(not isinstance(item, str) or not item for item in paths)):
        raise WorkflowError('Selected retrieval paths must be a list of non-empty strings')
    task = next((item for item in base['input']['tasks'] if item['id'] == task_id), None)
    if task is None:
        raise WorkflowError('Unknown task id')
    state_file = state_path
    active_profile = base['input'].get('safeguards_profile')
    if state_file.exists():
        from .state import _read
        records = _read(state_file, base['workflow_hash'])
        active = effective_state_workflow(base, records, root)
        if safeguards_profile is None and active is not base:
            safeguards_profile = active['input'].get('safeguards_profile')
        active_profile = active['input'].get('safeguards_profile')
    profile_path = profile_path or os.environ.get('SPEC_RELAY_V2_PROFILE_PATH')
    parser_cache_dir = parser_cache_dir or os.environ.get('SPEC_RELAY_V2_PARSER_CACHE')
    blockers = []
    required_defaults = ['requirement-linked safeguards profile', 'semantic code retrieval profile and current index']
    if len(base['input']['tasks']) != 1:
        blockers.append({'id': 'single_task_defaults',
                         'reason': 'Defaults preparation currently supports exactly one task per workflow.'})
    if safeguards_profile is None:
        if base['input'].get('safeguards_profile') is not None:
            safeguards_profile = base['input']['safeguards_profile']
        else:
            blockers.append({'id': 'safeguards_profile', 'reason': 'No reviewed safeguards profile was supplied. Proof contracts and oracles cannot be inferred safely.'})
    elif active_profile is not None and safeguards_profile != active_profile:
        blockers.append({'id': 'safeguards_profile', 'reason': 'Preparation cannot replace safeguards already frozen in the workflow input.'})
    retrieval = None
    if not profile_path:
        blockers.append({'id': 'embedding_profile', 'reason': 'SPEC_RELAY_V2_PROFILE_PATH is unset and no profile path was supplied.'})
    elif not parser_cache_dir:
        blockers.append({'id': 'embedding_parser_cache', 'reason': 'SPEC_RELAY_V2_PARSER_CACHE is unset and no parser cache was supplied.'})
    else:
        # Indexing and embedding are explicit setup actions. Status and transition
        # reads never perform network requests or write index state.
        from .code_context import _profile, _tracked_inventory, code_index, search_code
        try:
            profile_file = Path(profile_path)
            if profile_file.is_symlink() or not profile_file.is_file() or profile_file.stat().st_size > MAX_PRIVATE_ARTIFACT_BYTES:
                raise WorkflowError('Retrieval profile must be a regular file no larger than 1 MiB')
            retrieval_profile_bytes = profile_file.read_bytes()
        except (OSError, WorkflowError) as exc:
            retrieval_profile_bytes = None
            blockers.append({'id': 'embedding_profile', 'reason': f'Local retrieval profile is unavailable: {exc}'})
        tracked = _tracked_inventory(str(root))
        candidates = _retrieval_candidates(task, paths)
        candidates.update(path for check in base['input']['checks'] for path in check['inputs'])
        candidates.update(item['path'] for item in base['input']['context'] if item['required'])
        source_exts = {'.py', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'}
        scoped = sorted(path for path in candidates if path in tracked and Path(path).suffix.lower() in source_exts)
        unindexed = sorted(candidates - set(scoped))
        if not scoped:
            blockers.append({'id': 'semantic_index', 'reason': 'No tracked task or required-context source files are available for indexing.'})
        index_state_dir = _index_state_dir(root, base['workflow_hash'], task_id)
        index_state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        indexed = code_index(str(root), str(index_state_dir), str(profile_path),
                             str(parser_cache_dir), paths=scoped) if scoped and retrieval_profile_bytes is not None else {}
        parser_coverage = []
        if indexed.get('semantic_state') != 'unqualified':
            blockers.append({'id': 'semantic_index', 'reason': indexed.get('semantic_reason', 'A valid local semantic index is unavailable.')})
        else:
            parser_coverage, parser_issues = _parser_coverage(indexed, scoped)
            if parser_issues:
                blockers.append({'id': 'source_parser',
                                 'reason': 'Local retrieval could not parse every selected source file: ' + ', '.join(parser_issues)})
            else:
                query = f"Task {task_id}: {task['description']}"
                result = search_code(str(root), str(index_state_dir), query,
                                     profile_path=str(profile_path), parser_cache_dir=str(parser_cache_dir))
                current_profile_bytes = Path(profile_path).read_bytes()
                retrieval_profile, _, _ = _profile(str(profile_path))
                if (retrieval_profile is None or retrieval_profile.sha256 != indexed.get('profile_sha256') or
                        sha256(current_profile_bytes) != sha256(retrieval_profile_bytes)):
                    blockers.append({'id': 'embedding_profile', 'reason': 'The configured local retrieval profile cannot load.'})
                elif result.get('semantic_state') != 'unqualified' or not result.get('dense_used') or not result.get('hits'):
                    blockers.append({'id': 'semantic_retrieval', 'reason': result.get('semantic_reason', 'Valid local retrieval returned no dense results.')})
                else:
                    bounded_hits = result['hits'][:min(5, retrieval_profile.max_result_count)]
                    remaining_chars = min(6000, retrieval_profile.max_result_chars)
                    discovery_hits = []
                    for hit in bounded_hits:
                        if remaining_chars <= 0:
                            break
                        clipped = dict(hit)
                        clipped['text'] = hit['text'][:remaining_chars]
                        remaining_chars -= len(clipped['text'])
                        discovery_hits.append(clipped)
                    retrieval = {'semantic_state': result.get('semantic_state'), 'dense_used': result.get('dense_used'),
                                 'profile_path': str(profile_path), 'profile_sha256': indexed.get('profile_sha256'),
                                 'profile_file_sha256': sha256(current_profile_bytes), 'parser_cache_dir': str(parser_cache_dir),
                                 'parser_identities': indexed.get('parser_identities', []),
                                 'generation_sha256': indexed.get('generation_sha256'),
                                 'query_sha256': sha256(query.encode('utf-8')),
                                 'result_ids': [item.get('chunk_id') for item in discovery_hits],
                                 'index_state_dir': str(index_state_dir.resolve()),
                                 'scoped_paths': scoped, 'unindexed_paths': unindexed}
                    discovery_context = {'status': 'unqualified_local_retrieval', 'generation_sha256': indexed.get('generation_sha256'),
                                         'semantic_authority': False, 'hits': discovery_hits,
                                         'parser_coverage': parser_coverage, 'unindexed_paths': unindexed}
    effective = None
    if safeguards_profile is not None:
        value = deepcopy(base['input'])
        value['safeguards_profile'] = safeguards_profile
        try:
            effective = compile_workflow(value, root)
        except WorkflowError as exc:
            blockers.append({'id': 'safeguards_profile', 'reason': str(exc)})
    if effective is not None:
        missing_languages = _missing_standards_coverage(effective['input']['safeguards_profile'], task)
        if missing_languages:
            blockers.append({'id': 'standards_profiles',
                             'reason': f"Task-scoped standards profiles are missing for: {', '.join(missing_languages)}"})
    proposal_ref = None
    if effective is not None and retrieval is not None and not blockers:
        artifact = {'schema': ARTIFACT_SCHEMA, 'version': 1, 'base_workflow_hash': base['workflow_hash'],
                    'task_id': task_id, 'safeguards_profile': safeguards_profile,
                    'retrieval_receipt': retrieval}
        raw = canonical_bytes(artifact)
        digest = sha256(raw)
        if len(raw) > MAX_PRIVATE_ARTIFACT_BYTES:
            raise WorkflowError('Defaults overlay exceeds its size limit')
        proposal_ref = _publish_private_artifact(root, raw, digest)
    status = None
    task_packet = None
    if effective is not None:
        from .state import workflow_status
        status = workflow_status(base, state_path)
    if effective is not None and retrieval is not None and not blockers:
        from .checks import candidate_fingerprint
        from .packets import build_task_packet
        task_packet = build_task_packet(effective, task_id, candidate_fingerprint(effective, root),
                                        discovery_context=discovery_context)
    safeguards_requirements = _safeguards_requirements(base, task)
    return {'schema': 'workflow-v2-defaults-preparation', 'version': 1,
            'status': 'ready' if effective is not None and retrieval is not None and not blockers else 'blocked',
            'base_compiled': base, 'effective_compiled': effective, 'task_id': task_id,
            'required_defaults': required_defaults, 'blocking_needs': blockers,
            'safeguards_requirements': safeguards_requirements, 'retrieval_receipt': retrieval,
            'discovery_context': discovery_context if retrieval is not None else None,
            'task_packet': task_packet, 'proposal_ref': proposal_ref, 'status_before_adoption': status}


def adopt_workflow(workflow_input, repository_root, task_id, state_path, *, proposal_ref,
                   expected_head, idempotency_key, owner_agent_id):
    """Append a validated defaults overlay to the existing workflow journal."""
    base = compile_workflow(workflow_input, repository_root)
    root = Path(validate_compiled_workflow(base))
    if len(base['input']['tasks']) != 1:
        raise WorkflowError('Defaults adoption currently supports exactly one task per workflow')
    state_path = _safe_state_path(root, state_path)
    from .state import _head, _read, record_transition
    existing_records = _read(state_path, base['workflow_hash'])
    replay = next((row for row in existing_records if row['idempotency_key'] == idempotency_key), None)
    if replay is not None:
        prior_event = replay['event']
        if prior_event.get('type') not in {'adopt_defaults', 'refresh_context'}:
            raise WorkflowError('Idempotency key was reused with a changed payload')
        replay_artifact = _reference(root, proposal_ref)
        if replay_artifact.get('task_id') != task_id or replay_artifact.get('base_workflow_hash') != base['workflow_hash']:
            raise WorkflowError('Idempotency key was reused with a changed payload')
        if prior_event['type'] == 'adopt_defaults':
            before = existing_records[:replay['sequence'] - 1]
            candidate = next((row['event'].get('candidate_hash') for row in reversed(before)
                              if row['event'].get('type') == 'candidate'), None)
            expected_event = {'type': 'adopt_defaults', 'version': ADOPTION_SCHEMA_VERSION,
                              'base_workflow_hash': base['workflow_hash'], 'artifact_ref': proposal_ref,
                              'task_id': task_id, 'owner_agent_id': owner_agent_id, 'candidate_hash': candidate,
                              'expected_head': expected_head}
        else:
            expected_event = {'type': 'refresh_context', 'version': 1, 'base_workflow_hash': base['workflow_hash'],
                              'artifact_ref': proposal_ref, 'owner_agent_id': owner_agent_id,
                              'expected_head': expected_head}
        if prior_event != expected_event:
            raise WorkflowError('Idempotency key was reused with a changed payload')
        result = record_transition(base, state_path, expected_head, idempotency_key, prior_event)
        return {'event': prior_event, 'artifact_ref': proposal_ref, **result}
    artifact = _reference(root, proposal_ref)
    if artifact.get('task_id') != task_id or artifact.get('base_workflow_hash') != base['workflow_hash']:
        raise WorkflowError('Defaults proposal does not bind the requested workflow and task')
    current_profile = base['input'].get('safeguards_profile')
    if existing_records:
        current_profile = effective_state_workflow(base, existing_records, root)['input'].get('safeguards_profile')
    if current_profile is not None and artifact.get('safeguards_profile') != current_profile:
        raise WorkflowError('Adoption cannot weaken or replace safeguards already frozen in the workflow input')
    receipt = artifact.get('retrieval_receipt')
    if not _retrieval_receipt_current(receipt, root, expected_query=_task_query(base, task_id)):
        raise WorkflowError('Adoption needs valid local retrieval evidence for the current sources and profile')
    value = deepcopy(base['input'])
    value['safeguards_profile'] = artifact['safeguards_profile']
    compile_workflow(value, root)
    task = next(item for item in base['input']['tasks'] if item['id'] == task_id)
    missing_languages = _missing_standards_coverage(artifact['safeguards_profile'], task)
    if missing_languages:
        raise WorkflowError(f"Defaults adoption lacks task standards profiles for: {', '.join(missing_languages)}")
    records = existing_records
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
        active = effective_state_workflow(base, records, root)
        if artifact['safeguards_profile'] != active['input']['safeguards_profile']:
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
