"""Run declared checks and bind results to file-content fingerprints."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import threading
import time

from .contracts import WorkflowError, digest_json, filesystem_path, sha256, string
from .compile import validate_compiled_workflow

MAX_OUTPUT = 65536
MAX_REPORT = 4096


def _hash_path(path, allowed_root=None):
    path = Path(path)
    if path.is_symlink():
        raise WorkflowError("A fingerprint input cannot be a symlink")
    h = hashlib.sha256()
    if not path.exists():
        return sha256(b'missing-input')
    root = Path(allowed_root).resolve() if allowed_root is not None else None
    resolved_path = path.resolve()
    if root is not None and resolved_path != root and root not in resolved_path.parents:
        raise WorkflowError("A fingerprint input escapes the repository")
    base = resolved_path if path.is_dir() else path.parent.resolve()
    entries = [path] if path.is_file() else sorted(p for p in path.rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.suffix != '.pyc')
    for item in entries:
        resolved = item.resolve()
        if resolved != base and base not in resolved.parents:
            raise WorkflowError("A fingerprint input contains an escaping symlink")
        if root is not None and resolved != root and root not in resolved.parents:
            raise WorkflowError("A fingerprint input escapes the repository")
        relative = item.name if path.is_file() else item.relative_to(path).as_posix()
        data = item.read_bytes()
        h.update(relative.encode('utf-8') + b'\0' + data + b'\0')
    return h.hexdigest()


def _runtime_paths(root):
    paths = {'workflow_v2': Path(__file__).resolve().parent, 'quality_policy': _quality_policy_path()}
    package = Path(root) / 'src/ub_execute'
    if (package / 'workflow_v2/contracts.py').is_file():
        if package.is_symlink() or any(path.is_symlink() for path in package.rglob('*')):
            raise WorkflowError("Self-hosted package dependencies cannot use symlinks")
        # Self-tests import catalog and runtime dependencies beyond this module.
        paths['self_hosted_package'] = package
    return paths


def _quality_policy_path():
    return Path(__file__).resolve().parents[1] / 'quality.py'


def _runtime_digest(root):
    return {name: _hash_path(path, path.resolve()) for name, path in _runtime_paths(root).items()}


def _effective_environment(check):
    values = {'PATH': check['environment'].get('PATH', os.environ.get('PATH', os.defpath)), 'LC_ALL': 'C'}
    values.update(check['environment'])
    return values


def _resolve_executable(check, root):
    environment = _effective_environment(check)
    cwd = root if check['cwd'] == '.' else (root / check['cwd']).resolve()
    command = check['argv'][0]
    if os.sep in command or (os.altsep and os.altsep in command):
        candidate = Path(command)
        if not candidate.is_absolute():
            candidate = cwd / candidate
    else:
        search_path = environment.get('PATH', os.defpath)
        search_dirs = []
        for directory in search_path.split(os.pathsep):
            path_entry = Path(directory) if directory else Path('.')
            if not path_entry.is_absolute():
                path_entry = cwd / path_entry
            search_dirs.append(str(path_entry))
        found = shutil.which(command, path=os.pathsep.join(search_dirs))
        if not found:
            raise WorkflowError("Declared check executable is unavailable in its effective PATH")
        candidate = Path(found)
    invocation = Path(os.path.abspath(candidate))
    target = invocation.resolve()
    if not invocation.is_file() or not target.is_file() or not os.access(invocation, os.X_OK):
        raise WorkflowError("Declared check executable is not executable")
    if 'PATH' not in check['environment']:
        current_path = environment.get('PATH', os.defpath)
        entries = current_path.split(os.pathsep)
        if str(invocation.parent) not in entries:
            environment['PATH'] = str(invocation.parent) + os.pathsep + current_path
    return invocation, target, environment


def _candidate_payload(workflow, repository_root='.'):
    """Read the complete candidate preimage without a cache."""
    root = validate_compiled_workflow(workflow)
    if Path(filesystem_path(repository_root, 'Candidate repository root')).resolve() != root:
        raise WorkflowError("Candidate root does not match the compiled repository")
    inp = workflow['input']
    paths = set()
    for task in inp['tasks']:
        paths.update(task['scope'])
    paths.update(test['path'] for test in inp['tests'])
    for check in inp['checks']:
        paths.update(check['inputs'])
    safeguards = inp.get('safeguards_profile')
    if safeguards is not None:
        for contract in safeguards['proof_contracts']:
            paths.update(contract[key]['path'] for key in ('fixture', 'oracle'))
        for profile in safeguards['standards_profiles']:
            for case in profile['sql_cases']:
                paths.update(case[key] for key in ('query_path', 'schema_path', 'data_path'))
    paths.add(workflow['spec_path'])
    paths.update(context['path'] for context in inp['context'])
    parts = {path: _hash_path(root / path, root) for path in sorted(paths)}
    executable_bindings = {}
    for check in inp['checks']:
        invocation, target, _environment = _resolve_executable(check, root)
        executable_bindings[check['id']] = {'invocation_path': str(invocation), 'target_path': str(target), 'target_sha256': _hash_path(target)}
    return {'workflow_hash': workflow['workflow_hash'], 'files': parts, 'runtime': _runtime_digest(root),
            'executables': executable_bindings, 'python': sys.version, 'platform': platform.platform()}


def candidate_fingerprint(workflow, repository_root='.'):
    """Hash current owned files, test files, check inputs, context, spec, and runtime."""
    return digest_json(_candidate_payload(workflow, repository_root))


def _fingerprints(workflow, check, root):
    paths = {path: _hash_path(root / path, root) for path in sorted(set(check['inputs']))}
    runtime = _runtime_digest(root)
    invocation_path, executable_path, environment = _resolve_executable(check, root)
    executable_digest = _hash_path(executable_path)
    return {
        'inputs': digest_json(paths),
        'runtime': digest_json({'digests': runtime, 'python': sys.version, 'platform': platform.platform()}),
        'command': digest_json({'argv': check['argv'], 'cwd': check['cwd'], 'check': check, 'invocation_path': str(invocation_path), 'target_path': str(executable_path), 'target_sha256': executable_digest, 'workflow_hash': workflow['workflow_hash']}),
        'environment': digest_json(environment),
    }


def _vitest_report(output, minimum_tests):
    from .contracts import _pairs, _constant
    try:
        report = json.loads(output, object_pairs_hook=_pairs, parse_constant=_constant)
        if not isinstance(report, dict) or report.get('success') is not True:
            return False, 0
        count = report.get('numTotalTests')
        if type(count) is not int or count < minimum_tests or count < 1:
            return False, 0
        if type(report.get('numPassedTests')) is not int or report['numPassedTests'] != count:
            return False, count
        for field in ('numFailedTests', 'numPendingTests', 'numTodoTests', 'numRuntimeErrorTestSuites'):
            if field in report and (type(report[field]) is not int or report[field] != 0):
                return False, count
        suites = report.get('testResults')
        if not isinstance(suites, list) or not suites:
            return False, count
        observed = 0
        for suite in suites:
            if not isinstance(suite, dict) or suite.get('status') != 'passed':
                return False, count
            cases = suite.get('assertionResults')
            if not isinstance(cases, list) or not cases:
                return False, count
            names = set()
            for case in cases:
                if (not isinstance(case, dict) or case.get('status') != 'passed' or
                        not isinstance(case.get('fullName'), str) or not case['fullName'].strip() or
                        case['fullName'] in names or case.get('failureMessages') not in ([], None)):
                    return False, count
                names.add(case['fullName'])
                observed += 1
        return observed == count, count
    except (ValueError, TypeError, WorkflowError):
        return False, 0


def _parse_report(check, output, exit_code):
    kind, fmt = check['kind'], check['report']['format']
    if exit_code != 0:
        return False, {'reason': 'nonzero_exit'}
    if kind == 'unittest' and fmt == 'unittest-text':
        import re
        match = re.search(r'^Ran\s+(\d+)\s+tests?\s+in\s+[^\r\n]+', output, re.MULTILINE)
        count = int(match.group(1)) if match else 0
        passed = count >= check['report']['minimum_tests'] and count > 0 and bool(re.search(r'^OK(?:\s|$)', output, re.MULTILINE)) and not re.search(r'^FAILED\s*\(', output, re.MULTILINE)
        return passed, {'format': fmt, 'tests': count, 'reason': None if passed else 'malformed_or_failed_report'}
    if kind == 'command' and fmt == 'process-exit-and-help-usage':
        passed = bool(output.strip()) and 'usage' in output.lower()
        return passed, {'format': fmt, 'tests': 0, 'reason': None if passed else 'missing_help_usage'}
    if kind == 'command' and fmt == 'exit-zero':
        return True, {'format': fmt, 'tests': 0, 'reason': None}
    if kind == 'command' and fmt == 'vitest-json':
        passed, count = _vitest_report(output, check['report']['minimum_tests'])
        return passed, {'format': fmt, 'tests': count,
                        'reason': None if passed else 'failed_empty_or_malformed_native_report'}
    if kind == 'quality-suite' and fmt == 'quality-suite-json':
        try:
            report = json.loads(output)
        except (TypeError, ValueError):
            report = None
        if not isinstance(report, dict) or type(report.get('version')) is not int or report.get('version') != 1 or report.get('tool') != 'quality-suite' or not isinstance(report.get('reports'), dict):
            return False, {'format': fmt, 'tests': 0, 'reason': 'malformed_report'}
        from .. import quality
        names, reports = {'dryer', 'crapper', 'mutator'}, report['reports']
        valid = set(reports) == names and report.get('status') == 'passed' and quality.evaluate_suite(reports)['status'] == 'passed'
        for name in names:
            item = reports.get(name)
            if not isinstance(item, dict):
                valid = False
                continue
            payload = {key: value for key, value in item.items() if key not in {'version', 'tool', 'status'}}
            valid = valid and quality.evaluate(name, payload)['status'] == 'passed'
        return valid, {'format': fmt, 'tests': 0, 'reason': None if valid else 'failed_empty_or_malformed_report'}
    return False, {'reason': 'unsupported_report'}


def run_check(workflow, check_id, repository_root='.', log_dir=None):
    """Run one exact declared argv and return bounded candidate-bound evidence."""
    if isinstance(workflow, dict) and 'frozen_source' in workflow:
        raise WorkflowError('Frozen checks must use the supervised snapshot runner.')
    string(check_id, 'Check id')
    compiled_root = validate_compiled_workflow(workflow)
    repository_root = filesystem_path(repository_root, 'Check repository root')
    if log_dir is not None:
        log_dir = filesystem_path(log_dir, 'Check log directory')
    check = next((item for item in workflow['input']['checks'] if item['id'] == check_id), None)
    if check is None:
        raise WorkflowError("Unknown check id")
    root = Path(repository_root).resolve()
    if root != compiled_root:
        raise WorkflowError("Check root does not match the compiled repository")
    before = _fingerprints(workflow, check, root)
    candidate_before = candidate_fingerprint(workflow, root)
    cwd = root if check['cwd'] == '.' else (root / check['cwd']).resolve()
    if root not in cwd.parents and cwd != root:
        raise WorkflowError("Check working directory escapes the repository")
    invocation_path, _target_path, env = _resolve_executable(check, root)
    proc = subprocess.Popen(check['argv'], executable=str(invocation_path), cwd=cwd, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    captured = bytearray()
    raw = bytearray()
    def drain():
        while True:
            chunk = proc.stdout.read(8192)
            if not chunk:
                break
            remaining = MAX_OUTPUT - len(raw)
            if remaining > 0:
                raw.extend(chunk[:remaining])
            report_remaining = MAX_OUTPUT - len(captured)
            if report_remaining > 0:
                captured.extend(chunk[:report_remaining])
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    timed_out = False
    started = time.monotonic_ns()
    try:
        proc.wait(timeout=check['timeout_seconds'])
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
    except BaseException:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        raise
    reader.join(timeout=2)
    if reader.is_alive():
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.stdout.close()
        reader.join(timeout=2)
    proc.stdout.close()
    duration_ns = time.monotonic_ns() - started
    output = bytes(captured).decode('utf-8', errors='replace')
    after = _fingerprints(workflow, check, root)
    candidate_after = candidate_fingerprint(workflow, root)
    stable = before == after and candidate_before == candidate_after
    exit_code = proc.returncode
    parsed, report = _parse_report(check, output, exit_code) if not timed_out else (False, {'reason': 'timeout'})
    passed = not timed_out and stable and parsed
    if not stable:
        report = dict(report, reason='fingerprint_changed_during_check')
    log_path = None
    log_hash = None
    directory = Path(log_dir) if log_dir is not None else root / '.state' / 'delegation-workflow-v2' / 'logs'
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink() or (directory.resolve() != root and root not in directory.resolve().parents):
        raise WorkflowError("Private log directory must stay inside the repository")
    directory.chmod(0o700)
    log_hash = sha256(raw)
    log = directory / f'{digest_json({"candidate": candidate_before, "check": check_id, "log": log_hash})}.log'
    resolved_log = log.resolve()
    if directory.resolve() not in resolved_log.parents or log.is_symlink():
        raise WorkflowError("Private log path is unsafe")
    if log.exists():
        if log.is_symlink():
            raise WorkflowError("Existing private log path cannot be a symlink")
        data = log.read_bytes()
        mode = log.stat().st_mode
        if data != raw or mode & 0o277 or sha256(data) != log_hash:
            raise WorkflowError("Existing private log content does not match its digest")
    else:
        descriptor = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        log.chmod(0o400)
    log_path, log_hash = str(log), sha256(raw)
    evidence = {
        'schema': 'workflow-v2-check-evidence', 'version': 1, 'check_id': check_id,
        'candidate_hash': candidate_before, 'status': 'passed' if passed else 'blocked',
        'exit_code': exit_code, 'timed_out': timed_out, 'evidence_valid': stable,
        'fingerprints_before': before, 'fingerprints_after': after,
        'report': report, 'duration_ns': duration_ns,
        'raw_log': {'path': log_path, 'sha256': log_hash} if log_path else None,
    }
    evidence['evidence_hash'] = digest_json(evidence)
    return evidence


def _write_stream_log(directory, candidate, check_id, name, raw):
    """Write one bounded stream to a private immutable log."""
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink() or (directory.resolve() != directory.parent.resolve() and directory.parent.resolve() not in directory.resolve().parents):
        raise WorkflowError("Private log directory must stay inside the repository")
    directory.chmod(0o700)
    log_hash = sha256(raw)
    log = directory / f'{digest_json({"candidate": candidate, "check": check_id, "stream": name, "log": log_hash})}.log'
    if log.resolve().parent != directory.resolve() or log.is_symlink():
        raise WorkflowError("Private log path is unsafe")
    if log.exists():
        data = log.read_bytes()
        if data != raw or log.stat().st_mode & 0o277 or sha256(data) != log_hash:
            raise WorkflowError("Existing private log content does not match its digest")
    else:
        descriptor = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        log.chmod(0o400)
    return {'path': str(log), 'sha256': log_hash}


def run_check_streams(workflow, check_id, repository_root='.', log_dir=None):
    """Run a check with separate bounded stdout and stderr evidence."""
    if isinstance(workflow, dict) and 'frozen_source' in workflow:
        raise WorkflowError('Frozen checks must use the supervised snapshot runner.')
    string(check_id, 'Check id')
    compiled_root = validate_compiled_workflow(workflow)
    repository_root = filesystem_path(repository_root, 'Check repository root')
    if log_dir is not None:
        log_dir = filesystem_path(log_dir, 'Check log directory')
    check = next((item for item in workflow['input']['checks'] if item['id'] == check_id), None)
    if check is None:
        raise WorkflowError("Unknown check id")
    root = Path(repository_root).resolve()
    if root != compiled_root:
        raise WorkflowError("Check root does not match the compiled repository")
    before = _fingerprints(workflow, check, root)
    candidate_before = candidate_fingerprint(workflow, root)
    cwd = root if check['cwd'] == '.' else (root / check['cwd']).resolve()
    if root not in cwd.parents and cwd != root:
        raise WorkflowError("Check working directory escapes the repository")
    invocation_path, _target_path, env = _resolve_executable(check, root)
    proc = subprocess.Popen(check['argv'], executable=str(invocation_path), cwd=cwd, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    streams = {'stdout': bytearray(), 'stderr': bytearray()}
    totals = {'stdout': 0, 'stderr': 0}
    def drain(name, pipe):
        while True:
            chunk = pipe.read(8192)
            if not chunk:
                break
            totals[name] += len(chunk)
            remaining = MAX_OUTPUT - len(streams[name])
            if remaining > 0:
                streams[name].extend(chunk[:remaining])
    readers = [threading.Thread(target=drain, args=('stdout', proc.stdout), daemon=True),
               threading.Thread(target=drain, args=('stderr', proc.stderr), daemon=True)]
    for reader in readers:
        reader.start()
    timed_out = False
    started = time.monotonic_ns()
    try:
        proc.wait(timeout=check['timeout_seconds'])
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
    except BaseException:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        raise
    for reader in readers:
        reader.join(timeout=2)
    capture_incomplete = any(reader.is_alive() for reader in readers)
    if any(reader.is_alive() for reader in readers):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        for pipe in (proc.stdout, proc.stderr):
            pipe.close()
        for reader in readers:
            reader.join(timeout=2)
    for pipe in (proc.stdout, proc.stderr):
        pipe.close()
    duration_ns = time.monotonic_ns() - started
    truncated = {name: totals[name] > MAX_OUTPUT or capture_incomplete for name in streams}
    after = _fingerprints(workflow, check, root)
    candidate_after = candidate_fingerprint(workflow, root)
    stable = before == after and candidate_before == candidate_after
    exit_code = proc.returncode
    stdout = bytes(streams['stdout']).decode('utf-8', errors='replace')
    parsed, report = _parse_report(check, stdout, exit_code) if not timed_out else (False, {'reason': 'timeout'})
    if any(truncated.values()) and not timed_out:
        parsed, report = False, {'reason': 'stream_truncated'}
    passed = not timed_out and stable and parsed
    if not stable:
        report = dict(report, reason='fingerprint_changed_during_check')
    directory = Path(log_dir) if log_dir is not None else root / '.state' / 'delegation-workflow-v2' / 'logs'
    resolved_directory = directory.resolve()
    if directory.is_symlink() or (resolved_directory != root and root not in resolved_directory.parents):
        raise WorkflowError("Private log directory must stay inside the repository")
    directory = resolved_directory
    logs = {name: _write_stream_log(directory, candidate_before, check_id, name, bytes(streams[name]))
            for name in ('stdout', 'stderr')}
    evidence = {
        'schema': 'workflow-v2-check-evidence', 'version': 2, 'check_id': check_id,
        'candidate_hash': candidate_before, 'status': 'passed' if passed else 'blocked',
        'exit_code': exit_code, 'timed_out': timed_out, 'evidence_valid': stable,
        'fingerprints_before': before, 'fingerprints_after': after,
        'report': report, 'duration_ns': duration_ns,
        'raw_logs': logs, 'stream_truncated': truncated,
    }
    evidence['evidence_hash'] = digest_json(evidence)
    return evidence
