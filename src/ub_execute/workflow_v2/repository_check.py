"""Run pinned repository-level TypeScript lint and typecheck commands."""
import hashlib
import json
import os
import re
import secrets
import subprocess
import threading
import time
from pathlib import Path

from .compile import _credential_name
from .contracts import WorkflowError, canonical_bytes, exact_keys, normalized_repo_path, sha256, strict_loads
from .standards import _native_source_fingerprint

MANIFEST_SCHEMA = 'workflow-v2-repository-check'
REPORT_SCHEMA = 'workflow-v2-repository-check-report'
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 65536
_TOKEN_VALUE = re.compile(r'(?i)^(?:sk-[A-Za-z0-9_-]{12,}|gh[oprsu]_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})$')
REPOSITORY_CHECK_SHIM = (
    'import json\n'
    'import sys\n'
    'from ub_execute.workflow_v2.repository_check import run_repository_check\n'
    "result = run_repository_check('.', sys.argv[1])\n"
    "print(json.dumps(result['receipt'], sort_keys=True, separators=(',', ':')))\n"
    "raise SystemExit(0 if result['passed'] else 1)\n"
)


def _safe_path(root, relative, label, *, must_exist=True):
    name = normalized_repo_path(relative, label)
    path = root
    for part in name.split('/'):
        path = path / part
        if path.is_symlink():
            raise WorkflowError(f'{label} cannot use symlinks')
    if must_exist and not path.exists():
        raise WorkflowError(f'{label} is missing')
    if path.exists() and root not in path.resolve().parents:
        raise WorkflowError(f'{label} escapes the repository')
    return path


def _validate_source_tree(root, relative):
    path = _safe_path(root, relative, 'Repository check source')
    if not path.is_file() and not path.is_dir():
        raise WorkflowError('Repository check source must be a file or directory')
    if path.is_dir():
        for current, directories, files in os.walk(path, followlinks=False):
            for name in directories + files:
                child = Path(current) / name
                if child.is_symlink() or root not in child.resolve().parents:
                    raise WorkflowError('Repository check source tree contains an unsafe path')


def _validate_command(command):
    exact_keys(command, {'role', 'argv', 'environment', 'timeout_seconds'}, 'Repository check command')
    if command['role'] not in {'lint', 'typecheck'}:
        raise WorkflowError('Repository check command role is unsupported')
    argv = command['argv']
    if (not isinstance(argv, list) or not argv or len(argv) > 256 or
            any(not isinstance(value, str) or not value or '\x00' in value for value in argv) or
            sum(len(value.encode('utf-8')) for value in argv) > 65536):
        raise WorkflowError('Repository check argv is invalid')
    for index, argument in enumerate(argv):
        option = argument.split('=', 1)[0].lstrip('-')
        if _credential_name(option) or _TOKEN_VALUE.fullmatch(argument):
            raise WorkflowError('Repository check argv cannot contain credential flags or values')
        if index and _credential_name(argv[index - 1].lstrip('-').split('=', 1)[0]):
            raise WorkflowError('Repository check argv cannot contain credential flags or values')
    environment = command['environment']
    if (not isinstance(environment, dict) or len(environment) > 128 or
            any(not isinstance(key, str) or not key or '=' in key or '\x00' in key or
                not isinstance(value, str) or '\x00' in value or _credential_name(key) or
                _TOKEN_VALUE.fullmatch(value) for key, value in environment.items())):
        raise WorkflowError('Repository check environment is invalid or contains credentials')
    timeout = command['timeout_seconds']
    if type(timeout) is not int or not 1 <= timeout <= 300:
        raise WorkflowError('Repository check timeout must be from 1 to 300 seconds')


def _load_manifest(root, manifest_path):
    path = _safe_path(root, manifest_path, 'Repository check manifest')
    if not path.is_file() or path.stat().st_size > MAX_MANIFEST_BYTES:
        raise WorkflowError('Repository check manifest is missing or too large')
    try:
        manifest = strict_loads(path.read_bytes())
    except (OSError, UnicodeError) as exc:
        raise WorkflowError('Repository check manifest cannot be read') from exc
    exact_keys(manifest, {'schema', 'version', 'paths', 'commands'}, 'Repository check manifest')
    if manifest['schema'] != MANIFEST_SCHEMA or type(manifest['version']) is not int or manifest['version'] != 1:
        raise WorkflowError('Repository check manifest schema is unsupported')
    paths = manifest['paths']
    if (not isinstance(paths, list) or not paths or
            any(not isinstance(item, str) for item in paths) or len(paths) != len(set(paths))):
        raise WorkflowError('Repository check fingerprint paths are invalid')
    for relative in paths:
        normalized_repo_path(relative, 'Repository check fingerprint path')
        _validate_source_tree(root, relative)
    commands = manifest['commands']
    if not isinstance(commands, list) or len(commands) != 2:
        raise WorkflowError('Repository check must declare lint and typecheck commands')
    for command in commands:
        _validate_command(command)
    roles = [command['role'] for command in commands]
    if set(roles) != {'lint', 'typecheck'} or len(set(roles)) != 2:
        raise WorkflowError('Repository check needs one lint and one typecheck command')
    if sum(command['timeout_seconds'] for command in commands) > 300:
        raise WorkflowError('Repository check total timeout cannot exceed 300 seconds')
    return manifest, sha256(path.read_bytes())


def _run_command(root, command, deadline):
    remaining = deadline - time.monotonic()
    timeout = min(command['timeout_seconds'], max(0, remaining))
    result = {'role': command['role'], 'argv': command['argv'],
              'environment_sha256': hashlib.sha256(canonical_bytes(command['environment'])).hexdigest(),
              'timeout_seconds': command['timeout_seconds'], 'exit_code': 127,
              'timed_out': False, 'output_truncated': False, 'output_bytes': 0,
              'output_sha256': sha256(b''), 'output': '', 'duration_ns': 0}
    if timeout <= 0:
        result.update(exit_code=124, timed_out=True)
        return result
    environment = {'PATH': command['environment'].get('PATH', os.defpath), 'LANG': 'C', 'LC_ALL': 'C'}
    environment.update(command['environment'])
    output = bytearray()
    total_output = 0
    output_lock = threading.Lock()
    process = None
    started = time.monotonic_ns()
    try:
        process = subprocess.Popen(command['argv'], cwd=root, env=environment, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, shell=False,
                                   close_fds=True)
    except OSError as exc:
        result['output'] = f'Could not start command: {type(exc).__name__}'
        result['output_bytes'] = len(result['output'].encode('utf-8'))
        result['output_sha256'] = sha256(result['output'].encode('utf-8'))
        result['duration_ns'] = time.monotonic_ns() - started
        return result

    def drain_output():
        nonlocal total_output
        while True:
            chunk = process.stdout.read(8192)
            if not chunk:
                return
            with output_lock:
                total_output += len(chunk)
                available = MAX_OUTPUT_BYTES - len(output)
                if available > 0:
                    output.extend(chunk[:available])

    reader = threading.Thread(target=drain_output, daemon=True)
    reader.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.terminate()
        try:
            process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    finally:
        reader.join(timeout=1)
        if reader.is_alive():
            process.stdout.close()
            reader.join(timeout=0.25)
        if not process.stdout.closed:
            process.stdout.close()
    with output_lock:
        captured = bytes(output)
        byte_count = total_output
    result.update(exit_code=124 if timed_out else process.returncode,
                  timed_out=timed_out, output_truncated=byte_count > len(captured),
                  output_bytes=byte_count, output_sha256=sha256(captured),
                  output=captured.decode('utf-8', errors='replace'),
                  duration_ns=time.monotonic_ns() - started)
    return result


def _private_report_path(root):
    state = root / '.state'
    report_dir = state / 'workflow-v2-repository-check'
    for path in (state, report_dir):
        if path.is_symlink():
            raise WorkflowError('Repository check report directory cannot use symlinks')
        path.mkdir(mode=0o700, exist_ok=True)
        if root not in path.resolve().parents:
            raise WorkflowError('Repository check report directory escapes the repository')
        path.chmod(0o700)
    return report_dir / f'{time.time_ns()}-{secrets.token_hex(8)}.json'


def run_repository_check(repository_root, manifest_path):
    """Run the declared lint and typecheck commands without a shell."""
    root = Path(repository_root).resolve(strict=True)
    if not root.is_dir():
        raise WorkflowError('Repository check root must be a directory')
    manifest, manifest_sha = _load_manifest(root, manifest_path)
    paths = manifest['paths']
    fingerprint_before = _native_source_fingerprint(root, paths)
    started_ns = time.monotonic_ns()
    deadline = time.monotonic() + sum(command['timeout_seconds'] for command in manifest['commands'])
    results = [_run_command(root, command, deadline) for command in manifest['commands']]
    fingerprint_after = _native_source_fingerprint(root, paths)
    passed = (fingerprint_before == fingerprint_after and all(
        row['exit_code'] == 0 and not row['timed_out'] and not row['output_truncated']
        for row in results))
    report = {'schema': REPORT_SCHEMA, 'version': 1, 'manifest_sha256': manifest_sha,
              'paths': paths, 'source_fingerprint_before': fingerprint_before,
              'source_fingerprint_after': fingerprint_after, 'commands': results,
              'passed': passed, 'duration_ns': time.monotonic_ns() - started_ns}
    report_bytes = canonical_bytes(report)
    path = _private_report_path(root)
    with path.open('xb') as report_file:
        report_file.write(report_bytes)
    path.chmod(0o600)
    receipt = {'native_exit_code': next(
        (row['exit_code'] for row in results if row['exit_code'] != 0), 0),
        'report_path': path.relative_to(root).as_posix(), 'report_sha256': sha256(report_bytes),
        'source_fingerprint_before': fingerprint_before,
        'source_fingerprint_after': fingerprint_after}
    return {'receipt': receipt, 'passed': passed}
