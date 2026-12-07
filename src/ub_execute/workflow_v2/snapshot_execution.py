"""Execute checks against frozen Git-object snapshots.

This module provides local process supervision. It does not fence other same-user
processes or downstream external effects.
"""
import json
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

from .candidate_snapshot import inspect_candidate, _git
from .contracts import WorkflowError, digest_json, sha256

_SCHEMA = 'workflow-v2-candidate-snapshot'
_MAX_FILE_BYTES = 64 * 1024 * 1024
_MAX_TOTAL_BYTES = 512 * 1024 * 1024
_MAX_LOG_BYTES = 4 * 1024 * 1024
_HEX40 = re.compile(r'^[0-9a-f]{40}$')
_SANDBOX_PROFILE = '(version 1) (deny default) (allow process*) (allow file-read*)'


def _seatbelt_path(path):
    value = str(path)
    if any(char in value for char in ('\n', '\r', '\x00')):
        raise WorkflowError('Sandbox path contains a control character.')
    return value.replace('\\', '\\\\').replace('"', '\\"')
_GIT_BATCH_TIMEOUT_SECONDS = 120


class _BatchReader:
    def __init__(self, stream, deadline, cancellation_event):
        self.stream = stream
        self.deadline = deadline
        self.cancellation_event = cancellation_event
        self.selector = selectors.DefaultSelector()
        self.selector.register(stream, selectors.EVENT_READ)
        self.buffer = bytearray()

    def close(self):
        self.selector.close()

    def _more(self, limit):
        while True:
            if self.cancellation_event is not None and self.cancellation_event.is_set():
                raise WorkflowError('Candidate Git batch was cancelled.')
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise WorkflowError('Candidate Git batch timed out.')
            if not self.selector.select(min(remaining, 0.1)):
                continue
            chunk = os.read(self.stream.fileno(), limit)
            if not chunk:
                return False
            self.buffer.extend(chunk)
            return True

    def read_exact(self, count):
        result = bytearray()
        while len(result) < count:
            if self.buffer:
                take = min(count - len(result), len(self.buffer))
                result.extend(self.buffer[:take])
                del self.buffer[:take]
            elif not self._more(min(65536, count - len(result))):
                raise WorkflowError('Candidate Git batch ended before a blob was complete.')
        return bytes(result)

    def read_line(self, max_bytes=256):
        while True:
            newline = self.buffer.find(b'\n')
            if newline >= 0:
                if newline > max_bytes:
                    raise WorkflowError('Candidate Git batch header exceeds the limit.')
                line = bytes(self.buffer[:newline])
                del self.buffer[:newline + 1]
                return line
            if len(self.buffer) > max_bytes:
                raise WorkflowError('Candidate Git batch header exceeds the limit.')
            if not self._more(min(4096, max_bytes + 1 - len(self.buffer))):
                raise WorkflowError('Candidate Git batch ended before its header.')

    def require_eof(self):
        if self.buffer:
            raise WorkflowError('Candidate Git batch returned extra data.')
        while self._more(1):
            raise WorkflowError('Candidate Git batch returned extra data.')


def _iter_git_batch(repository_root, entries, cancellation_event=None):
    environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    environment['GIT_NO_REPLACE_OBJECTS'] = '1'
    process = None
    writer = None
    reader = None
    write_errors = []
    deadline = time.monotonic() + _GIT_BATCH_TIMEOUT_SECONDS
    try:
        process = subprocess.Popen(['git', '--no-replace-objects', '-C', str(repository_root), 'cat-file', '--batch'],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   env=environment, start_new_session=True)
        reader = _BatchReader(process.stdout, deadline, cancellation_event)

        def write_requests():
            try:
                process.stdin.write(b''.join(entry['object_id'].encode('ascii') + b'\n' for entry in entries))
                process.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                write_errors.append(exc)
            finally:
                try:
                    process.stdin.close()
                except OSError:
                    pass

        writer = threading.Thread(target=write_requests, name='git-cat-file-batch-writer', daemon=True)
        writer.start()
        for expected in entries:
            header = reader.read_line()
            match = re.fullmatch(rb'([0-9a-f]{40}) blob ([0-9]+)', header)
            if match is None or match.group(1).decode('ascii') != expected['object_id']:
                raise WorkflowError('Candidate Git batch returned an invalid object header.')
            size = int(match.group(2))
            if size > _MAX_FILE_BYTES:
                raise WorkflowError('Candidate file exceeds the size limit.')
            data = reader.read_exact(size)
            if reader.read_exact(1) != b'\n':
                raise WorkflowError('Candidate Git batch blob terminator is invalid.')
            object_id = hashlib.sha1(b'blob ' + str(size).encode('ascii') + b'\0' + data).hexdigest()
            if object_id != expected['object_id']:
                raise WorkflowError('Candidate Git batch blob content does not match its object ID.')
            yield data
        reader.require_eof()
        writer.join(timeout=max(0.001, deadline - time.monotonic()))
        if writer.is_alive() or write_errors:
            raise WorkflowError('Candidate Git batch input did not finish cleanly.')
        if process.wait(timeout=max(0.001, deadline - time.monotonic())) != 0:
            raise WorkflowError('Candidate Git batch failed.')
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkflowError('Candidate Git batch failed.') from exc
    finally:
        if reader is not None:
            reader.close()
        if process is not None:
            if process.poll() is None:
                process.kill()
                process.wait()
            if process.stdin is not None and not process.stdin.closed:
                process.stdin.close()
            if process.stdout is not None:
                process.stdout.close()
        if writer is not None and writer.is_alive():
            writer.join(timeout=0.2)


def _persist_json(path, value):
    """Atomically replace a private JSON record and sync its directory."""
    payload = (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')
    fd, temporary = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _safe_rel(value, label):
    if not isinstance(value, str) or not value or '\x00' in value:
        raise WorkflowError(f'{label} must be a relative path.')
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ('', '.', '..') for part in value.split('/')):
        raise WorkflowError(f'{label} is unsafe.')
    return path


def _write_blob(root, entry, data):
    rel = _safe_rel(entry['path'], 'Candidate path')
    if len(data) > _MAX_FILE_BYTES:
        raise WorkflowError('Candidate file exceeds the size limit.')
    target = root.joinpath(*rel.parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    # Each path component is created under a fresh private root. Reject any
    # pre-existing link in case the caller supplied a non-empty destination.
    current = root
    for part in rel.parts[:-1]:
        current = current / part
        if current.is_symlink() or not current.is_dir():
            raise WorkflowError('Snapshot path contains a link or special entry.')
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(target, flags, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(data)
        os.chmod(target, 0o555 if entry['mode'] == '100755' else 0o444)
    finally:
        os.close(fd)


def _dependency_identity(root, files):
    if not root.is_dir():
        raise WorkflowError('Dependency root must be a directory.')
    entries = []
    for item in files:
        rel = _safe_rel(item, 'Dependency file path')
        path = root.joinpath(*rel.parts)
        if path.is_symlink() or not path.is_file():
            raise WorkflowError('Dependency files must be regular files.')
        data = path.read_bytes()
        if len(data) > _MAX_FILE_BYTES:
            raise WorkflowError('Dependency file exceeds the size limit.')
        entries.append({'path': rel.as_posix(), 'size': len(data), 'sha256': sha256(data)})
    entries.sort(key=lambda x: x['path'])
    return {'root': str(root.resolve(strict=True)), 'files': entries,
            'identity_sha256': digest_json({'root': str(root.resolve(strict=True)), 'files': entries})}


def capture_snapshot(repository_root, commit, bindings, verification_root, *, record_bindings=None,
                     record_files=None, dependency_links=None, output_links=None, cancellation_event=None):
    """Export one committed tree to a new private directory and bind its bytes."""
    observation = inspect_candidate(repository_root, commit, bindings)
    base = Path(verification_root)
    if not base.is_absolute() or base.is_symlink():
        raise WorkflowError('Verification root must be an absolute directory.')
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    base = base.resolve(strict=True)
    if base == Path('/') or not base.is_dir():
        raise WorkflowError('Verification root is invalid.')
    workspace = Path(tempfile.mkdtemp(prefix='candidate-', dir=base))
    os.chmod(workspace, 0o700)
    created_outputs = []
    try:
        entries = []
        total = 0
        tree_entries = observation['entries'] if 'entries' in observation else _tree_entries(repository_root, commit)
        for entry, data in zip(tree_entries, _iter_git_batch(repository_root, tree_entries, cancellation_event)):
            total += len(data)
            if total > _MAX_TOTAL_BYTES:
                raise WorkflowError('Candidate snapshot exceeds the total size limit.')
            _write_blob(workspace, entry, data)
            entries.append({**entry, 'size': len(data), 'sha256': sha256(data)})
        record_manifest = []
        for rel_value, data in (record_files or {}).items():
            rel = _safe_rel(rel_value, 'Snapshot record path')
            if not isinstance(data, bytes):
                raise WorkflowError('Snapshot record content must be bytes.')
            target = workspace.joinpath(*rel.parts)
            if target.exists() or target.is_symlink():
                raise WorkflowError('Snapshot record path overlaps candidate source.')
            target.parent.mkdir(parents=True, exist_ok=True)
            record_entry = {'path': rel.as_posix(), 'size': len(data), 'sha256': sha256(data)}
            _write_blob(workspace, {'path': rel.as_posix(), 'mode': '100644'}, data)
            target.chmod(0o400)
            record_manifest.append(record_entry)
        link_manifest = []
        for rel_value, dependency_value in (dependency_links or {}).items():
            rel = _safe_rel(rel_value, 'Dependency link path')
            target_link = workspace.joinpath(*rel.parts)
            if target_link.exists() or target_link.is_symlink():
                raise WorkflowError('Dependency link path overlaps candidate source.')
            if not isinstance(dependency_value, dict) or set(dependency_value) != {'root', 'files'}:
                raise WorkflowError('Dependency link needs a root and an explicit file list.')
            dependency = Path(dependency_value['root'])
            if not dependency.is_absolute() or dependency.is_symlink():
                raise WorkflowError('Dependency link target must be an absolute directory.')
            dependency = dependency.resolve(strict=True)
            identity = _dependency_identity(dependency, dependency_value['files'])
            target_link.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(dependency, target_link)
            link_manifest.append({'path': rel.as_posix(), 'target': str(dependency),
                                  'files': identity['files'], 'identity_sha256': identity['identity_sha256']})
        output_manifest = []
        source_paths = [entry['path'] for entry in entries] + [entry['path'] for entry in record_manifest]
        dependency_paths = [entry['path'] for entry in link_manifest]
        for rel_value, output_value in (output_links or {}).items():
            rel = _safe_rel(rel_value, 'Snapshot output link path').as_posix()
            conflicts = source_paths + dependency_paths
            if any(path == rel or path.startswith(rel + '/') or rel.startswith(path + '/') for path in conflicts):
                raise WorkflowError('Snapshot output link overlaps a source or dependency path.')
            target_link = workspace / rel
            if target_link.exists() or target_link.is_symlink():
                raise WorkflowError('Snapshot output link overlaps candidate source.')
            output_dir = Path(output_value)
            if not output_dir.is_absolute() or output_dir.exists() or output_dir.is_symlink():
                raise WorkflowError('Snapshot output target must be a new absolute directory.')
            parent = output_dir.parent.resolve(strict=True)
            output_dir = parent / output_dir.name
            if output_dir == Path('/') or output_dir in workspace.parents or workspace in output_dir.parents:
                raise WorkflowError('Snapshot output target overlaps the candidate workspace.')
            output_dir.mkdir(mode=0o700)
            created_outputs.append(output_dir)
            target_link.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(output_dir, target_link)
            output_manifest.append({'path': rel, 'target': str(output_dir)})
        source_identity = {'commit': observation['commit'], 'tree': observation['tree'],
                           'entries': entries, 'bindings': observation['bindings']}
        manifest = {'schema': _SCHEMA, 'version': 1, 'source': source_identity,
                    'source_sha256': digest_json(source_identity), 'workspace': str(workspace),
                    'record_bindings': record_bindings or {}, 'record_files': sorted(record_manifest, key=lambda x: x['path']),
                    'dependency_links': sorted(link_manifest, key=lambda x: x['path']),
                    'output_links': sorted(output_manifest, key=lambda x: x['path']),
                    'created_ns': time.time_ns()}
        manifest['manifest_sha256'] = digest_json(manifest)
        manifest_path = workspace / '.candidate-snapshot.json'
        manifest_path.write_text(json.dumps(manifest, sort_keys=True, separators=(',', ':')) + '\n')
        manifest_path.chmod(0o444)
        return manifest
    except BaseException:
        shutil.rmtree(workspace, ignore_errors=True)
        for output_dir in created_outputs:
            shutil.rmtree(output_dir, ignore_errors=True)
        raise


def _tree_entries(repository_root, commit):
    # Reuse the parser and validation in inspect_candidate. This internal helper
    # extracts the same ls-tree rows without trusting the live worktree.
    raw = _git(repository_root, 'ls-tree', '-rz', '--full-tree', commit)
    entries = []
    for row in raw.split(b'\0'):
        if not row:
            continue
        header, name = row.split(b'\t', 1)
        mode, kind, object_id = header.decode('ascii').split(' ')
        if kind != 'blob' or mode not in ('100644', '100755'):
            raise WorkflowError('Candidate contains an unsupported entry.')
        entries.append({'path': name.decode('utf-8'), 'mode': mode, 'object_id': object_id})
    return sorted(entries, key=lambda item: item['path'])


def validate_snapshot(snapshot, verification_root):
    """Check manifest integrity and every frozen file before accepting evidence."""
    try:
        if not isinstance(snapshot, dict) or snapshot.get('schema') != _SCHEMA:
            return False
        work = Path(snapshot['workspace'])
        base = Path(verification_root).resolve(strict=True)
        if not work.is_absolute() or work.is_symlink() or work.resolve(strict=True).parent != base:
            return False
        manifest_path = work / '.candidate-snapshot.json'
        stored = json.loads(manifest_path.read_text())
        if stored != snapshot:
            return False
        copy = dict(snapshot)
        expected = copy.pop('manifest_sha256')
        if digest_json(copy) != expected:
            return False
        source = snapshot['source']
        if digest_json({k: source[k] for k in ('commit', 'tree', 'entries', 'bindings')}) != snapshot['source_sha256']:
            return False
        expected_files = {entry['path']: entry for entry in source['entries']}
        expected_files.update({entry['path']: entry for entry in snapshot['record_files']})
        expected_links = {entry['path']: entry for entry in snapshot['dependency_links']}
        expected_outputs = {entry['path']: entry for entry in snapshot['output_links']}
        actual = set()
        for path in work.rglob('*'):
            if path == manifest_path:
                continue
            if path.is_symlink():
                rel = path.relative_to(work).as_posix()
                entry = expected_links.get(rel)
                output = expected_outputs.get(rel)
                if entry is not None:
                    if str(path.resolve(strict=True)) != entry['target']:
                        return False
                    identity = _dependency_identity(Path(entry['target']), [x['path'] for x in entry['files']])
                    if identity['files'] != entry['files'] or identity['identity_sha256'] != entry['identity_sha256']:
                        return False
                elif output is not None:
                    if str(path.resolve(strict=True)) != output['target'] or not path.resolve(strict=True).is_dir():
                        return False
                else:
                    return False
                actual.add(rel)
                continue
            if path.is_file():
                rel = path.relative_to(work).as_posix()
                actual.add(rel)
                item = expected_files.get(rel)
                if item is None:
                    return False
                data = path.read_bytes()
                if len(data) != item['size'] or sha256(data) != item['sha256']:
                    return False
        return actual == set(expected_files) | set(expected_links) | set(expected_outputs)
    except (OSError, ValueError, KeyError, TypeError, WorkflowError):
        return False


def _normalize_execution_paths(snapshot, cwd, writable_paths, read_paths):
    if (not isinstance(writable_paths, (list, tuple)) or not isinstance(read_paths, (list, tuple)) or
            any(not isinstance(item, (str, os.PathLike)) or not os.fspath(item) for item in (*writable_paths, *read_paths))):
        raise WorkflowError('Command read and writable paths must be nonempty path lists.')
    work = Path(snapshot['workspace']).resolve(strict=True)
    run_cwd = Path(cwd).resolve(strict=True)
    if run_cwd != work and work not in run_cwd.parents:
        raise WorkflowError('Command working directory escapes the snapshot.')
    output_targets = {Path(entry['target']).resolve(strict=True) for entry in snapshot['output_links']}
    readable = []
    for item in read_paths:
        path = Path(item)
        if not path.is_absolute():
            path = run_cwd / path
        path = path.resolve(strict=True)
        if path.is_symlink() or not path.exists():
            raise WorkflowError('Read-only dependency path is invalid.')
        readable.append(path)
    writable = []
    for item in writable_paths:
        path = Path(item)
        if not path.is_absolute():
            path = run_cwd / path
        path = path.resolve()
        if path == work or work in path.parents or path in work.parents:
            raise WorkflowError('Writable paths must be outside the candidate source.')
        if path == Path('/'):
            raise WorkflowError('Filesystem root cannot be a writable path.')
        if path not in output_targets:
            raise WorkflowError('Writable paths must name an exact declared output target.')
        if not path.exists():
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not path.is_dir():
            raise WorkflowError('Writable paths must be directories.')
        writable.append(path)
    return sorted(set(writable), key=str), sorted(set(readable), key=str)


def _sandbox_profile(writable_paths):
    clauses = [_SANDBOX_PROFILE]
    clauses.extend(f'(allow file-write* (subpath "{_seatbelt_path(path)}"))' for path in writable_paths)
    return ' '.join(clauses)


def _sandbox_command(snapshot, argv, cwd, writable_paths, read_paths, require_sandbox):
    if type(require_sandbox) is not bool:
        raise WorkflowError('Sandbox enforcement flag must be boolean.')
    sandbox = Path('/usr/bin/sandbox-exec')
    work = Path(snapshot['workspace']).resolve(strict=True)
    writable, readable = _normalize_execution_paths(snapshot, cwd, writable_paths, read_paths)
    if not require_sandbox:
        return list(argv), None
    if not sandbox.is_file() or not os.access(sandbox, os.X_OK):
        raise WorkflowError('Required macOS sandbox-exec is unavailable.')
    profile = _sandbox_profile(writable)
    probe = subprocess.run([str(sandbox), '-p', profile,
                            '/usr/bin/true'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if probe.returncode != 0:
        raise WorkflowError('Required macOS sandbox-exec cannot enforce a profile.')
    # Read access is broad. Writes remain limited to declared subpaths.
    return [str(sandbox), '-p', profile, *argv], work


_SUPERVISOR_SOURCE = (
    'import json, os, sys; fd=int(sys.argv[1]); target=json.loads(sys.argv[2]); '
    'token=os.read(fd,1); os.close(fd); '
    'os._exit(125) if token != b"G" else os.execvpe(target[0],target,os.environ)'
)


def _stop_process_group(group_id, process=None):
    """Send TERM, then KILL, to the registered group."""
    try:
        os.killpg(group_id, 0)
    except ProcessLookupError:
        return
    try:
        os.killpg(group_id, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        # Send KILL before reaping the leader. This also stops child processes
        # that keep the group's output pipe open after the leader exits.
        os.killpg(group_id, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _process_group_stopped(group_id, timeout_seconds=1.0):
    """Check that the registered process group no longer exists."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            os.killpg(group_id, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        time.sleep(0.02)
    return False


def run_command(snapshot, argv, *, cwd='.', writable_paths=(), timeout_seconds=300,
                cancellation_event=None, state_dir=None, require_sandbox=True, read_paths=(), env=None):
    """Run an argv in a process group and save a launch record before waiting."""
    if not isinstance(argv, (list, tuple)) or not argv or any(not isinstance(x, str) or not x for x in argv):
        raise WorkflowError('Command must be a non-empty argv list.')
    if type(timeout_seconds) is not int or timeout_seconds <= 0 or timeout_seconds > 300:
        raise WorkflowError('Command timeout is outside the allowed range.')
    if type(require_sandbox) is not bool:
        raise WorkflowError('Sandbox enforcement flag must be boolean.')
    base = Path(state_dir) if state_dir else Path(snapshot['workspace']).parent / (Path(snapshot['workspace']).name + '-execution')
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not base.is_absolute() or base.is_symlink():
        raise WorkflowError('Execution state directory must be an absolute private directory.')
    base = base.resolve(strict=True)
    if stat.S_IMODE(base.stat().st_mode) & 0o077:
        raise WorkflowError('Execution state directory permissions are too broad.')
    if not validate_snapshot(snapshot, Path(snapshot['workspace']).parent):
        raise WorkflowError('Candidate snapshot failed validation.')
    work = Path(snapshot['workspace']).resolve(strict=True)
    run_cwd = work if cwd == '.' else (work / _safe_rel(cwd, 'Command working directory')).resolve()
    if run_cwd != work and work not in run_cwd.parents:
        raise WorkflowError('Command working directory escapes the snapshot.')
    if not run_cwd.is_dir():
        raise WorkflowError('Command working directory does not exist.')
    command, _ = _sandbox_command(snapshot, argv, run_cwd, writable_paths, read_paths, require_sandbox)
    normalized_writable, normalized_read = _normalize_execution_paths(
        snapshot, run_cwd, writable_paths, read_paths)
    sandbox_profile = _sandbox_profile(normalized_writable) if require_sandbox else None
    run_env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LANG': 'C', 'LC_ALL': 'C'} if env is None else env
    if not isinstance(run_env, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in run_env.items()):
        raise WorkflowError('Command environment must be an explicit string map.')
    launch_id = secrets.token_hex(16)
    record_path = base / f'{launch_id}.json'
    receipt_path = base / f'{launch_id}.receipt.json'
    log_path = base / f'{launch_id}.log'
    argv_digest = digest_json(list(argv))
    record = {'schema': 'workflow-v2-command-launch', 'launch_id': launch_id,
              'snapshot_sha256': snapshot['manifest_sha256'], 'argv': list(argv), 'argv_sha256': argv_digest,
              'cwd': str(run_cwd), 'pid': None, 'log_path': str(log_path),
              'environment_sha256': digest_json(run_env),
              'read_paths': [str(path) for path in normalized_read],
              'writable_paths': [str(path) for path in normalized_writable],
              'sandbox_enforced': require_sandbox,
              'sandbox_profile_sha256': sha256(sandbox_profile.encode()) if sandbox_profile else None,
              'started_ns': time.time_ns(), 'state': 'starting'}
    _persist_json(record_path, record)
    proc = None
    output = bytearray()
    total_output = 0
    timed_out = cancelled = False
    release_fd = None
    try:
        read_fd, release_fd = os.pipe()
        supervisor_argv = [sys.executable, '-c', _SUPERVISOR_SOURCE,
                           str(read_fd), json.dumps(command, separators=(',', ':'))]
        proc = subprocess.Popen(supervisor_argv, cwd=run_cwd, env=run_env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                                pass_fds=(read_fd,))
        os.close(read_fd)
        record.update(pid=proc.pid, pgid=proc.pid, state='running')
        _persist_json(record_path, record)
        os.write(release_fd, b'G')
        os.close(release_fd)
        release_fd = None
        deadline = time.monotonic() + timeout_seconds
        with open(log_path, 'wb') as log:
            os.chmod(log_path, 0o600)
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                eof = False
                while proc.poll() is None or not eof:
                    if cancellation_event is not None and cancellation_event.is_set():
                        cancelled = True
                        break
                    if time.monotonic() >= deadline:
                        timed_out = True
                        break
                    for key, _ in selector.select(0.05):
                        chunk = os.read(key.fileobj.fileno(), 65536)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            eof = True
                            continue
                        total_output += len(chunk)
                        room = _MAX_LOG_BYTES - len(output)
                        if room > 0:
                            saved = chunk[:room]
                            output.extend(saved)
                            log.write(saved)
                log.flush()
                os.fsync(log.fileno())
        _stop_process_group(proc.pid, proc)
        proc.wait(timeout=2)
        proc.stdout.close()
        group_stopped = _process_group_stopped(proc.pid)
        snapshot_valid = validate_snapshot(snapshot, Path(snapshot['workspace']).parent)
        output_digest = sha256(bytes(output))
        record.update(state='reaped' if group_stopped else 'uncertain',
                      process_group_stopped=group_stopped, exit_code=proc.returncode, ended_ns=time.time_ns(),
                      timed_out=timed_out, cancelled=cancelled, snapshot_valid=snapshot_valid,
                      output_sha256=output_digest, output_bytes=len(output), output_total_bytes=total_output)
        _persist_json(record_path, record)
        receipt = {'schema': 'workflow-v2-command-receipt', 'launch_id': launch_id,
                   'snapshot_sha256': snapshot['manifest_sha256'], 'argv_sha256': argv_digest,
                   'environment_sha256': record['environment_sha256'],
                   'read_paths': record['read_paths'], 'writable_paths': record['writable_paths'],
                   'sandbox_enforced': record['sandbox_enforced'],
                   'sandbox_profile_sha256': record['sandbox_profile_sha256'],
                   'exit_code': proc.returncode, 'timed_out': timed_out, 'cancelled': cancelled,
                   'snapshot_valid': snapshot_valid, 'process_group_stopped': group_stopped,
                   'output_sha256': output_digest,
                   'output_bytes': len(output), 'output_total_bytes': total_output,
                   'log_path': str(log_path), 'launch_record': str(record_path),
                   'receipt_record': str(receipt_path),
                   'reaped': proc.poll() is not None}
        receipt['receipt_sha256'] = digest_json(receipt)
        _persist_json(receipt_path, receipt)
        return receipt
    except BaseException:
        if release_fd is not None:
            try:
                os.close(release_fd)
            except OSError:
                pass
        if proc is not None:
            try:
                _stop_process_group(proc.pid, proc)
                proc.wait(timeout=2)
                if proc.stdout is not None:
                    proc.stdout.close()
                record.update(state='reaped_after_error', exit_code=proc.returncode, ended_ns=time.time_ns())
            except (OSError, subprocess.SubprocessError):
                record.update(state='uncertain', ended_ns=time.time_ns())
            _persist_json(record_path, record)
        raise

def validate_receipt(snapshot, receipt):
    try:
        if set(receipt) != {'schema', 'launch_id', 'snapshot_sha256', 'argv_sha256', 'exit_code',
                            'environment_sha256', 'read_paths', 'writable_paths',
                            'sandbox_enforced', 'sandbox_profile_sha256',
                            'timed_out', 'cancelled', 'snapshot_valid', 'process_group_stopped',
                            'output_sha256', 'output_bytes',
                            'output_total_bytes', 'log_path', 'launch_record', 'receipt_record',
                            'reaped', 'receipt_sha256'}:
            return False
        if receipt.get('schema') != 'workflow-v2-command-receipt':
            return False
        copy = dict(receipt)
        digest = copy.pop('receipt_sha256')
        if digest_json(copy) != digest or receipt['snapshot_sha256'] != snapshot['manifest_sha256']:
            return False
        record = json.loads(Path(receipt['launch_record']).read_text())
        persisted_receipt = json.loads(Path(receipt['receipt_record']).read_text())
        if persisted_receipt != receipt:
            return False
        log_data = Path(receipt['log_path']).read_bytes()
        snapshot_valid = validate_snapshot(snapshot, Path(snapshot['workspace']).parent)
        record_fields = {'schema', 'launch_id', 'snapshot_sha256', 'argv', 'argv_sha256', 'cwd', 'pid',
                         'pgid', 'log_path', 'environment_sha256', 'read_paths', 'writable_paths',
                         'sandbox_enforced', 'sandbox_profile_sha256',
                         'process_group_stopped',
                         'started_ns', 'state', 'exit_code', 'ended_ns', 'timed_out', 'cancelled',
                         'snapshot_valid', 'output_sha256', 'output_bytes', 'output_total_bytes'}
        if set(record) != record_fields or record.get('schema') != 'workflow-v2-command-launch':
            return False
        normalized_writable, normalized_read = _normalize_execution_paths(
            snapshot, Path(record['cwd']), record['writable_paths'], record['read_paths'])
        expected_profile = (_sandbox_profile(normalized_writable) if record['sandbox_enforced'] else None)
        return (record.get('launch_id') == receipt['launch_id'] and
                record.get('snapshot_sha256') == receipt['snapshot_sha256'] and
                record.get('argv_sha256') == receipt['argv_sha256'] == digest_json(record['argv']) and
                record.get('environment_sha256') == receipt['environment_sha256'] and
                record.get('read_paths') == receipt['read_paths'] and
                record.get('writable_paths') == receipt['writable_paths'] and
                record['writable_paths'] == [str(path) for path in normalized_writable] and
                record['read_paths'] == [str(path) for path in normalized_read] and
                type(receipt['sandbox_enforced']) is bool and
                record.get('sandbox_enforced') is receipt['sandbox_enforced'] and
                record.get('sandbox_profile_sha256') == receipt['sandbox_profile_sha256'] and
                receipt['sandbox_profile_sha256'] == (sha256(expected_profile.encode()) if expected_profile else None) and
                record.get('state') == 'reaped' and record.get('exit_code') == receipt['exit_code'] and
                record.get('timed_out') is receipt['timed_out'] and record.get('cancelled') is receipt['cancelled'] and
                record.get('process_group_stopped') is receipt['process_group_stopped'] is True and
                record.get('output_sha256') == receipt['output_sha256'] == sha256(log_data) and
                record.get('output_bytes') == receipt['output_bytes'] == len(log_data) and
                record.get('output_total_bytes') == receipt['output_total_bytes'] and
                record.get('log_path') == receipt['log_path'] and
                record.get('snapshot_valid') is receipt['snapshot_valid'] is snapshot_valid is True and
                receipt['reaped'] is True)
    except (OSError, ValueError, TypeError, KeyError):
        return False


def run_check(snapshot, check_id, check_manifest, *, timeout_seconds=300, writable_paths=(), read_paths=(), require_sandbox=True):
    """Run one exact manifest argv. Reject any manifest change during the run."""
    if not isinstance(check_manifest, dict) or check_manifest.get('schema') != 'workflow-v2-check-manifest':
        raise WorkflowError('Check manifest is invalid.')
    if set(check_manifest) != {'schema', 'bindings', 'checks'} or not isinstance(check_manifest.get('checks'), list):
        raise WorkflowError('Check manifest fields are invalid.')
    before = digest_json(check_manifest)
    check = next((x for x in check_manifest.get('checks', []) if isinstance(x, dict) and x.get('id') == check_id), None)
    if (check is None or not isinstance(check.get('argv'), list) or
            check_manifest.get('bindings') != snapshot['source']['bindings']):
        raise WorkflowError('Check id is not in the manifest.')
    allowed_check_fields = {'id', 'argv', 'cwd', 'environment', 'timeout_seconds', 'writable_paths', 'read_paths'}
    if set(check) - allowed_check_fields:
        raise WorkflowError('Check manifest fields are invalid.')
    limit = check.get('timeout_seconds', 300)
    if type(limit) is not int or limit <= 0 or limit > 300:
        raise WorkflowError('Check timeout is outside the allowed range.')
    declared_writable = check.get('writable_paths', [])
    declared_read = check.get('read_paths', [])
    if (not isinstance(declared_writable, list) or not isinstance(declared_read, list) or
            declared_writable != [os.fspath(x) for x in writable_paths] or
            declared_read != [os.fspath(x) for x in read_paths]):
        raise WorkflowError('Check paths do not match the manifest.')
    receipt = run_command(snapshot, check['argv'], cwd=check.get('cwd', '.'), writable_paths=writable_paths,
                          timeout_seconds=min(timeout_seconds, limit), require_sandbox=require_sandbox,
                          read_paths=read_paths, env=check.get('environment', {}))
    after = digest_json(check_manifest)
    if before != after:
        raise WorkflowError('Check manifest changed during execution.')
    return {'check_id': check_id, 'manifest_sha256': before, 'receipt': receipt,
            'passed': receipt['exit_code'] == 0 and not receipt['timed_out'] and not receipt['cancelled']
                      and receipt['snapshot_valid'] and validate_receipt(snapshot, receipt)}


def compare_and_swap_ref(repository_root, ref, expected_old, new_commit):
    """Update one Git ref only when its current value equals expected_old."""
    if not isinstance(ref, str) or not ref.startswith('refs/') or ref.startswith('refs/heads/../'):
        raise WorkflowError('Git ref name is invalid.')
    if (not isinstance(expected_old, str) or not _HEX40.fullmatch(expected_old) or
            not isinstance(new_commit, str) or not _HEX40.fullmatch(new_commit)):
        raise WorkflowError('Git object IDs must be full SHA-1 values.')
    valid_ref = subprocess.run(['git', '-C', str(repository_root), 'check-ref-format', ref],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if valid_ref.returncode != 0:
        raise WorkflowError('Git ref name is invalid.')
    valid_commit = subprocess.run(['git', '--no-replace-objects', '-C', str(repository_root),
                                   'cat-file', '-e', new_commit + '^{commit}'],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if valid_commit.returncode != 0:
        raise WorkflowError('New Git ref target is not a commit.')
    result = subprocess.run(['git', '--no-replace-objects', '-C', str(repository_root), 'update-ref', ref,
                             new_commit, expected_old], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if result.returncode != 0:
        raise WorkflowError('Git ref compare-and-swap failed.')
    return {'ref': ref, 'old': expected_old, 'new': new_commit, 'updated': True}


def rebind_snapshot_record(old_record, new_root, reviewed_contract):
    """Create a new-root verification wrapper without changing saved child inputs."""
    if not isinstance(reviewed_contract, dict) or reviewed_contract.get('reviewed') is not True:
        raise WorkflowError('A reviewed root rebind contract is required.')
    if (reviewed_contract.get('old_root') != old_record.get('repository_root') or
            reviewed_contract.get('new_root') != str(Path(new_root).resolve()) or
            reviewed_contract.get('prior_record_sha256') != digest_json(old_record) or
            not isinstance(reviewed_contract.get('review_artifact'), dict) or
            reviewed_contract['review_artifact'].get('decision') != 'approve' or
            reviewed_contract['review_artifact'].get('prior_record_sha256') != digest_json(old_record) or
            reviewed_contract['review_artifact'].get('old_root') != old_record.get('repository_root') or
            reviewed_contract['review_artifact'].get('new_root') != str(Path(new_root).resolve()) or
            reviewed_contract.get('review_artifact_sha256') != digest_json(reviewed_contract['review_artifact'])):
        raise WorkflowError('Root rebind contract does not match this record.')
    return {'schema': 'workflow-v2-reviewed-root-rebind', 'prior_record_sha256': digest_json(old_record),
            'prior_record': old_record, 'new_root': str(Path(new_root).resolve()),
            'contract_sha256': digest_json(reviewed_contract), 'created_ns': time.time_ns()}
