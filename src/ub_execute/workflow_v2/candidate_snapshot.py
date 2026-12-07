"""Inspect committed Git candidates without authorizing dispatch or integration.

Git objects preserve exact committed bytes. This primitive does not fence live
workspaces, attest a review, or authorize any external action.
"""
import hashlib
import os
import re
import selectors
import subprocess
import time
from pathlib import Path

from .contracts import WorkflowError, digest_json

_HEX = re.compile(r'^[0-9a-f]{40}$')
_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_MAX_GIT_OUTPUT = 16 * 1024 * 1024
_MAX_TREE_ENTRIES = 200000


def _git(root, *args):
    environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    environment['GIT_NO_REPLACE_OBJECTS'] = '1'
    process = None
    try:
        process = subprocess.Popen(['git', '--no-replace-objects', '-C', str(root), *args],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment)
        output = bytearray()
        deadline = time.monotonic() + 15
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise WorkflowError('Candidate Git inspection timed out.')
                chunk = os.read(process.stdout.fileno(), min(65536, _MAX_GIT_OUTPUT + 1 - len(output)))
                if not chunk:
                    selector.unregister(process.stdout)
                    break
                output.extend(chunk)
                if len(output) > _MAX_GIT_OUTPUT:
                    raise WorkflowError('Candidate Git output exceeds the limit.')
        if process.wait(timeout=max(0.001, deadline - time.monotonic())):
            raise WorkflowError('Candidate Git inspection failed.')
        return bytes(output)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkflowError('Candidate Git inspection failed.') from exc
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
                process.wait()
            if process.stdout is not None:
                process.stdout.close()


def inspect_candidate(repository_root, commit, bindings):
    """Bind an exact commit tree and explicit authority and evidence digests.

    The report is an observation of Git objects, not verified approval or checks.
    A host must still enforce isolation and validate each supplied binding.
    """
    if not isinstance(repository_root, str) or not repository_root or '\x00' in repository_root:
        raise WorkflowError('Repository root must be an absolute directory.')
    root = Path(repository_root)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise WorkflowError('Repository root must be an absolute directory.')
    root = root.resolve()
    if not isinstance(commit, str) or not _HEX.fullmatch(commit):
        raise WorkflowError('Candidate commit must be a full Git object ID.')
    required = {'package_sha256', 'approval_sha256', 'policy_sha256', 'evidence_sha256'}
    if not isinstance(bindings, dict) or set(bindings) != required or any(
            not isinstance(value, str) or not _SHA256.fullmatch(value) for value in bindings.values()):
        raise WorkflowError('Candidate bindings must contain four SHA-256 values.')
    try:
        top = Path(os.fsdecode(_git(root, 'rev-parse', '--show-toplevel')).strip()).resolve()
        common_value = os.fsdecode(_git(root, 'rev-parse', '--git-common-dir')).strip()
        common = Path(common_value)
        if not common.is_absolute():
            common = root / common
        common = common.resolve(strict=True)
        if top != root or not common.is_dir():
            raise WorkflowError('Candidate repository identity is invalid.')
        resolved = _git(root, 'rev-parse', '--verify', commit + '^{commit}').decode('ascii').strip()
        tree = _git(root, 'rev-parse', '--verify', commit + '^{tree}').decode('ascii').strip()
    except (UnicodeDecodeError, OSError) as exc:
        raise WorkflowError('Candidate Git identity is invalid.') from exc
    if resolved != commit or not _HEX.fullmatch(tree):
        raise WorkflowError('Candidate Git identity is invalid.')
    raw = _git(root, 'ls-tree', '-rz', '--full-tree', commit)
    entries = []
    for row in raw.split(b'\0'):
        if not row:
            continue
        try:
            header, name = row.split(b'\t', 1)
            mode, kind, object_id = header.decode('ascii').split(' ')
            path = name.decode('utf-8')
        except (ValueError, UnicodeDecodeError) as exc:
            raise WorkflowError('Candidate tree entry is invalid.') from exc
        if mode not in ('100644', '100755') or kind != 'blob' or not _HEX.fullmatch(object_id):
            raise WorkflowError('Candidate contains an unsupported link or special entry.')
        if not path or path.startswith('/') or any(part in ('', '.', '..') for part in path.split('/')):
            raise WorkflowError('Candidate tree path is invalid.')
        entries.append({'path': path, 'mode': mode, 'object_id': object_id})
        if len(entries) > _MAX_TREE_ENTRIES:
            raise WorkflowError('Candidate tree entries exceed the limit.')
    if not entries:
        raise WorkflowError('Candidate tree must not be empty.')
    entries.sort(key=lambda item: item['path'])
    candidate = {'schema': 'workflow-v2-git-candidate-observation', 'version': 1,
                 'repository_root': str(root), 'git_common_dir': str(common), 'commit': commit, 'tree': tree,
                 'entries_sha256': hashlib.sha256(raw).hexdigest(), 'entry_count': len(entries),
                 'bindings': dict(bindings)}
    return {**candidate, 'observation_sha256': digest_json(candidate),
            'authority_verified': False, 'checks_verified': False,
            'workspace_fenced': False, 'external_effects_fenced': False}


def verify_candidate(repository_root, observation):
    """Compare a prior observation with Git objects currently available."""
    if not isinstance(observation, dict) or set(observation) != {
        'schema', 'version', 'repository_root', 'git_common_dir', 'commit', 'tree', 'entries_sha256', 'entry_count',
        'bindings', 'observation_sha256', 'authority_verified', 'checks_verified',
        'workspace_fenced', 'external_effects_fenced'}:
        return False
    try:
        return inspect_candidate(repository_root, observation['commit'], observation['bindings']) == observation
    except (WorkflowError, OSError, ValueError, TypeError):
        return False
