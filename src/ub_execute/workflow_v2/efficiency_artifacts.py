"""Private immutable results with bounded, lossless MCP pages."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from .contracts import WorkflowError

MAX_ARTIFACT_BYTES = 16 * 1024 * 1024


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def budget(value):
    if type(value) is not int or not 2048 <= value <= 65536:
        raise WorkflowError('Response budget must be an integer from 2048 to 65536 bytes.')
    return value


def wire_bytes(value):
    text = json.dumps(value, ensure_ascii=False, allow_nan=False)
    result = {'content': [{'type': 'text', 'text': text}], 'structuredContent': value, 'isError': False}
    # Reserve space for the JSON-RPC envelope as well as both result representations.
    return len(json.dumps(result, ensure_ascii=False, allow_nan=False).encode('utf-8')) + 256


def directory(state_dir, create=False):
    if not isinstance(state_dir, str) or not state_dir or not Path(state_dir).is_absolute():
        raise WorkflowError('Provide an absolute private efficiency state directory.')
    path = Path(state_dir)
    if path.resolve() != path or path.is_symlink():
        raise WorkflowError('Efficiency state cannot use symlinks or path aliases.')
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists():
        info = path.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise WorkflowError('Efficiency state must be a private directory owned by the current user.')
    return path


def _artifact_directory(state_dir, create=False):
    root = directory(state_dir, create)
    path = root / 'results'
    if path.is_symlink():
        raise WorkflowError('The result directory cannot be a symlink.')
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    if path.exists() and (not path.is_dir() or path.stat().st_uid != os.getuid() or stat.S_IMODE(path.stat().st_mode) & 0o077):
        raise WorkflowError('The result directory must be private.')
    return path


def read_raw(state_dir, digest):
    if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
        raise WorkflowError('Provide a lowercase SHA-256 artifact identity.')
    path = _artifact_directory(state_dir) / (digest + '.json')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or
                    stat.S_IMODE(info.st_mode) & 0o077 or info.st_size > MAX_ARTIFACT_BYTES):
                raise WorkflowError('The result artifact is unsafe or exceeds its size limit.')
            raw = stream.read(MAX_ARTIFACT_BYTES + 1)
    except OSError as exc:
        raise WorkflowError('The result artifact is unavailable or unsafe.') from exc
    if len(raw) > MAX_ARTIFACT_BYTES or hashlib.sha256(raw).hexdigest() != digest:
        raise WorkflowError('The result artifact content changed.')
    return raw


def publish(state_dir, value):
    raw = encode(value)
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise WorkflowError('The complete result exceeds the private artifact size limit.')
    digest = hashlib.sha256(raw).hexdigest()
    root = _artifact_directory(state_dir, True)
    target = root / (digest + '.json')
    reused = target.exists()
    if reused:
        if read_raw(state_dir, digest) != raw:
            raise WorkflowError('The existing result artifact does not match.')
    else:
        fd, temporary = tempfile.mkstemp(prefix='.result-', dir=root)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, target, follow_symlinks=False)
            except FileExistsError:
                if read_raw(state_dir, digest) != raw:
                    raise WorkflowError('Concurrent result publication does not match.')
                reused = True
        finally:
            os.unlink(temporary)
    return {'sha256': digest, 'bytes': len(raw)}, reused


def bounded(state_dir, value, max_bytes=16384):
    budget(max_bytes)
    reference, reused = publish(state_dir, value)
    result = {'schema': 'workflow-v2-bounded-result', 'version': 1, 'artifact': reference,
              'artifact_reused': reused, 'complete_inline': True, 'result': value,
              'acceptance_evidence': False}
    if wire_bytes(result) > max_bytes:
        result.update(complete_inline=False, result=None,
                      next_action='Read the complete artifact with workflow_v2_artifact_read. No fields were discarded.')
    if wire_bytes(result) > max_bytes:
        raise WorkflowError('The result reference exceeds the response budget.')
    return result


def artifact_read(state_dir, artifact_sha256, offset=0, max_bytes=16384):
    budget(max_bytes)
    raw = read_raw(state_dir, artifact_sha256)
    if type(offset) is not int or not 0 <= offset <= len(raw):
        raise WorkflowError('Artifact offset must identify an available UTF-8 byte boundary.')
    if offset < len(raw) and raw[offset] & 0xC0 == 0x80:
        raise WorkflowError('Artifact offset must identify an available UTF-8 byte boundary.')
    low, high, best = offset, min(len(raw), offset + max_bytes), None
    while low <= high:
        middle = (low + high) // 2
        end = middle
        while end < len(raw) and raw[end] & 0xC0 == 0x80:
            end -= 1
        value = {'schema': 'workflow-v2-artifact-page', 'version': 1, 'artifact_sha256': artifact_sha256,
                 'offset': offset, 'next_offset': end if end < len(raw) else None,
                 'total_bytes': len(raw), 'complete': end == len(raw),
                 'text': raw[offset:end].decode('utf-8'), 'acceptance_evidence': False}
        if wire_bytes(value) <= max_bytes:
            best = value
            low = middle + 1
        else:
            high = middle - 1
    if best is None or not best['text'] and offset < len(raw):
        raise WorkflowError('The page cannot fit the response budget.')
    return best
