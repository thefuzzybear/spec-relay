"""Read bounded source spans and verify partial context coverage."""
import hashlib
import os
import re
import stat
from pathlib import Path

from .contracts import WorkflowError, canonical_bytes, digest_json, exact_keys, filesystem_path, normalized_repo_path

RECEIPT_SCHEMA = 'workflow-v2-source-span-receipt'
COVERAGE_SCHEMA = 'workflow-v2-source-span-coverage'
MAX_SOURCE_BYTES = 1024 * 1024
MAX_TOTAL_SOURCE_BYTES = 16 * 1024 * 1024
MAX_RECEIPT_BYTES = 16384
MAX_SPANS = 4096
_SUPPORTED_EXTENSIONS = {'.py', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'}
_GENERATED_PARTS = {'.git', '.hg', '.svn', 'node_modules', '.venv', 'venv', '__pycache__',
                    'build', 'dist', 'target', '.state', 'coverage', 'vendor'}
_SENSITIVE_PARTS = {'.env', '.env.local', '.env.production', 'secrets', 'secret',
                    'credentials', 'credential', 'private', 'id_rsa', 'id_ed25519'}
_SENSITIVE_SUFFIXES = {'.pem', '.key', '.p12', '.pfx'}
_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_RECEIPT_FIELDS = {'schema', 'version', 'path', 'source_sha256', 'start_line', 'end_line',
                   'text', 'span_sha256', 'discovery_only', 'receipt_sha256'}
_REQUIRED_FIELDS = {'path', 'source_sha256', 'start_line', 'end_line'}


def _repository_root(value):
    raw = Path(filesystem_path(value, 'Repository root'))
    if raw.is_symlink():
        raise WorkflowError('Repository root cannot be a symlink')
    try:
        root = raw.resolve(strict=True)
    except OSError as exc:
        raise WorkflowError('Repository root is unavailable') from exc
    if not root.is_dir():
        raise WorkflowError('Repository root must be a directory')
    return root


def _validate_source_path(root, value):
    relative = normalized_repo_path(value, 'Source path')
    parts = [part.casefold() for part in relative.split('/')]
    if (Path(relative).suffix.lower() not in _SUPPORTED_EXTENSIONS or
            any(part in _GENERATED_PARTS or part in _SENSITIVE_PARTS or part.startswith('.env')
                or Path(part).suffix in _SENSITIVE_SUFFIXES for part in parts)):
        raise WorkflowError('Source path is generated, sensitive, or unsupported')
    path = root
    for part in relative.split('/'):
        path = path / part
        if path.is_symlink():
            raise WorkflowError('Source path cannot use symlinks')
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root)
        info = path.stat(follow_symlinks=False)
    except (OSError, ValueError) as exc:
        raise WorkflowError('Source path is unavailable or outside the repository') from exc
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SOURCE_BYTES:
        raise WorkflowError('Source file is not regular or exceeds the size limit')
    return relative, path


def _line_number(value, label):
    if type(value) is not int or value < 1:
        raise WorkflowError(f'{label} must be a positive integer')
    return value


def _source_text(root, relative, expected_sha256):
    if not isinstance(expected_sha256, str) or not _SHA256.fullmatch(expected_sha256):
        raise WorkflowError('Expected source digest must be a lowercase SHA-256 value')
    normalized, path = _validate_source_path(root, relative)
    if not hasattr(os, 'O_NOFOLLOW') or not hasattr(os, 'O_DIRECTORY'):
        raise WorkflowError('Safe source reads are not supported on this platform')
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_NOFOLLOW
    directory_fd = None
    file_fd = None
    try:
        directory_fd = os.open(root, directory_flags)
        parts = normalized.split('/')
        for part in parts[:-1]:
            next_fd = os.open(part, directory_flags, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        file_fd = os.open(parts[-1], file_flags, dir_fd=directory_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_SOURCE_BYTES:
            raise WorkflowError('Source file is not regular or exceeds the size limit')
        raw = bytearray()
        while len(raw) <= MAX_SOURCE_BYTES:
            chunk = os.read(file_fd, min(65536, MAX_SOURCE_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        after = os.fstat(file_fd)
        if (before.st_dev != after.st_dev or before.st_ino != after.st_ino or
                before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns or
                len(raw) != after.st_size):
            raise WorkflowError('Source file changed while it was read')
    except WorkflowError:
        raise
    except OSError as exc:
        raise WorkflowError('Source file cannot be read safely') from exc
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if directory_fd is not None:
            os.close(directory_fd)
    raw = bytes(raw)
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected_sha256:
        raise WorkflowError('Source digest is stale')
    try:
        text = raw.decode('utf-8', errors='strict')
    except UnicodeDecodeError as exc:
        raise WorkflowError('Source file must use UTF-8') from exc
    return normalized, actual, text.splitlines(keepends=True), len(raw)


def _span_text(lines, start_line, end_line):
    if end_line > len(lines):
        raise WorkflowError('Source line range is outside the file')
    return ''.join(lines[start_line - 1:end_line])


def read_source_span(repository_root, path, start_line, end_line, expected_source_sha256):
    """Read one bounded, digest-bound line span for discovery only."""
    root = _repository_root(repository_root)
    if not isinstance(path, str):
        raise WorkflowError('Source path must be a string')
    start = _line_number(start_line, 'Start line')
    end = _line_number(end_line, 'End line')
    if end < start:
        raise WorkflowError('End line must not be before start line')
    relative, source_sha256, lines, _source_size = _source_text(root, path, expected_source_sha256)
    span_text = _span_text(lines, start, end)
    span_sha256 = hashlib.sha256(span_text.encode('utf-8')).hexdigest()
    payload = {'schema': RECEIPT_SCHEMA, 'version': 1, 'path': relative,
               'source_sha256': source_sha256, 'start_line': start, 'end_line': end,
               'text': span_text, 'span_sha256': span_sha256, 'discovery_only': True}
    receipt = dict(payload, receipt_sha256=digest_json(payload))
    if len(canonical_bytes(receipt)) > MAX_RECEIPT_BYTES:
        raise WorkflowError('Source span receipt exceeds the output limit')
    return receipt


def _validate_receipt(receipt, load_source):
    exact_keys(receipt, _RECEIPT_FIELDS, 'Source span receipt')
    if receipt['schema'] != RECEIPT_SCHEMA or type(receipt['version']) is not int or receipt['version'] != 1:
        raise WorkflowError('Source span receipt schema is unsupported')
    if receipt['discovery_only'] is not True:
        raise WorkflowError('Source span receipt must remain discovery only')
    if not isinstance(receipt['path'], str) or not isinstance(receipt['text'], str):
        raise WorkflowError('Source span receipt path or text is invalid')
    start = _line_number(receipt['start_line'], 'Receipt start line')
    end = _line_number(receipt['end_line'], 'Receipt end line')
    if end < start:
        raise WorkflowError('Receipt line range is invalid')
    payload = {key: value for key, value in receipt.items() if key != 'receipt_sha256'}
    if not isinstance(receipt['receipt_sha256'], str) or receipt['receipt_sha256'] != digest_json(payload):
        raise WorkflowError('Source span receipt digest is invalid')
    relative, source_sha256, lines, _source_size = load_source(receipt['path'], receipt['source_sha256'])
    span_text = _span_text(lines, start, end)
    expected = {'schema': RECEIPT_SCHEMA, 'version': 1, 'path': relative,
                'source_sha256': source_sha256, 'start_line': start, 'end_line': end,
                'text': span_text, 'span_sha256': hashlib.sha256(span_text.encode('utf-8')).hexdigest(),
                'discovery_only': True}
    expected['receipt_sha256'] = digest_json(expected)
    if expected != receipt:
        raise WorkflowError('Source span receipt does not match current source bytes')
    return receipt


def _required_span(value):
    exact_keys(value, _REQUIRED_FIELDS, 'Required source span')
    if not isinstance(value['path'], str):
        raise WorkflowError('Required source path must be a string')
    start = _line_number(value['start_line'], 'Required start line')
    end = _line_number(value['end_line'], 'Required end line')
    if end < start:
        raise WorkflowError('Required source line range is invalid')
    if not isinstance(value['source_sha256'], str) or not _SHA256.fullmatch(value['source_sha256']):
        raise WorkflowError('Required source digest is invalid')
    return {'path': value['path'], 'source_sha256': value['source_sha256'],
            'start_line': start, 'end_line': end}


def verify_context_coverage(repository_root, receipts, required_spans):
    """Verify that fresh source receipts cover every required line span."""
    root = _repository_root(repository_root)
    if not isinstance(receipts, list) or len(receipts) > MAX_SPANS:
        raise WorkflowError('Source span receipts must be a bounded list')
    if not isinstance(required_spans, list) or not 1 <= len(required_spans) <= MAX_SPANS:
        raise WorkflowError('Required source spans must be a non-empty bounded list')
    required = [_required_span(item) for item in required_spans]
    unique_required = list({(item['path'], item['source_sha256'], item['start_line'], item['end_line'])
                            for item in required})
    source_cache = {}
    total_source_bytes = 0

    def load_source(path, source_sha256):
        nonlocal total_source_bytes
        key = (path, source_sha256)
        if key not in source_cache:
            source_cache[key] = _source_text(root, path, source_sha256)
            total_source_bytes += source_cache[key][3]
            if total_source_bytes > MAX_TOTAL_SOURCE_BYTES:
                raise WorkflowError('Context coverage source bytes exceed the total limit')
        return source_cache[key]

    for path, source_sha256, start, end in unique_required:
        _, _, lines, _source_size = load_source(path, source_sha256)
        _span_text(lines, start, end)

    verified = {}
    for receipt in receipts:
        _validate_receipt(receipt, load_source)
        identity = (receipt['path'], receipt['source_sha256'], receipt['start_line'], receipt['end_line'])
        verified[identity] = receipt

    groups = {}
    for receipt in verified.values():
        groups.setdefault((receipt['path'], receipt['source_sha256']), []).append(
            (receipt['start_line'], receipt['end_line']))
    for item in unique_required:
        path, source_sha256, start, end = item
        intervals = sorted(groups.get((path, source_sha256), []))
        cursor = start
        for interval_start, interval_end in intervals:
            if interval_end < cursor:
                continue
            if interval_start > cursor:
                break
            cursor = max(cursor, interval_end + 1)
            if cursor > end:
                break
        if cursor <= end:
            raise WorkflowError(f'Receipts do not cover required source span: {path}:{cursor}-{end}')

    for path, source_sha256, _start, _end in unique_required:
        fresh = _source_text(root, path, source_sha256)
        if fresh[1] != source_cache[(path, source_sha256)][1]:
            raise WorkflowError('Source changed during context coverage verification')
    covered_spans = [{'path': path, 'source_sha256': source_sha256,
                      'start_line': start, 'end_line': end}
                     for path, source_sha256, start, end in sorted(unique_required)]
    receipt_digests = sorted(receipt['receipt_sha256'] for receipt in verified.values())
    coverage_basis = {'required_spans': covered_spans, 'receipt_sha256s': receipt_digests}
    payload = {'schema': COVERAGE_SCHEMA, 'version': 1, 'valid': True,
               'discovery_only': True, 'required_span_count': len(covered_spans),
               'verified_receipt_count': len(verified),
               'covered_spans': covered_spans,
               'receipt_sha256s': receipt_digests,
               'coverage_sha256': digest_json(coverage_basis)}
    return payload
