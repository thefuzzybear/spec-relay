"""Separate usage records. Unknown billing data remains unknown."""
from contextlib import contextmanager
import hashlib
import os
import re
import sqlite3
import stat
import time

from .contracts import WorkflowError
from .efficiency_artifacts import directory, encode, bounded

COUNTERS = {'input_tokens', 'cached_input_tokens', 'output_tokens', 'reasoning_tokens',
            'subscription_credits_microunits', 'duration_ms', 'response_bytes', 'artifact_bytes', 'artifact_reused', 'context_contract_reused'}
FIELDS = {'operation_id', 'operation', 'kind', 'workflow_hash', 'task_id', 'role', 'model_id', 'source', 'outcome', 'context_mode', 'metrics'}


@contextmanager
def database(state_dir, write=False):
    root = directory(state_dir, write)
    path = root / 'usage.sqlite3'
    if path.is_symlink():
        raise WorkflowError('The usage database cannot be a symlink.')
    if not write and not path.exists():
        yield None
        return
    if write and not path.exists():
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        except FileExistsError:
            pass
    if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
        raise WorkflowError('The usage database must be private and owned by the current user.')
    db = sqlite3.connect(path if write else path.as_uri() + '?mode=ro', uri=not write, timeout=30)
    try:
        if write:
            db.execute('CREATE TABLE IF NOT EXISTS usage (sequence INTEGER PRIMARY KEY, operation_id TEXT UNIQUE NOT NULL, digest TEXT NOT NULL, recorded_at INTEGER NOT NULL, data TEXT NOT NULL)')
            db.execute('BEGIN IMMEDIATE')
        with db:
            yield db
    finally:
        db.close()


def _validate(record):
    if not isinstance(record, dict) or set(record) != FIELDS:
        raise WorkflowError('Usage record fields are missing or unknown.')
    for name in FIELDS - {'metrics'}:
        if not isinstance(record[name], str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', record[name]):
            raise WorkflowError('Usage identifiers must be bounded nonsecret labels.')
    if not re.fullmatch('[0-9a-f]{64}|unknown', record['workflow_hash']):
        raise WorkflowError('Usage workflow identity must be a SHA-256 digest or unknown.')
    if record['source'] not in {'host_reported', 'provider_reported', 'estimated', 'measured_local'}:
        raise WorkflowError('Usage measurement source is unsupported.')
    if record['outcome'] not in {'completed', 'failed', 'blocked', 'running'}:
        raise WorkflowError('Usage outcome is unsupported.')
    if record['context_mode'] not in {'clean', 'resumed_owner', 'unknown', 'local'}:
        raise WorkflowError('Usage context mode is unsupported.')
    metrics = record['metrics']
    if record['kind'] != 'delta':
        raise WorkflowError('Record per-operation deltas, not cumulative host counters.')
    if not isinstance(metrics, dict) or not set(metrics) <= COUNTERS:
        raise WorkflowError('Usage metrics contain unsupported fields.')
    for value in metrics.values():
        if value is not None and (type(value) is not int or not 0 <= value <= 2**53 - 1):
            raise WorkflowError('Usage counters must be nonnegative integers or null.')
    for subset, total in (('cached_input_tokens', 'input_tokens'), ('reasoning_tokens', 'output_tokens')):
        if metrics.get(subset) is not None and (metrics.get(total) is None or metrics[subset] > metrics[total]):
            raise WorkflowError('A usage subset requires a measured total and cannot exceed it.')
    if any(metrics.get(key) not in (None,0,1) for key in ('artifact_reused','context_contract_reused')):
        raise WorkflowError('Artifact reuse counters must be zero, one, or null.')
    if record['source'] == 'estimated' and metrics.get('subscription_credits_microunits') is not None:
        raise WorkflowError('Estimated token costs cannot represent subscription credit deductions.')


def usage_record(state_dir, record, max_bytes=16384):
    from .efficiency_artifacts import budget
    budget(max_bytes)
    _validate(record)
    raw = encode(record)
    digest = hashlib.sha256(raw).hexdigest()
    with database(state_dir, True) as db:
        prior = db.execute('SELECT sequence,digest FROM usage WHERE operation_id=?', (record['operation_id'],)).fetchone()
        if prior:
            if prior[1] != digest:
                raise WorkflowError('The usage operation ID already binds different measurements.')
            sequence = prior[0]
        else:
            sequence = db.execute('INSERT INTO usage(operation_id,digest,recorded_at,data) VALUES (?,?,?,?)',
                                  (record['operation_id'], digest, int(time.time()), raw.decode())).lastrowid
    return {'schema': 'workflow-v2-usage-record', 'version': 1, 'sequence': sequence,
            'record_sha256': digest, 'replayed': prior is not None, 'acceptance_evidence': False}


def measure(state_dir, operation, started, outcome, response=None, workflow_hash='unknown', task_id='unknown', role='local', contract_reused=None):
    """Record local work only. Failure cannot change preparation or execution."""
    try:
        import uuid
        from .efficiency_artifacts import wire_bytes
        reference = response.get('artifact', {}) if response else {}
        usage_record(state_dir, {'operation_id': uuid.uuid4().hex, 'operation':operation, 'kind':'delta', 'workflow_hash': workflow_hash,
            'task_id': task_id, 'role': role, 'model_id': 'deterministic-local', 'source': 'measured_local',
            'outcome': outcome, 'context_mode': 'local', 'metrics': {
                'duration_ms': int((time.monotonic() - started) * 1000),
                'response_bytes': wire_bytes(response) - 256 if response else None,
                'artifact_bytes': reference.get('bytes'), 'artifact_reused': int(response.get('artifact_reused', False)) if response else None,
                'context_contract_reused':int(contract_reused) if contract_reused is not None else None}})
    except Exception:
        pass


def usage_report(state_dir, after=0, limit=100, max_bytes=16384, group_after=0, through_sequence=None):
    import json
    if (type(after) is not int or after < 0 or type(limit) is not int or not 1 <= limit <= 100 or
            type(group_after) is not int or group_after < 0 or
            through_sequence is not None and (type(through_sequence) is not int or through_sequence < 0)):
        raise WorkflowError('Usage pagination requires after >= 0 and limit from 1 to 100.')
    groups = []
    with database(state_dir) as db:
        if db is None:
            rows, grouped, cutoff = [], [], 0
        else:
            cutoff = through_sequence if through_sequence is not None else db.execute('SELECT COALESCE(MAX(sequence),0) FROM usage').fetchone()[0]
            dimensions = ['workflow_hash','task_id','model_id','role','source','outcome','operation']
            columns = ["json_extract(data,'$."+key+"')" for key in dimensions]
            values = [expression for key in sorted(COUNTERS) for expression in
                      ("SUM(json_extract(data,'$.metrics."+key+"'))", "COUNT(json_extract(data,'$.metrics."+key+"'))")]
            # Column names come only from module constants. Pagination values remain bound parameters.
            query = ('SELECT '+','.join(columns)+',COUNT(*),'+','.join(values)+
                     ' FROM usage WHERE sequence<=? GROUP BY '+','.join(columns)+
                     ' ORDER BY '+','.join(columns)+' LIMIT ? OFFSET ?')
            grouped = db.execute(query, (cutoff,limit+1,group_after)).fetchall()
            rows = db.execute('SELECT sequence,data FROM usage WHERE sequence>? AND sequence<=? ORDER BY sequence LIMIT ?', (after,cutoff,limit+1)).fetchall()
    dimensions = ['workflow_hash','task_id','model_id','role','source','outcome','operation']
    count_index = len(dimensions)
    for row in grouped[:limit]:
        metrics = {name:{'total':row[count_index+1+i*2],'measured_records':row[count_index+2+i*2],
                         'unknown_records':row[count_index]-row[count_index+2+i*2]} for i,name in enumerate(sorted(COUNTERS))}
        groups.append({**dict(zip(dimensions,row[:count_index])), 'records':row[count_index], 'metrics':metrics})
    details = [{'sequence':r[0], **json.loads(r[1])} for r in rows[:limit]]
    value = {'schema':'workflow-v2-usage-report','version':1,'groups':groups,'records':details,
             'next_after':details[-1]['sequence'] if len(rows)>limit else None,
             'next_group_after':group_after+limit if len(grouped)>limit else None,'through_sequence':cutoff,
             'billing_note':'Reported and estimated data remain separate. Missing counts are unknown. No API price is converted into subscription usage.',
             'context_mode_note':'Context modes are caller reports, not host attestations.', 'acceptance_evidence':False}
    value['measurement_provenance_note'] = 'External token and credit counters are caller reports. This MCP cannot attest provider billing or cache hits.'
    return bounded(state_dir, value, max_bytes)
