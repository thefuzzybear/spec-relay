"""Durable host-assignment reservations for a parent execution.

Reservations count calls to host assignment operations. They cannot attest to
out-of-band work, model use, or costs that the host does not report.
"""
import re
import sqlite3
from pathlib import Path

from .contracts import WorkflowError, canonical_bytes

DEFAULT_MAX_CALLS = 32
_ROLES = {'implementation', 'review'}
_RESOURCE_NAMES = ('max_tokens', 'max_spend_microusd', 'max_seconds')
_INTEGER_LIMITS = {'max_calls': (1, 100000), 'max_tokens': (1, 10**15),
                   'max_spend_microusd': (1, 10**15), 'max_seconds': (1, 10**9)}
_IDENTITY = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$')


def _identity(value, label, *, agent=False):
    valid = (isinstance(value, str) and len(value) <= 200 and bool(value.strip()) and '\x00' not in value
             if agent else isinstance(value, str) and bool(_IDENTITY.fullmatch(value)))
    if not valid:
        raise WorkflowError(f'{label} must be a bounded nonempty identifier.')
    return value


def _limit(value, label):
    low, high = _INTEGER_LIMITS[label]
    if type(value) is not int or not low <= value <= high:
        raise WorkflowError(f'{label} must be a bounded positive integer.')
    return value


def _open(database):
    if not isinstance(database, (str, Path)):
        raise WorkflowError('The reservation database path is invalid.')
    path = Path(database)
    if not path.is_absolute() or path.is_symlink():
        raise WorkflowError('The reservation database path must be absolute and cannot be a symlink.')
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=30, isolation_level=None)
    db.execute('PRAGMA busy_timeout=30000')
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('''CREATE TABLE IF NOT EXISTS parent_assignment_limits (
        task_id TEXT PRIMARY KEY, max_calls INTEGER NOT NULL,
        max_tokens INTEGER, max_spend_microusd INTEGER, max_seconds INTEGER)''')
    db.execute('''CREATE TABLE IF NOT EXISTS parent_assignment_reservations (
        call_key TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES parent_assignment_limits(task_id),
        role TEXT NOT NULL, agent_id TEXT NOT NULL, requested_model TEXT NOT NULL,
        tokens INTEGER, spend_microusd INTEGER, seconds INTEGER, payload TEXT NOT NULL)''')
    return db


def reserve_assignment(database, task_id, call_key, role, agent_id, requested_model,
                       max_calls=DEFAULT_MAX_CALLS, *, max_tokens=None,
                       max_spend_microusd=None, max_seconds=None,
                       reserve_tokens=None, reserve_spend_microusd=None,
                       reserve_seconds=None):
    """Reserve one immutable host assignment under an approved task budget.

    Repeating an identical ``call_key`` returns its original reservation. A
    changed identity, policy, or resource reservation under that key is rejected.
    Configured resource ceilings require a reported conservative reservation
    for each call; this function does not estimate resource use.
    """
    task_id = _identity(task_id, 'Task ID')
    call_key = _identity(call_key, 'Call key')
    agent_id = _identity(agent_id, 'Agent ID', agent=True)
    requested_model = _identity(requested_model, 'Requested model')
    if role not in _ROLES:
        raise WorkflowError('Assignment role must be implementation or review.')
    limits = {'max_calls': _limit(max_calls, 'max_calls')}
    for name, value in (('max_tokens', max_tokens), ('max_spend_microusd', max_spend_microusd),
                        ('max_seconds', max_seconds)):
        limits[name] = None if value is None else _limit(value, name)
    reservations = {'tokens': reserve_tokens, 'spend_microusd': reserve_spend_microusd,
                    'seconds': reserve_seconds}
    ceiling_map = {'tokens': limits['max_tokens'], 'spend_microusd': limits['max_spend_microusd'],
                   'seconds': limits['max_seconds']}
    for resource, ceiling in ceiling_map.items():
        amount = reservations[resource]
        if ceiling is None:
            if amount is not None:
                raise WorkflowError(f'{resource} reservation requires an approved ceiling.')
        else:
            reservations[resource] = _limit(amount, {
                'tokens': 'max_tokens', 'spend_microusd': 'max_spend_microusd',
                'seconds': 'max_seconds'}[resource])
    payload = {'task_id': task_id, 'call_key': call_key, 'role': role,
               'agent_id': agent_id, 'requested_model': requested_model,
               **limits, 'reserve_tokens': reservations['tokens'],
               'reserve_spend_microusd': reservations['spend_microusd'],
               'reserve_seconds': reservations['seconds']}
    db = _open(database)
    try:
        db.execute('BEGIN IMMEDIATE')
        prior = db.execute('SELECT task_id,role,agent_id,requested_model,tokens,spend_microusd,seconds,payload '
                           'FROM parent_assignment_reservations WHERE call_key=?', (call_key,)).fetchone()
        policy = db.execute('SELECT max_calls,max_tokens,max_spend_microusd,max_seconds '
                            'FROM parent_assignment_limits WHERE task_id=?', (task_id,)).fetchone()
        if policy is None:
            db.execute('INSERT INTO parent_assignment_limits VALUES(?,?,?,?,?)',
                       (task_id, limits['max_calls'], limits['max_tokens'],
                        limits['max_spend_microusd'], limits['max_seconds']))
            policy = (limits['max_calls'], limits['max_tokens'], limits['max_spend_microusd'], limits['max_seconds'])
        if policy != (limits['max_calls'], limits['max_tokens'], limits['max_spend_microusd'], limits['max_seconds']):
            raise WorkflowError('The task budget does not match its original approved limits.')
        if prior:
            if prior[0] != task_id or prior[1:7] != (role, agent_id, requested_model,
                    reservations['tokens'], reservations['spend_microusd'], reservations['seconds']) or prior[7] != canonical_bytes(payload).decode():
                raise WorkflowError('The call key is already bound to another assignment request.')
            count = db.execute('SELECT count(*) FROM parent_assignment_reservations WHERE task_id=?', (task_id,)).fetchone()[0]
            result = {'reservation': payload, 'call_count': count, 'replayed': True}
            db.commit()
            return result
        count = db.execute('SELECT count(*) FROM parent_assignment_reservations WHERE task_id=?', (task_id,)).fetchone()[0]
        if count >= limits['max_calls']:
            raise WorkflowError('The approved task host-assignment call limit is exhausted.')
        used = db.execute('SELECT coalesce(sum(tokens),0),coalesce(sum(spend_microusd),0),coalesce(sum(seconds),0) '
                          'FROM parent_assignment_reservations WHERE task_id=?', (task_id,)).fetchone()
        for i, resource in enumerate(('tokens', 'spend_microusd', 'seconds')):
            ceiling = ceiling_map[resource]
            amount = reservations[resource]
            if ceiling is not None and used[i] + amount > ceiling:
                raise WorkflowError(f'The approved task {resource} reservation limit is exhausted.')
        db.execute('INSERT INTO parent_assignment_reservations VALUES(?,?,?,?,?,?,?,?,?)',
                   (call_key, task_id, role, agent_id, requested_model, reservations['tokens'],
                    reservations['spend_microusd'], reservations['seconds'], canonical_bytes(payload).decode()))
        count += 1
        db.commit()
        return {'reservation': payload, 'call_count': count, 'replayed': False}
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()
