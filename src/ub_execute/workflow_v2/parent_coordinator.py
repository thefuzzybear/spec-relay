"""Transactional parent claims for a prevalidated single-run task graph.

This module is a coordination primitive. It does not dispatch workers, authorize a
package, attest agent identities, or prevent out-of-band filesystem writes.
"""
import json
import sqlite3
from pathlib import PurePosixPath

from .contracts import WorkflowError, canonical_bytes, digest_json


def _path(value):
    if not isinstance(value, str) or not value or '\\' in value or '\x00' in value:
        raise WorkflowError('Task paths must be normalized relative paths.')
    path = PurePosixPath(value)
    if path.is_absolute() or str(path) != value or any(part in ('', '..', '.') for part in value.split('/')):
        raise WorkflowError('Task paths must be normalized relative paths.')
    return value


def _overlap(a, b):
    return a == b or a.startswith(b + '/') or b.startswith(a + '/')


def validate_graph(tasks):
    if not isinstance(tasks, list) or not 1 <= len(tasks) <= 4096:
        raise WorkflowError('The parent task graph must not be empty.')
    graph = {}
    for item in tasks:
        if not isinstance(item, dict) or set(item) != {'id', 'dependencies', 'paths'}:
            raise WorkflowError('Parent task fields are invalid.')
        task_id, deps, paths = item['id'], item['dependencies'], item['paths']
        if not isinstance(task_id, str) or not task_id.strip() or task_id in graph:
            raise WorkflowError('Parent task IDs must be unique nonempty strings.')
        if not isinstance(deps, list) or any(not isinstance(x, str) or not x for x in deps) or len(set(deps)) != len(deps):
            raise WorkflowError('Task dependencies are invalid.')
        if not isinstance(paths, list) or not paths:
            raise WorkflowError('Every task needs a write scope.')
        paths = [_path(path) for path in paths]
        if len(set(paths)) != len(paths):
            raise WorkflowError('Task write paths must be unique.')
        graph[task_id] = {'dependencies': deps, 'paths': paths}
    remaining = {key:len(item['dependencies']) for key,item in graph.items()}
    dependents = {key:[] for key in graph}
    for task_id,item in graph.items():
        for dependency in item['dependencies']:
            if dependency not in graph:
                raise WorkflowError('Parent task graph names an unknown dependency.')
            dependents[dependency].append(task_id)
    ready = [key for key,count in remaining.items() if count == 0]
    visited = 0
    while ready:
        task_id = ready.pop()
        visited += 1
        for dependent in dependents[task_id]:
            remaining[dependent] -= 1
            if remaining[dependent] == 0:
                ready.append(dependent)
    if visited != len(graph):
        raise WorkflowError('Parent task graph contains a cycle.')
    return graph


class ParentCoordinator:
    """Hold claims until verified completion or explicit not-dispatched reconciliation."""
    def __init__(self, database, tasks, *, verify_completion, verify_reconciliation=None,
                 task_limits=None, max_active_tasks=None, execution_binding=None, read_only=False):
        if not callable(verify_completion):
            raise WorkflowError('A trusted child completion verifier is required.')
        self.verify_completion = verify_completion
        if verify_reconciliation is not None and not callable(verify_reconciliation):
            raise WorkflowError('A reconciliation verifier must be callable.')
        if max_active_tasks is not None and (type(max_active_tasks) is not int or not 1 <= max_active_tasks <= 2):
            raise WorkflowError('The active implementation ceiling must be one or two.')
        self.verify_reconciliation = verify_reconciliation
        self.max_active_tasks = max_active_tasks
        self.graph = validate_graph(tasks)
        limits = task_limits if task_limits is not None else {key: 3 for key in self.graph}
        if (not isinstance(limits, dict) or set(limits) != set(self.graph) or
                any(type(value) is not int or not 1 <= value <= 5 for value in limits.values())):
            raise WorkflowError('Task dispatch limits must cover the graph and remain within five cycles.')
        self.task_limits = dict(limits)
        if execution_binding is not None and (not isinstance(execution_binding, str) or
                                               len(execution_binding) != 64 or
                                               any(c not in '0123456789abcdef' for c in execution_binding)):
            raise WorkflowError('The execution package binding must be a SHA-256 digest.')
        self.identity = digest_json(tasks)
        if read_only:
            from pathlib import Path
            self.db = sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro', uri=True,
                                      timeout=10, isolation_level=None)
            contract = digest_json({'limits':limits,'max_active_tasks':max_active_tasks,
                                    'execution_binding':execution_binding})
            try:
                graph_row = self.db.execute('SELECT graph_hash FROM parent_meta WHERE singleton=1').fetchone()
                contract_row = self.db.execute('SELECT contract_hash FROM parent_contract WHERE singleton=1').fetchone()
                if graph_row != (self.identity,) or contract_row != (contract,):
                    raise WorkflowError('The recorded execution policy or package binding does not match.')
            except BaseException:
                self.db.close()
                raise
            return
        self.db = sqlite3.connect(database, timeout=10, isolation_level=None)
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('PRAGMA busy_timeout=10000')
        self.db.execute('CREATE TABLE IF NOT EXISTS parent_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), graph_hash TEXT NOT NULL, fence INTEGER NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS parent_tasks (id TEXT PRIMARY KEY, state TEXT NOT NULL, fence INTEGER, owner TEXT, claim_key TEXT UNIQUE, evidence TEXT)')
        self.db.execute('CREATE TABLE IF NOT EXISTS parent_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, action TEXT NOT NULL, fence INTEGER, data TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS parent_contract (singleton INTEGER PRIMARY KEY CHECK(singleton=1), contract_hash TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS parent_attempts (task_id TEXT PRIMARY KEY REFERENCES parent_tasks(id), dispatches INTEGER NOT NULL DEFAULT 0)')
        self.db.execute('CREATE TABLE IF NOT EXISTS parent_claims (claim_key TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES parent_tasks(id), owner TEXT NOT NULL, fence INTEGER NOT NULL)')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT graph_hash FROM parent_meta WHERE singleton=1').fetchone()
            if row and row[0] != self.identity:
                raise WorkflowError('The recorded parent graph does not match.')
            if not row:
                self.db.execute('INSERT INTO parent_meta VALUES(1,?,0)', (self.identity,))
                self.db.executemany("INSERT INTO parent_tasks(id,state) VALUES(?, 'pending')", [(key,) for key in self.graph])
            contract = digest_json({'limits': limits, 'max_active_tasks': max_active_tasks,
                                    'execution_binding': execution_binding})
            recorded = self.db.execute('SELECT contract_hash FROM parent_contract WHERE singleton=1').fetchone()
            if recorded and recorded[0] != contract:
                raise WorkflowError('The recorded execution policy or package binding does not match.')
            if not recorded:
                self.db.execute('INSERT INTO parent_contract VALUES(1,?)', (contract,))
            self.db.executemany('INSERT OR IGNORE INTO parent_attempts(task_id) VALUES(?)', [(key,) for key in self.graph])
            self.db.execute('INSERT OR IGNORE INTO parent_claims SELECT claim_key,id,owner,fence FROM parent_tasks WHERE claim_key IS NOT NULL')
            self.db.commit()
        except BaseException:
            self.db.rollback()
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def _event(self, task_id, action, fence, data):
        self.db.execute('INSERT INTO parent_events(task_id,action,fence,data) VALUES(?,?,?,?)',
                        (task_id, action, fence, canonical_bytes(data).decode()))

    def _verify_predecessors(self, task_id):
        for dep in self.graph[task_id]['dependencies']:
            predecessor = self.db.execute('SELECT state,owner,evidence FROM parent_tasks WHERE id=?', (dep,)).fetchone()
            if predecessor[0] != 'accepted' or predecessor[2] is None:
                raise WorkflowError('A predecessor lacks verified acceptance.')
            evidence = json.loads(predecessor[2])
            if (not isinstance(evidence, dict) or set(evidence) != {'child_id', 'child_evidence'} or
                    self.verify_completion(dep, predecessor[1], evidence['child_id'], evidence['child_evidence']) is not True):
                raise WorkflowError('A predecessor lacks current verified acceptance.')

    def claim(self, task_id, owner, claim_key):
        if task_id not in self.graph or not isinstance(owner, str) or not owner.strip() or not isinstance(claim_key, str) or not claim_key.strip():
            raise WorkflowError('The claim identity is invalid.')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT state,fence,owner,claim_key FROM parent_tasks WHERE id=?', (task_id,)).fetchone()
            prior = self.db.execute('SELECT task_id,owner,fence FROM parent_claims WHERE claim_key=?', (claim_key,)).fetchone()
            if prior:
                if prior[0] != task_id or prior[1] != owner:
                    raise WorkflowError('The claim key belongs to another operation.')
            if not prior and row[0] != 'pending':
                raise WorkflowError('The task is not available to claim.')
            self._verify_predecessors(task_id)
            if prior:
                self.db.commit()
                return {'task_id': task_id, 'fence': prior[2], 'state': row[0], 'replayed': True}
            if row[2] is not None and row[2] != owner:
                raise WorkflowError('The original implementation owner must retain the task.')
            active_count = self.db.execute("SELECT count(*) FROM parent_tasks WHERE state IN ('claimed','dispatching','uncertain')").fetchone()[0]
            if self.max_active_tasks is not None and active_count >= self.max_active_tasks:
                raise WorkflowError('The active implementation ceiling is reached.')
            for other, in self.db.execute("SELECT id FROM parent_tasks WHERE state IN ('claimed','dispatching','uncertain')"):
                if any(_overlap(a, b) for a in self.graph[task_id]['paths'] for b in self.graph[other]['paths']):
                    raise WorkflowError('An active task owns an overlapping path.')
            self.db.execute('UPDATE parent_meta SET fence=fence+1 WHERE singleton=1')
            fence = self.db.execute('SELECT fence FROM parent_meta WHERE singleton=1').fetchone()[0]
            self.db.execute("UPDATE parent_tasks SET state='claimed',fence=?,owner=?,claim_key=? WHERE id=?", (fence, owner, claim_key, task_id))
            self.db.execute('INSERT INTO parent_claims VALUES(?,?,?,?)', (claim_key, task_id, owner, fence))
            self._event(task_id, 'claim', fence, {'owner': owner, 'claim_key': claim_key})
            self.db.commit()
            return {'task_id': task_id, 'fence': fence, 'state': 'claimed', 'replayed': False}
        except BaseException:
            self.db.rollback()
            raise

    def _transition(self, task_id, owner, fence, source, target, data):
        if type(fence) is not int or fence <= 0:
            raise WorkflowError('The task fence is invalid.')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT state,owner,fence,evidence FROM parent_tasks WHERE id=?', (task_id,)).fetchone()
            if row is None or row[:3] != (source, owner, fence):
                raise WorkflowError('The task claim or fence is stale.')
            if target == 'dispatching':
                self._verify_predecessors(task_id)
                count = self.db.execute('SELECT dispatches FROM parent_attempts WHERE task_id=?', (task_id,)).fetchone()[0]
                if count >= self.task_limits[task_id]:
                    raise WorkflowError('The task dispatch ceiling is reached.')
                self.db.execute('UPDATE parent_attempts SET dispatches=dispatches+1 WHERE task_id=?', (task_id,))
            if target == 'uncertain':
                previous = json.loads(row[3]) if row[3] else None
                if not isinstance(previous, dict) or not isinstance(previous.get('child_id'), str):
                    raise WorkflowError('The dispatch identity is missing.')
                data = {'child_id': previous['child_id']}
            self.db.execute('UPDATE parent_tasks SET state=?, evidence=? WHERE id=?',
                            (target, json.dumps(data, sort_keys=True), task_id))
            self._event(task_id, target, fence, data)
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def dispatch_intent(self, task_id, owner, fence, child_id):
        if not isinstance(child_id, str) or not child_id.strip():
            raise WorkflowError('The child identity is required.')
        self._transition(task_id, owner, fence, 'claimed', 'dispatching', {'child_id': child_id})

    def mark_uncertain(self, task_id, owner, fence):
        self._transition(task_id, owner, fence, 'dispatching', 'uncertain', {})

    def accept(self, task_id, owner, fence, child_id, child_evidence):
        if type(fence) is not int or fence <= 0:
            raise WorkflowError('The task fence is invalid.')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT state,owner,fence,evidence FROM parent_tasks WHERE id=?', (task_id,)).fetchone()
            if row is None or row[:3] != ('dispatching', owner, fence):
                raise WorkflowError('The task claim or fence is stale.')
            dispatch = json.loads(row[3]) if row[3] else None
            if not isinstance(dispatch, dict) or dispatch.get('child_id') != child_id:
                raise WorkflowError('The child identity does not match the dispatch intent.')
            # The host verifier checks the exact child, current candidate, and evidence.
            if self.verify_completion(task_id, owner, child_id, child_evidence) is not True:
                raise WorkflowError('The child completion is not verified.')
            data = {'child_id': child_id, 'child_evidence': child_evidence}
            self.db.execute("UPDATE parent_tasks SET state='accepted',evidence=? WHERE id=?",
                            (canonical_bytes(data).decode(), task_id))
            self._event(task_id, 'accepted', fence, data)
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def status(self):
        return [{'id': row[0], 'state': row[1], 'fence': row[2], 'owner': row[3]}
                for row in self.db.execute('SELECT id,state,fence,owner FROM parent_tasks ORDER BY id')]

    def reconcile(self, task_id, owner, fence, outcome, evidence):
        """Resolve an uncertain action only through host-checked downstream facts."""
        if outcome not in ('completed', 'not_dispatched', 'failed_quiescent'):
            raise WorkflowError('The reconciliation outcome is unsupported.')
        if type(fence) is not int or fence <= 0 or not isinstance(evidence, dict):
            raise WorkflowError('The reconciliation evidence is invalid.')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT state,owner,fence,evidence FROM parent_tasks WHERE id=?', (task_id,)).fetchone()
            if row is None or row[:3] != ('uncertain', owner, fence):
                raise WorkflowError('The task claim or fence is stale.')
            dispatch = json.loads(row[3]) if row[3] else {}
            child_id = dispatch.get('child_id')
            if not isinstance(child_id, str) or not child_id:
                raise WorkflowError('The dispatch identity is missing.')
            if outcome == 'completed':
                if self.verify_completion(task_id, owner, child_id, evidence) is not True:
                    raise WorkflowError('The reconciled child completion is not verified.')
                target = 'accepted'
                data = {'child_id': child_id, 'child_evidence': evidence}
            else:
                if self.verify_reconciliation is None or self.verify_reconciliation(task_id, owner, child_id, outcome, evidence) is not True:
                    raise WorkflowError('Quiescence and downstream effects are not reconciled.')
                target = 'failed'
                data = {'child_id': child_id, 'outcome': outcome, 'evidence': evidence}
            self.db.execute('UPDATE parent_tasks SET state=?,evidence=? WHERE id=?',
                            (target, canonical_bytes(data).decode(), task_id))
            self._event(task_id, 'reconciled_' + outcome, fence, data)
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def retry(self, task_id, owner, fence, diagnosis):
        """Retain ownership and counters after a verified quiescent failure."""
        required = {'failure_class', 'diagnosis_sha256', 'changed_strategy_sha256'}
        if (not isinstance(diagnosis, dict) or set(diagnosis) != required or
                diagnosis['failure_class'] not in ('spec', 'test', 'implementation', 'environment', 'tool') or
                any(not isinstance(diagnosis[key], str) or len(diagnosis[key]) != 64 or
                    any(c not in '0123456789abcdef' for c in diagnosis[key])
                    for key in ('diagnosis_sha256', 'changed_strategy_sha256'))):
            raise WorkflowError('A classified diagnosis and changed strategy are required.')
        if type(fence) is not int or fence <= 0:
            raise WorkflowError('The task fence is invalid.')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT state,owner,fence FROM parent_tasks WHERE id=?', (task_id,)).fetchone()
            if row != ('failed', owner, fence):
                raise WorkflowError('Only the original owner can retry a reconciled failed task.')
            count = self.db.execute('SELECT dispatches FROM parent_attempts WHERE task_id=?', (task_id,)).fetchone()[0]
            if count >= self.task_limits[task_id]:
                raise WorkflowError('The task dispatch ceiling is reached.')
            self.db.execute("UPDATE parent_tasks SET state='pending',claim_key=NULL WHERE id=?", (task_id,))
            self._event(task_id, 'retry_authorized', fence, diagnosis)
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def completion(self):
        """Revalidate every accepted child before reporting graph completion."""
        with self.db:
            rows = self.db.execute('SELECT id,state,owner,evidence FROM parent_tasks ORDER BY id').fetchall()
            blockers = []
            for task_id, state, owner, raw in rows:
                evidence = json.loads(raw) if raw else {}
                if state != 'accepted' or self.verify_completion(task_id, owner, evidence.get('child_id'), evidence.get('child_evidence')) is not True:
                    blockers.append({'task_id': task_id, 'state': state, 'code': 'current_child_acceptance_required'})
            return {'graph_hash': self.identity, 'tasks_complete': not blockers,
                    'full_spec_accepted': False, 'blockers': blockers,
                    'next_gate': 'combined_revision_acceptance' if not blockers else 'task_acceptance'}
