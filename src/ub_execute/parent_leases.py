"""Serialize access to shared parent resources across runtime stores."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import uuid

from .store import WorkflowError


class ParentLeases:
    def __init__(self):
        self.path = Path(tempfile.gettempdir()) / f'ub-execute-parent-leases-{os.getuid()}.sqlite3'
        if self.path.is_symlink():
            raise WorkflowError('The parent lease database must not be a symlink.')
        descriptor = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(descriptor)
        os.chmod(self.path, 0o600)
        with self.transaction() as db:
            db.execute('CREATE TABLE IF NOT EXISTS leases (id TEXT PRIMARY KEY, resource TEXT, mode TEXT, owner TEXT)')

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.execute('BEGIN IMMEDIATE')
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def acquire(self, resources, owner):
        lease_id = 'lease-' + uuid.uuid4().hex
        with self.transaction() as db:
            for resource, mode in resources:
                rows = db.execute('SELECT mode FROM leases WHERE resource=?', (resource,)).fetchall()
                if rows and (mode == 'exclusive' or any(row[0] == 'exclusive' for row in rows)):
                    raise WorkflowError('An active resource lease blocks this operation.')
            for resource, mode in resources:
                db.execute('INSERT INTO leases VALUES(?,?,?,?)', (lease_id + ':' + resource, resource, mode, json.dumps(owner)))
        return lease_id

    def release(self, lease_id):
        if lease_id:
            with self.transaction() as db:
                db.execute('DELETE FROM leases WHERE id LIKE ?', (lease_id + ':%',))

    def active(self, resources):
        with self.transaction() as db:
            return [{'resource':r, 'mode':m, 'owner':json.loads(o)} for r,m,o in db.execute('SELECT resource,mode,owner FROM leases') if r in resources]
