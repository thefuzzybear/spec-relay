"""Transactional state and an ordered action record."""

from contextlib import contextmanager
from contextlib import nullcontext
import json
from pathlib import Path
import sqlite3
import threading
import time
import uuid


class WorkflowError(ValueError):
    """An operation does not satisfy the execution contract."""


_SCHEMA_LOCK = threading.Lock()
_INITIALIZED_DATABASES = set()


def identifier(prefix):
    return prefix + "-" + uuid.uuid4().hex[:16]


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


class Store:
    def __init__(self, root):
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / "state.sqlite3"
        self.recorder = None
        with _SCHEMA_LOCK:
            identity = self._identity()
            if identity not in _INITIALIZED_DATABASES:
                self._initialize_schema()
                _INITIALIZED_DATABASES.add(self._identity())

    def _identity(self):
        if not self.path.exists():
            return str(self.path), None, None, None
        stat = self.path.stat()
        db = sqlite3.connect(self.path, timeout=30)
        try:
            schema_version = db.execute("PRAGMA schema_version").fetchone()[0]
        finally:
            db.close()
        return str(self.path), stat.st_dev, stat.st_ino, schema_version

    def _initialize_schema(self):
        with self.transaction() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS objects (
                    kind TEXT NOT NULL, id TEXT NOT NULL, run_id TEXT NOT NULL,
                    data TEXT NOT NULL, PRIMARY KEY(kind, id));
                CREATE INDEX IF NOT EXISTS objects_run ON objects(run_id, kind);
                CREATE TABLE IF NOT EXISTS events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
                    time REAL NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL,
                    data TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS tool_spans (
                    id TEXT PRIMARY KEY, tool_name TEXT NOT NULL, run_id TEXT,
                    started_at REAL NOT NULL, finished_at REAL, duration_ms REAL,
                    outcome TEXT NOT NULL, error_type TEXT);
                CREATE INDEX IF NOT EXISTS events_run_sequence ON events(run_id, sequence);
                CREATE INDEX IF NOT EXISTS tool_spans_run_started ON tool_spans(run_id, started_at);
                CREATE INDEX IF NOT EXISTS tool_spans_started ON tool_spans(started_at);
                CREATE INDEX IF NOT EXISTS tool_spans_tool ON tool_spans(tool_name, started_at);
            """)
            for field in ("attempt_id", "check_id", "status"):
                try:
                    db.execute(
                        f"CREATE INDEX IF NOT EXISTS objects_job_{field} "
                        f"ON objects(run_id, CASE WHEN json_valid(data) "
                        f"THEN json_extract(data, '$.{field}') END) WHERE kind='job'"
                    )
                except sqlite3.OperationalError:
                    # JSON indexes are optional. Filter in Python on older SQLite builds.
                    pass

    def transaction(self):
        return sqlite_transaction(self.path, wal=True, recorder=self.recorder)

    def read(self):
        return sqlite_transaction(self.path, write=False)

    def put(self, db, kind, value):
        db.execute("INSERT INTO objects VALUES (?, ?, ?, ?) ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                   (kind, value["id"], value.get("run_id", value["id"]), encode(value)))

    def get(self, db, kind, key):
        row = db.execute("SELECT data FROM objects WHERE kind=? AND id=?", (kind, key)).fetchone()
        if row is None:
            raise WorkflowError(f"Unknown {kind}: {key}")
        return json.loads(row[0])

    def list(self, db, kind, run_id):
        return [json.loads(row[0]) for row in db.execute(
            "SELECT data FROM objects WHERE kind=? AND run_id=? ORDER BY rowid", (kind, run_id))]

    def list_jobs(self, db, run_id, *, attempt_id=None, check_id=None, statuses=None):
        """Load only jobs that match the requested run and optional job fields."""
        query, values, statuses = _job_filter_query(run_id, attempt_id, check_id, statuses)
        try:
            return [json.loads(row[0]) for row in db.execute(query, values)]
        except sqlite3.OperationalError as exc:
            if "json_" not in str(exc).lower() and "json" not in str(exc).lower():
                raise
        return _list_jobs_fallback(db, run_id, attempt_id, check_id, statuses)

    def event(self, db, run_id, action, reason, data):
        if not isinstance(reason, str) or not reason.strip():
            raise WorkflowError("Provide a reason for the action.")
        db.execute("INSERT INTO events(run_id,time,action,reason,data) VALUES(?,?,?,?,?)",
                   (run_id, time.time(), action, reason, encode(data)))

    def start_tool_span(self, tool_name, run_id=None):
        span_id = identifier("tool")
        with self.transaction() as db:
            db.execute(
                "INSERT INTO tool_spans(id,tool_name,run_id,started_at,outcome) VALUES(?,?,?,?,?)",
                (span_id, tool_name, run_id, time.time(), "running"),
            )
        return span_id

    def finish_tool_span(self, span_id, run_id, started_clock, outcome, error_type=None):
        finished_at = time.time()
        with self.transaction() as db:
            db.execute(
                "UPDATE tool_spans SET run_id=COALESCE(run_id,?), finished_at=?, duration_ms=?, outcome=?, error_type=? WHERE id=?",
                (run_id, finished_at, max(0, (time.perf_counter() - started_clock) * 1000), outcome, error_type, span_id),
            )


def _job_filter_query(run_id, attempt_id, check_id, statuses):
    clauses, values = ["kind='job'", "run_id=?"], [run_id]
    for field, value in (("attempt_id", attempt_id), ("check_id", check_id)):
        if value is not None:
            clauses.append(f"CASE WHEN json_valid(data) THEN json_extract(data, '$.{field}') END=?")
            values.append(value)
    statuses = tuple(statuses) if statuses else ()
    if statuses:
        clauses.append("CASE WHEN json_valid(data) THEN json_extract(data, '$.status') END IN (" + ",".join("?" for _ in statuses) + ")")
        values.extend(statuses)
    return "SELECT data FROM objects WHERE " + " AND ".join(clauses) + " ORDER BY rowid", values, statuses


def _list_jobs_fallback(db, run_id, attempt_id, check_id, statuses):
    rows = db.execute("SELECT data FROM objects WHERE kind='job' AND run_id=? ORDER BY rowid", (run_id,))
    jobs = [json.loads(row[0]) for row in rows]
    return [job for job in jobs if _job_matches(job, attempt_id, check_id, statuses)]


def _job_matches(job, attempt_id, check_id, statuses):
    return ((attempt_id is None or job.get("attempt_id") == attempt_id)
            and (check_id is None or job.get("check_id") == check_id)
            and (not statuses or job.get("status") in statuses))


@contextmanager
def sqlite_transaction(path, wal=False, write=True, recorder=None):
    db = sqlite3.connect(path, timeout=30, isolation_level=None)
    try:
        if wal:
            db.execute('PRAGMA busy_timeout=30000')
            db.execute('PRAGMA journal_mode=WAL')
        if not write:
            db.execute('PRAGMA query_only=ON')
        wait_span = recorder.span("database_wait", operation="sqlite_lock", phase="validation") if recorder and write else nullcontext()
        with wait_span:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()
