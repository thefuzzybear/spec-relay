"""Fail-closed compatibility barrier for the installed 0.6 legacy Store."""

from dataclasses import dataclass
from contextlib import closing
from pathlib import Path
import sqlite3

from .errors import ValidationError


@dataclass(frozen=True)
class LegacyBarrierResult:
    error: str
    profile_tables_separate: bool


def install_legacy_barrier(path: str | Path) -> None:
    """Install reserved read-only names that make legacy index setup fail first.

    The old Store creates its workspace before opening SQLite. Callers must run
    this barrier during isolated-profile provisioning before passing that path
    to old Runtime code. It is cooperative API compatibility, not sandboxing.
    """
    db_path = Path(path).expanduser().resolve()
    if not db_path.is_file():
        raise ValidationError("Create the isolated context database before installing its barrier.")
    with closing(sqlite3.connect(db_path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE IF NOT EXISTS context_records(record_id TEXT PRIMARY KEY, record_json TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS context_events(event_id TEXT PRIMARY KEY, event_json TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS context_tool_spans(span_id TEXT PRIMARY KEY, span_json TEXT NOT NULL)")
        db.execute("CREATE VIEW IF NOT EXISTS objects AS SELECT '' AS kind,'' AS id,'' AS run_id,'' AS data FROM context_records WHERE 0")
        db.execute("CREATE VIEW IF NOT EXISTS events AS SELECT 0 AS sequence,'' AS run_id,0.0 AS time,'' AS action,'' AS reason,'' AS data FROM context_events WHERE 0")
        db.execute("CREATE VIEW IF NOT EXISTS tool_spans AS SELECT '' AS id,'' AS tool_name,'' AS run_id,0.0 AS started_at,0.0 AS finished_at,0.0 AS duration_ms,'' AS outcome,'' AS error_type FROM context_tool_spans WHERE 0")
        db.commit()


def verify_legacy_barrier(path: str | Path) -> LegacyBarrierResult:
    """Verify the real pinned legacy index statement hits the view barrier."""
    db_path = Path(path).expanduser().resolve()
    try:
        with closing(sqlite3.connect(db_path)) as db:
            db.execute("CREATE INDEX objects_run ON objects(run_id,kind)")
    except sqlite3.OperationalError as exc:
        message = str(exc)
        if "views may not be indexed" not in message:
            raise ValidationError("The legacy schema barrier failed with an unexpected SQLite error.") from exc
        return LegacyBarrierResult(message, _profile_tables_separate(db_path))
    raise ValidationError("The legacy Store index was unexpectedly allowed on the context profile.")


def _profile_tables_separate(path):
    with closing(sqlite3.connect(path)) as db:
        profile = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        reserved = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='view'")}
    return {"context_records", "context_events", "context_tool_spans"} <= profile and {"objects", "events", "tool_spans"} <= reserved
