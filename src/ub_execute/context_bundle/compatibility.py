"""Fail-closed compatibility barrier for the installed 0.6 legacy Store."""

from dataclasses import dataclass
from contextlib import closing
from pathlib import Path
import re
import sqlite3

from .errors import ValidationError


@dataclass(frozen=True)
class LegacyBarrierResult:
    error: str
    profile_tables_separate: bool


_PROFILE_TABLE_DDL = {
    "context_records": "CREATE TABLE context_records(record_id TEXT PRIMARY KEY, record_json TEXT NOT NULL)",
    "context_events": "CREATE TABLE context_events(event_id TEXT PRIMARY KEY, event_json TEXT NOT NULL)",
    "context_tool_spans": "CREATE TABLE context_tool_spans(span_id TEXT PRIMARY KEY, span_json TEXT NOT NULL)",
}
_PROFILE_TABLE_COLUMNS = {
    "context_records": (("record_id", "TEXT", 0, 1), ("record_json", "TEXT", 1, 0)),
    "context_events": (("event_id", "TEXT", 0, 1), ("event_json", "TEXT", 1, 0)),
    "context_tool_spans": (("span_id", "TEXT", 0, 1), ("span_json", "TEXT", 1, 0)),
}
_LEGACY_VIEW_DDL = {
    "objects": "CREATE VIEW objects AS SELECT '' AS kind,'' AS id,'' AS run_id,'' AS data FROM context_records WHERE 0",
    "events": "CREATE VIEW events AS SELECT 0 AS sequence,'' AS run_id,0.0 AS time,'' AS action,'' AS reason,'' AS data FROM context_events WHERE 0",
    "tool_spans": "CREATE VIEW tool_spans AS SELECT '' AS id,'' AS tool_name,'' AS run_id,0.0 AS started_at,0.0 AS finished_at,0.0 AS duration_ms,'' AS outcome,'' AS error_type FROM context_tool_spans WHERE 0",
}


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
        _validate_reserved_objects(db)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("BEGIN IMMEDIATE")
        try:
            _validate_reserved_objects(db)
            for ddl in _PROFILE_TABLE_DDL.values():
                db.execute(ddl.replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1))
            for ddl in _LEGACY_VIEW_DDL.values():
                db.execute(ddl.replace("CREATE VIEW ", "CREATE VIEW IF NOT EXISTS ", 1))
            _verify_legacy_index_refusal(db)
            if not _profile_tables_separate_tx(db):
                raise ValidationError("The legacy barrier did not install separate profile tables and views.")
            db.commit()
        except Exception:
            db.rollback()
            raise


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
        return _profile_tables_separate_tx(db)


def _validate_reserved_objects(db):
    for name, object_type, sql in db.execute(
        "SELECT name,type,sql FROM sqlite_master WHERE name IN "
        "('context_records','context_events','context_tool_spans','objects','events','tool_spans','objects_run')"
    ):
        if name == "objects_run":
            raise ValidationError("A reserved legacy index name already exists.")
        if name in _PROFILE_TABLE_DDL:
            _validate_profile_table(db, name, object_type)
        elif name in _LEGACY_VIEW_DDL:
            _validate_legacy_view(name, object_type, sql)


def _validate_profile_table(db, name, object_type):
    if object_type != "table":
        raise ValidationError("A reserved profile table name has a conflicting SQLite object.")
    actual_rows = []
    for row in db.execute(f'PRAGMA table_info("{name}")'):
        column_name = row[1]
        column_type = row[2].upper()
        not_null = row[3]
        primary_key = row[5]
        actual_rows.append((column_name, column_type, not_null, primary_key))
    actual = tuple(actual_rows)
    if actual != _PROFILE_TABLE_COLUMNS[name]:
        raise ValidationError("A reserved profile table has an incompatible definition.")


def _validate_legacy_view(name, object_type, sql):
    if object_type != "view" or _normalize_sql(sql) != _normalize_sql(_LEGACY_VIEW_DDL[name]):
        raise ValidationError("A reserved legacy name has a conflicting SQLite object.")


def _normalize_sql(sql):
    return re.sub(r"\s+", " ", sql.strip()).lower()


def _verify_legacy_index_refusal(db):
    try:
        db.execute("CREATE INDEX objects_run ON objects(run_id,kind)")
    except sqlite3.OperationalError as exc:
        if "views may not be indexed" not in str(exc):
            raise ValidationError("The legacy schema barrier failed with an unexpected SQLite error.") from exc
        return
    raise ValidationError("The legacy Store index was unexpectedly allowed on the context profile.")


def _profile_tables_separate_tx(db):
    profile = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    reserved = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='view'")}
    return set(_PROFILE_TABLE_DDL) <= profile and set(_LEGACY_VIEW_DDL) <= reserved
