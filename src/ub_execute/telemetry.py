"""Opt-in performance records in a separate, privacy-limited database."""

from contextlib import closing, contextmanager
import math
import re
import sqlite3
import time
import uuid
from pathlib import Path


CATEGORIES = frozenset({"operation", "validation", "database_wait", "queue", "command", "release"})
SAFE_FIELDS = frozenset({"release", "operation", "phase", "correlation_id", "task_id", "check_id", "tool"})
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.:/-]{1,96}$")
_SAFE_CORRELATION = re.compile(r"^(?:[a-f0-9]{16,64}|tool-[a-f0-9]{16})$")
_SAFE_IDENTIFIER = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_SAFE_RELEASE = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+$")
_SAFE_PHASES = {"red", "green", "quality", "release", "validation", "command"}


class SpanToken:
    """Mutable outcome marker for non-exceptional failures such as rejected evidence."""

    def __init__(self, span_id):
        self.id = span_id
        self.outcome = None

    def mark_failed(self):
        self.outcome = "failed"


def _safe_metadata_value(key, value):
    if not isinstance(value, str):
        return False
    if key == "correlation_id":
        return bool(_SAFE_CORRELATION.fullmatch(value))
    if key == "release":
        return bool(_SAFE_RELEASE.fullmatch(value))
    if key == "phase":
        return value in _SAFE_PHASES
    return key in {"operation", "task_id", "check_id", "tool"} and bool(_SAFE_IDENTIFIER.fullmatch(value))


def _safe_metadata(values):
    return {key: value for key, value in (values or {}).items()
            if key in SAFE_FIELDS and _safe_metadata_value(key, value)}


class Recorder:
    """Record only allowlisted timing metadata when enabled."""

    def __init__(self, store, enabled=False):
        self.path = Path(store.root) / "performance.sqlite3"
        self.enabled = bool(enabled)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=0.05)
        db.execute("PRAGMA busy_timeout=50")
        db.execute("CREATE TABLE IF NOT EXISTS spans (sequence INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE, run_id TEXT, category TEXT, started_at REAL, duration_ms REAL, outcome TEXT, metadata TEXT, error_type TEXT, correlation_id TEXT, operation TEXT)")
        columns = {row[1] for row in db.execute("PRAGMA table_info(spans)")}
        missing = {"error_type", "correlation_id", "operation"} - columns
        for column in missing:
            db.execute(f"ALTER TABLE spans ADD COLUMN {column} TEXT")
        if missing:
            _backfill_correlation_columns(db)
        db.execute("CREATE INDEX IF NOT EXISTS spans_correlation_lookup ON spans(correlation_id,run_id,operation)")
        return db

    def _release_metadata(self, metadata):
        fields = _safe_metadata(metadata)
        fields.setdefault("correlation_id", uuid.uuid4().hex)
        try:
            from . import __version__
            if _SAFE_RELEASE.fullmatch(__version__):
                fields.setdefault("release", __version__)
        except Exception:
            pass
        return fields

    def _start(self, span_id, category, run_id, started_at, fields):
        db = None
        try:
            db = self._connect()
            safe_run = run_id if isinstance(run_id, str) and _SAFE_VALUE.fullmatch(run_id) else None
            db.execute("INSERT INTO spans(id,run_id,category,started_at,duration_ms,outcome,metadata,error_type,correlation_id,operation) VALUES(?,?,?,?,NULL,'running',?,NULL,?,?)",
                       (span_id, safe_run, category, started_at, _encode(fields),
                        fields.get("correlation_id"), fields.get("operation")))
            db.commit()
            return db
        except Exception:
            if db:
                db.close()
            return None

    @contextmanager
    def span(self, category, run_id=None, **metadata):
        if not self.enabled or category not in CATEGORIES:
            yield None
            return
        try:
            span_id = uuid.uuid4().hex
            fields = self._release_metadata(metadata)
            started_at = time.time()
            started_clock = time.monotonic()
            db = self._start(span_id, category, run_id, started_at, fields)
        except Exception:
            yield None
            return
        token = SpanToken(span_id)
        try:
            yield token
        except BaseException as exc:
            self._finish(db, span_id, started_clock, "failed", type(exc).__name__)
            raise
        else:
            self._finish(db, span_id, started_clock, token.outcome or "succeeded", None)

    @contextmanager
    def span_since(self, category, started_clock, run_id=None, **metadata):
        """Record an interval whose monotonic start was passed by a parent process."""
        if not self.enabled or category not in CATEGORIES:
            yield None
            return
        try:
            span_id = uuid.uuid4().hex
            fields = self._release_metadata(metadata)
            db = self._start(span_id, category, run_id, time.time(), fields)
        except Exception:
            yield None
            return
        token = SpanToken(span_id)
        try:
            yield token
        except BaseException as exc:
            self._finish(db, span_id, started_clock, "failed", type(exc).__name__)
            raise
        else:
            self._finish(db, span_id, started_clock, token.outcome or "succeeded", None)

    @staticmethod
    def _finish(db, span_id, started_clock, outcome, error_type):
        if db is None:
            return
        try:
            elapsed = max(0.0, (time.monotonic() - started_clock) * 1000)
            # Store only a safe class name, never the exception message.
            db.execute("UPDATE spans SET duration_ms=?,outcome=?,error_type=? WHERE id=?",
                       (elapsed, outcome, error_type if error_type and _SAFE_VALUE.fullmatch(error_type) else None, span_id))
            db.commit()
        except Exception:
            pass
        finally:
            try:
                db.close()
            except Exception:
                pass



def _backfill_correlation_columns(db):
    rows = db.execute("SELECT id,metadata FROM spans WHERE correlation_id IS NULL OR operation IS NULL").fetchall()
    for span_id, metadata in rows:
        fields = _safe_metadata(_decode(metadata))
        db.execute("UPDATE spans SET correlation_id=?,operation=? WHERE id=?",
                   (fields.get("correlation_id"), fields.get("operation"), span_id))

def _encode(value):
    import json
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _page_values(after, limit):
    return max(0, int(after)), max(1, min(int(limit), 500))


def _duration_summary(db, table, where, params):
    count = db.execute(f"SELECT COUNT(duration_ms) FROM {table}{where}", params).fetchone()[0]
    condition = " AND duration_ms IS NOT NULL" if where else " WHERE duration_ms IS NOT NULL"
    base = f"SELECT duration_ms FROM {table}{where}{condition} ORDER BY duration_ms LIMIT 1 OFFSET ?"
    middle = db.execute(base, params + (max(0, (count - 1) // 2),)).fetchone()
    upper = db.execute(base, params + (max(0, math.ceil(count * .9) - 1),)).fetchone()
    return {"count": count, "p50_ms": middle[0] if middle else None, "p90_ms": upper[0] if upper else None}


def _read_telemetry_page(db_path, run_id, after, limit):
    result = {"details": [], "metrics": {"succeeded": 0, "failed": 0, "running": 0},
              "duration_summary": {"count": 0, "p50_ms": None, "p90_ms": None}, "present": False}
    if not db_path.exists():
        return result
    try:
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=0.05)) as db:
            where = " WHERE run_id=?" if run_id is not None else ""
            params = (run_id,) if run_id is not None else ()
            result["present"] = db.execute("SELECT 1 FROM spans LIMIT 1").fetchone() is not None
            rows = db.execute("SELECT sequence,id,run_id,category,started_at,duration_ms,outcome,metadata,error_type,correlation_id,operation FROM spans" + where + " ORDER BY sequence LIMIT ? OFFSET ?", params + (limit, after)).fetchall()
            for outcome, count in db.execute("SELECT outcome,COUNT(*) FROM spans" + where + " GROUP BY outcome", params):
                if outcome in result["metrics"]:
                    result["metrics"][outcome] = count
            result["duration_summary"] = _duration_summary(db, "spans", where, params)
        result["details"] = [{"sequence": row[0], "id": row[1], "run_id": row[2], "category": row[3],
                              "started_at": row[4], "duration_ms": row[5], "outcome": row[6],
                              "metadata": _decode(row[7]), "error_type": row[8],
                              "correlation_id": row[9], "operation": row[10],
                              "historical": False, "reconstructed": False} for row in rows]
    except (sqlite3.Error, OSError, ValueError):
        pass
    return result


def _read_legacy_page(store, run_id, after, limit):
    with store.read() as db:
        where = " WHERE run_id=?" if run_id is not None else ""
        params = (run_id,) if run_id is not None else ()
        spans = db.execute("SELECT id,run_id,tool_name,started_at,finished_at,duration_ms,outcome FROM tool_spans" + where + " ORDER BY started_at LIMIT ? OFFSET ?", params + (limit, after)).fetchall()
        counts = db.execute("SELECT outcome,COUNT(*) FROM tool_spans" + where + " GROUP BY outcome", params).fetchall()
        summary = _duration_summary(db, "tool_spans", where, params)
        event_where = " WHERE action='task_claimed'"
        event_params = ()
        if run_id is not None:
            event_where += " AND run_id=?"
            event_params = (run_id,)
        events = db.execute("SELECT sequence,run_id,time,action,data FROM events" + event_where + " ORDER BY sequence LIMIT ? OFFSET ?", event_params + (limit, after)).fetchall()
    return spans, counts, summary, events


def _outcome_name(value):
    if value in {"passed", "succeeded"}:
        return "succeeded"
    if value in {"failed", "error"}:
        return "failed"
    return "running"


def _correlated_legacy_ids(db_path, legacy_rows):
    ids = [row[0] for row in legacy_rows]
    if not ids or not db_path.exists():
        return set()
    placeholders = ",".join("?" for _ in ids)
    query = ("SELECT correlation_id,MIN(run_id),MIN(operation),COUNT(*) FROM spans "
             "WHERE category='operation' AND correlation_id IN (" + placeholders + ") GROUP BY correlation_id")
    try:
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=0.05)) as db:
            matches = db.execute(query, ids).fetchall()
    except (sqlite3.Error, OSError):
        return set()
    by_id = {row[0]: row for row in matches if row[3] == 1}
    return {row[0] for row in legacy_rows
            if row[0] in by_id and by_id[row[0]][1] == row[1] and by_id[row[0]][2] == row[2]}


def _legacy_details(rows, matched_ids):
    return [{"id": row[0], "run_id": row[1], "category": "operation", "operation": row[2],
             "started_at": row[3], "finished_at": row[4], "duration_ms": row[5],
             "outcome": _outcome_name(row[6]), "historical": True, "reconstructed": False}
            for row in rows if row[0] not in matched_ids]


def _dedupe_legacy_metrics(store, db_path, run_id, metrics):
    if not db_path.exists():
        return metrics
    try:
        with store.read() as db:
            db.execute("ATTACH DATABASE ? AS perf", (f"file:{db_path}?mode=ro",))
            where = " WHERE t.run_id=?" if run_id is not None else ""
            params = (run_id,) if run_id is not None else ()
            duplicates = db.execute("SELECT t.outcome,COUNT(*) FROM tool_spans t" + where +
                                    (" AND " if where else " WHERE ") +
                                    "(SELECT COUNT(*) FROM perf.spans p WHERE p.category='operation' AND p.correlation_id=t.id)=1 "
                                    "AND EXISTS (SELECT 1 FROM perf.spans p WHERE p.run_id=t.run_id AND p.category='operation' "
                                    "AND p.correlation_id=t.id AND p.operation=t.tool_name) "
                                    "GROUP BY t.outcome", params).fetchall()
        for outcome, count in duplicates:
            name = _outcome_name(outcome)
            metrics[name] = max(0, metrics[name] - count)
    except sqlite3.Error:
        pass
    return metrics


def _claim_records(claim_events):
    import json
    claims = []
    for sequence, run_id, stamp, action, raw_data in claim_events:
        try:
            attempt_id = json.loads(raw_data).get("attempt_id")
        except (TypeError, ValueError):
            continue
        if isinstance(attempt_id, str):
            claims.append({"id": attempt_id, "run_id": run_id, "sequence": sequence, "started_at": stamp})
    return claims


def _terminal_events(store, claims):
    attempt_ids = sorted({claim["id"] for claim in claims})
    if not attempt_ids:
        return {}
    placeholders = ",".join("?" for _ in attempt_ids)
    query = ("SELECT sequence,run_id,time,action,data FROM events WHERE action IN "
             "('task_submitted','task_abandoned','task_escalated') AND json_valid(data) "
             "AND json_extract(data,'$.attempt_id') IN (" + placeholders + ") ORDER BY sequence LIMIT ?")
    with store.read() as db:
        rows = db.execute(query, tuple(attempt_ids) + (len(attempt_ids) * 10,)).fetchall()
    endings = {}
    for sequence, run_id, stamp, action, raw_data in rows:
        import json
        attempt_id = json.loads(raw_data).get("attempt_id")
        endings.setdefault((run_id, attempt_id), []).append((sequence, stamp, action))
    return endings


def _pair_task_interval(claim, endings):
    interval = {"id": claim["id"], "run_id": claim["run_id"], "category": "task",
                "started_at": claim["started_at"], "historical": True, "reconstructed": True}
    terminal = next((entry for entry in endings.get((claim["run_id"], claim["id"]), [])
                     if entry[0] > claim["sequence"]), None)
    if terminal is None:
        interval.update(outcome="unknown", endpoint_missing=True)
        return interval
    sequence, finished_at, action = terminal
    interval.update(finished_at=finished_at,
                    duration_ms=max(0.0, (finished_at - claim["started_at"]) * 1000),
                    outcome="submitted" if action == "task_submitted" else "failed",
                    endpoint_missing=False)
    return interval


def _task_intervals(store, claim_events):
    claims = _claim_records(claim_events)
    endings = _terminal_events(store, claims)
    intervals = [_pair_task_interval(claim, endings) for claim in claims]
    missing = sum(item["endpoint_missing"] for item in intervals)
    return intervals, missing


def performance_report(store, run_id=None, after=0, limit=100):
    """Return paginated safe timing detail and separate outcome counts."""
    after, limit = _page_values(after, limit)
    db_path = Path(store.root) / "performance.sqlite3"
    telemetry = _read_telemetry_page(db_path, run_id, after, limit)
    metrics = dict(telemetry["metrics"])
    gaps = [{"source": "telemetry", "detail": "Telemetry is opt-in. Unrecorded intervals are unknown."}]
    try:
        spans, counts, historical_summary, events = _read_legacy_page(store, run_id, after, limit)
        for outcome, count in counts:
            metrics[_outcome_name(outcome)] += count
        metrics = _dedupe_legacy_metrics(store, db_path, run_id, metrics)
        matched_ids = _correlated_legacy_ids(db_path, spans)
        historical = _legacy_details(spans, matched_ids)
        task_intervals, missing_endpoints = _task_intervals(store, events)
        gaps.append({"source": "legacy_tool_spans", "detail": "Legacy records omit operation substeps and database wait timing."})
        if task_intervals:
            gaps.append({"source": "task_events", "detail": "Task intervals use event timestamps and are reconstructed."})
        if missing_endpoints:
            gaps.append({"source": "task_events", "detail": f"{missing_endpoints} task claim events have no matching terminal event."})
    except (sqlite3.Error, OSError, ValueError):
        historical, task_intervals = [], []
        historical_summary = {"count": 0, "p50_ms": None, "p90_ms": None}
        gaps.append({"source": "legacy_tool_spans", "detail": "Legacy timing data could not be read."})
    details = telemetry["details"] if telemetry["present"] else historical
    return {"version": 1, "metrics": metrics, "duration_summary": telemetry["duration_summary"],
            "by_category_operation": _grouped_summaries(db_path, run_id),
            "duration_scope_note": "Intervals are reported separately. Nested operation and validation spans overlap and must not be added as workflow elapsed time.",
            "historical_duration_summary": historical_summary, "details": details,
            "historical_details": historical if telemetry["present"] else [],
            "task_intervals": task_intervals, "after": after, "limit": limit,
            "next_after": after + len(details), "gaps": gaps}


def _grouped_summaries(db_path, run_id):
    if not db_path.exists():
        return []
    try:
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=0.05) as db:
            if run_id is None:
                rows = db.execute("SELECT category,operation,metadata,duration_ms,outcome FROM spans").fetchall()
            else:
                rows = db.execute("SELECT category,operation,metadata,duration_ms,outcome FROM spans WHERE run_id=?", (run_id,)).fetchall()
    except (sqlite3.Error, OSError):
        return []
    groups = {}
    for category, operation, metadata, duration, outcome in rows:
        fields = _decode(metadata)
        phase = fields.get("phase") if isinstance(fields, dict) else None
        key = (category, operation or "unspecified", phase or "unspecified")
        group = groups.setdefault(key, {"durations": [], "succeeded": 0, "failed": 0, "running": 0})
        if duration is not None:
            group["durations"].append(duration)
        if outcome in group:
            group[outcome] += 1
    return [_group_summary(key, group) for key, group in sorted(groups.items())]


def _group_summary(key, group):
    durations = sorted(group["durations"])
    middle = (len(durations) - 1) // 2
    upper = max(0, math.ceil(len(durations) * .9) - 1)
    return {"category": key[0], "operation": key[1], "phase": key[2],
            "count": len(durations), "succeeded": group["succeeded"],
            "failed": group["failed"], "running": group["running"],
            "p50_ms": durations[middle] if durations else None,
            "p90_ms": durations[upper] if durations else None}


def _decode(value):
    import json
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return {}
