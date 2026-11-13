"""Isolated, additive SQLite storage for immutable artifacts and event heads."""

import json
from contextlib import closing
from pathlib import Path
import sqlite3
import time
from dataclasses import dataclass
from typing import Any

from .errors import ConcurrentWriteError, DigestMismatchError, ValidationError
from .identity import canonical_json, sha256_bytes, sha256_json


_CAPTURE_TRANSITIONS = {
    "begun": {"callback_running", "incomplete", "unknown_after_restart"},
    "callback_running": {"outcome_observed", "incomplete", "unknown_after_restart"},
    "outcome_observed": {"incomplete", "reconciled"},
    "incomplete": {"reconciled", "unknown_after_restart"},
    "unknown_after_restart": {"reconciled"},
    "cleanup_pending": {"incomplete"},
    "committed": set(), "reconciled": set(),
}


@dataclass(frozen=True)
class BundleHead:
    """Current stream head with revision and full event lineage identity."""

    stream: str
    revision: int
    digest: str
    parent_digest: str | None

    @property
    def event_sha256(self):
        return self.digest

    def __iter__(self):
        # Preserve the initial two-value read_head interface for early adopters.
        yield self.revision
        yield self.digest


@dataclass(frozen=True)
class BundleEvent:
    stream: str
    revision: int
    event_type: str
    payload: Any
    idempotency_key: str | None
    created_at: float
    event_sha256: str
    parent_sha256: str | None


def _ensure_parent_directory(path: Path) -> None:
    try:
        path.mkdir(parents=True)
    except FileExistsError:
        if not path.is_dir():
            raise


class BundleStore:
    """Store content-addressed bytes and append-only events in a separate database."""

    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser().resolve()
        _ensure_parent_directory(self.path.parent)
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS bundle_artifacts (
                    digest TEXT PRIMARY KEY, media_type TEXT NOT NULL, content BLOB NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS bundle_heads (
                    stream TEXT PRIMARY KEY, revision INTEGER NOT NULL, digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS bundle_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT, stream TEXT NOT NULL,
                    revision INTEGER NOT NULL, event_type TEXT NOT NULL, payload TEXT NOT NULL,
                    idempotency_key TEXT UNIQUE, request_digest TEXT,
                    event_sha256 TEXT NOT NULL, parent_sha256 TEXT, created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS bundle_authority_revocations (
                    receipt_id TEXT PRIMARY KEY, created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS bundle_authority_grants (
                    idempotency_key TEXT PRIMARY KEY, receipt_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL, request_digest TEXT NOT NULL, created_at REAL NOT NULL,
                    issuer TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS bundle_capture_operations (
                    idempotency_key TEXT PRIMARY KEY, request_sha256 TEXT NOT NULL,
                    state TEXT NOT NULL, before_artifact_sha256 TEXT NOT NULL,
                    packet_artifact_sha256 TEXT NOT NULL, after_artifact_sha256 TEXT,
                    expected_parent_sha256 TEXT, outcome TEXT NOT NULL, created_at REAL NOT NULL,
                    updated_at REAL NOT NULL, host_lease_id TEXT NOT NULL,
                    committed_event_sha256 TEXT, actor_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS bundle_capture_lease (
                    lease_id INTEGER PRIMARY KEY CHECK(lease_id=1),
                    idempotency_key TEXT NOT NULL UNIQUE, acquired_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS bundle_authority_transitions (
                    idempotency_key TEXT PRIMARY KEY, stream TEXT NOT NULL, request_digest TEXT NOT NULL,
                    receipt_id TEXT NOT NULL, principal_id TEXT NOT NULL, issuer TEXT NOT NULL,
                    event_revision INTEGER NOT NULL, event_sha256 TEXT NOT NULL, created_at REAL NOT NULL,
                    receipt_json TEXT NOT NULL, target_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS bundle_context_state (
                    namespace TEXT NOT NULL, state_key TEXT NOT NULL, value_json TEXT NOT NULL,
                    value_sha256 TEXT NOT NULL, updated_event_sha256 TEXT NOT NULL,
                    PRIMARY KEY(namespace,state_key)
                );
                CREATE TRIGGER IF NOT EXISTS bundle_events_no_update
                    BEFORE UPDATE ON bundle_events BEGIN SELECT RAISE(ABORT, 'bundle events are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS bundle_events_no_delete
                    BEFORE DELETE ON bundle_events BEGIN SELECT RAISE(ABORT, 'bundle events are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS bundle_artifacts_no_update
                    BEFORE UPDATE ON bundle_artifacts BEGIN SELECT RAISE(ABORT, 'bundle artifacts are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS bundle_artifacts_no_delete
                    BEFORE DELETE ON bundle_artifacts BEGIN SELECT RAISE(ABORT, 'bundle artifacts are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS bundle_authority_revocations_no_update
                    BEFORE UPDATE ON bundle_authority_revocations BEGIN SELECT RAISE(ABORT, 'authority revocations are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS bundle_authority_revocations_no_delete
                    BEFORE DELETE ON bundle_authority_revocations BEGIN SELECT RAISE(ABORT, 'authority revocations are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS bundle_authority_grants_no_update
                    BEFORE UPDATE ON bundle_authority_grants BEGIN SELECT RAISE(ABORT, 'authority grants are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS bundle_authority_grants_no_delete
                    BEFORE DELETE ON bundle_authority_grants BEGIN SELECT RAISE(ABORT, 'authority grants are immutable'); END;
            """)
            capture_columns = {row[1] for row in db.execute("PRAGMA table_info(bundle_capture_operations)")}
            if "actor_json" not in capture_columns:
                db.execute("ALTER TABLE bundle_capture_operations ADD COLUMN actor_json TEXT NOT NULL DEFAULT '{}'")
    def _connect(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.execute("PRAGMA busy_timeout=30000")
        return db

    def put_artifact(self, content: Any, media_type: str = "application/octet-stream") -> str:
        _require_media_type(media_type)
        raw = _artifact_bytes(content)
        digest = sha256_bytes(raw)
        with closing(self._connect()) as db:
            db.execute("INSERT OR IGNORE INTO bundle_artifacts VALUES (?, ?, ?, ?)", (digest, media_type, raw, time.time()))
            row = db.execute("SELECT content FROM bundle_artifacts WHERE digest=?", (digest,)).fetchone()
        _verify_artifact_row(row, digest)
        return digest

    def read_artifact(self, digest: str) -> bytes:
        with closing(self._connect()) as db:
            row = db.execute("SELECT content FROM bundle_artifacts WHERE digest=?", (digest,)).fetchone()
        _verify_artifact_row(row, digest, missing_message="The requested artifact is unavailable.")
        return row[0]

    def artifact_reference(self, digest: str):
        """Return a verified typed reference for stored immutable bytes."""
        from .contracts import ArtifactReference
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT media_type,content FROM bundle_artifacts WHERE digest=?", (digest,),
            ).fetchone()
        _verify_artifact_row((row[1],) if row else None, digest)
        return ArtifactReference(digest, row[0], len(row[1]))

    def read_context_state(self, namespace: str, key: str) -> Any:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT value_json,value_sha256 FROM bundle_context_state WHERE namespace=? AND state_key=?",
                (namespace, key),
            ).fetchone()
        if row is None:
            return None
        if sha256_bytes(row[0].encode("utf-8")) != row[1]:
            raise DigestMismatchError("Context state does not match its recorded digest.")
        return json.loads(row[0])

    def read_head(self, stream: str) -> BundleHead | None:
        history = self.events(stream)
        if not history:
            return None
        last = history[-1]
        return BundleHead(stream, last["revision"], last["event_sha256"], last["parent_sha256"])

    def append_event(
        self, stream: str, expected_revision: int, event_type: str, payload: Any,
        *, idempotency_key: str | None = None,
    ) -> int:
        _validate_event_input(stream, expected_revision, event_type, idempotency_key)
        payload_text = canonical_json(payload).decode("utf-8")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current, parent_digest = _event_parent(db, stream, expected_revision)
            identity, event_sha256, request_digest = _event_identity(
                stream, expected_revision, event_type, payload_text, parent_digest,
            )
            existing = _existing_event(db, idempotency_key, stream, event_type, payload_text, request_digest)
            if existing is not None:
                db.commit()
                return existing
            _require_current_revision(current, expected_revision)
            _insert_event(db, stream, expected_revision, event_type, payload_text,
                          idempotency_key, request_digest, event_sha256, parent_digest)
            db.commit()
            return expected_revision + 1
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise ConcurrentWriteError("The event conflicts with an existing append-only record.") from exc
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def events(self, stream: str, after_revision: int = 0) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT revision,event_type,payload,idempotency_key,created_at,event_sha256,parent_sha256 FROM bundle_events "
                "WHERE stream=? ORDER BY revision", (stream,),
            ).fetchall()
        events = [_event_from_row(stream, row) for row in rows]
        prior_digest = None
        for event in events:
            if event["parent_sha256"] != prior_digest:
                raise DigestMismatchError("Event parent SHA does not match its preceding event.")
            actual = sha256_json({
                "identity_version": "bundle-event-v1", "stream": stream,
                "revision": event["revision"], "event_type": event["event_type"],
                "payload": event["payload"], "parent_sha256": prior_digest,
            })
            if event["event_sha256"] != actual:
                raise DigestMismatchError("Event content does not match its recorded SHA.")
            prior_digest = actual
        return [event for event in events if event["revision"] > after_revision]

    def revoke_authority_receipt(self, receipt_id: str) -> None:
        with closing(self._connect()) as db:
            db.execute(
                "INSERT OR IGNORE INTO bundle_authority_revocations(receipt_id,created_at) VALUES(?,?)",
                (receipt_id, time.time()),
            )

    def authority_receipt_revoked(self, receipt_id: str) -> bool:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT 1 FROM bundle_authority_revocations WHERE receipt_id=?", (receipt_id,),
            ).fetchone()
        return row is not None

    def authority_grant(self, idempotency_key: str) -> dict[str, str] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT receipt_id,principal_id,request_digest FROM bundle_authority_grants WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
        return _grant_from_row(row)

    def authority_transitions(self):
        """Return immutable persisted transition evidence for trusted revalidation."""
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT idempotency_key,stream,request_digest,receipt_id,principal_id,issuer,event_revision,event_sha256,receipt_json,target_json FROM bundle_authority_transitions ORDER BY created_at,idempotency_key",
            ).fetchall()
        return [
            {"idempotency_key": row[0], "stream": row[1], "request_digest": row[2], "receipt_id": row[3],
             "principal_id": row[4], "issuer": row[5], "event_revision": row[6],
             "event_sha256": row[7], "receipt": json.loads(row[8]), "target": json.loads(row[9])}
            for row in rows
        ]

    def resolve_authority_grant(self, idempotency_key: str, receipt_id: str, *, fresh_admission) -> dict[str, str]:
        """Atomically check revocation and reuse or append one exact grant."""
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT receipt_id,principal_id,request_digest,issuer FROM bundle_authority_grants WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
            permission = "read" if prior else "write"
            current = fresh_admission(permission)
            principal_id = current["principal_id"]
            issuer = current["issuer"]
            request_digest = current["request_digest"]
            if db.execute("SELECT 1 FROM bundle_authority_revocations WHERE receipt_id=?", (receipt_id,)).fetchone():
                raise ConcurrentWriteError("A revoked receipt cannot receive or replay an authority grant.")
            if prior:
                if prior[0] != receipt_id or prior[1] != principal_id or prior[2] != request_digest or prior[3] != issuer:
                    raise ConcurrentWriteError("The idempotency key already names another authority grant.")
                result = {"receipt_id": prior[0], "principal_id": prior[1], "request_digest": prior[2], "issuer": prior[3], "permission": "read", "replayed": True}
            else:
                db.execute(
                    "INSERT INTO bundle_authority_grants(idempotency_key,receipt_id,principal_id,request_digest,created_at,issuer) VALUES(?,?,?,?,?,?)",
                    (idempotency_key, receipt_id, principal_id, request_digest, time.time(), issuer),
                )
                result = {"receipt_id": receipt_id, "principal_id": principal_id, "request_digest": request_digest, "issuer": issuer, "permission": "write", "replayed": False}
            db.commit()
            return result
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def begin_capture(self, key, request, before_sha, packet_sha, expected_parent, host_lease_id, actor):
        request_sha = sha256_json(request)
        actor_text = canonical_json(actor).decode("utf-8")
        now = time.time()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT idempotency_key FROM bundle_capture_lease WHERE lease_id=1").fetchone()
            if current is not None:
                raise ConcurrentWriteError("Another logical edit owns the workspace capture lease.")
            db.execute(
                "INSERT INTO bundle_capture_operations(idempotency_key,request_sha256,state,before_artifact_sha256,packet_artifact_sha256,after_artifact_sha256,expected_parent_sha256,outcome,created_at,updated_at,host_lease_id,committed_event_sha256,actor_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL,?)",
                (key, request_sha, "begun", before_sha, packet_sha, None, expected_parent, "{}", now, now, host_lease_id, actor_text),
            )
            db.execute("INSERT INTO bundle_capture_lease VALUES(1,?,?)", (key, now))
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def set_capture_state(self, key, state, after_sha, outcome):
        _validate_capture_update(key, state, after_sha, outcome)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT state FROM bundle_capture_operations WHERE idempotency_key=?", (key,)).fetchone()
            if current is None or state not in _CAPTURE_TRANSITIONS.get(current[0], set()):
                raise ConcurrentWriteError("The capture journal state transition is not permitted.")
            if state in {"callback_running", "outcome_observed"} and db.execute(
                "SELECT 1 FROM bundle_capture_lease WHERE idempotency_key=?", (key,),
            ).fetchone() is None:
                raise ConcurrentWriteError("An active durable capture lease is required for this journal state.")
            cursor = db.execute(
                "UPDATE bundle_capture_operations SET state=?,after_artifact_sha256=COALESCE(?,after_artifact_sha256),outcome=?,updated_at=? WHERE idempotency_key=? AND state=?",
                (state, after_sha, canonical_json(outcome).decode("utf-8"), time.time(), key, current[0]),
            )
            if cursor.rowcount != 1:
                raise ValidationError("The capture journal entry is unavailable.")
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def capture_operation(self, key):
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT request_sha256,state,before_artifact_sha256,packet_artifact_sha256,after_artifact_sha256,expected_parent_sha256,outcome,actor_json,host_lease_id,committed_event_sha256 FROM bundle_capture_operations WHERE idempotency_key=?",
                (key,),
            ).fetchone()
        return _capture_from_row(key, row)

    def commit_capture(self, key, after_sha, outcome):
        _validate_capture_outcome("cleanup_pending", after_sha, outcome)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = _capture_row_for_publication(db, key, after_sha, outcome)
            _publish_capture_event(db, key, row, after_sha, outcome)
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()


    def finish_capture_cleanup(self, key):
        """Mark publication complete only after the host lease is released."""
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state,committed_event_sha256 FROM bundle_capture_operations WHERE idempotency_key=?",
                (key,),
            ).fetchone()
            if row is None or row[0] != "cleanup_pending" or not row[1]:
                raise ConcurrentWriteError("Capture cleanup is not pending for a published event.")
            cursor = db.execute(
                "UPDATE bundle_capture_operations SET state='committed',updated_at=? WHERE idempotency_key=? AND state='cleanup_pending'",
                (time.time(), key),
            )
            if cursor.rowcount != 1:
                raise ConcurrentWriteError("Capture cleanup state changed concurrently.")
            db.execute("DELETE FROM bundle_capture_lease WHERE idempotency_key=?", (key,))
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def release_capture_lease(self, key):
        with closing(self._connect()) as db:
            db.execute("DELETE FROM bundle_capture_lease WHERE idempotency_key=?", (key,))

    def resolve_authority_transition(
        self, *, idempotency_key, receipt_id, stream, expected_revision,
        expected_head_sha256, event_type, payload,
        fresh_admission, receipt_payload, target_payload, state_writes=(),
    ):
        """Check current admission, grant, event, and head under one local transaction."""
        payload_text = canonical_json(payload).decode("utf-8")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            prior = _select_one(
                db,
                "SELECT stream,request_digest,receipt_id,principal_id,issuer,event_revision,event_sha256,receipt_json,target_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                idempotency_key,
            )
            permission = "read" if prior else "write"
            prior_identity = _prior_identity(prior)
            admission = fresh_admission(permission, prior_identity)
            if prior:
                result = _resolve_completed_transition(
                    db, prior, admission, stream, request_digest=admission["request_digest"],
                    receipt_id=receipt_id, event_type=event_type, payload_text=payload_text,
                    receipt_payload=receipt_payload, target_payload=target_payload,
                    idempotency_key=idempotency_key,
                )
                db.commit()
                return result
            result = _publish_new_transition(
                db, admission, stream, expected_revision, expected_head_sha256, receipt_id,
                event_type, payload, payload_text, idempotency_key, receipt_payload,
                target_payload, state_writes,
            )
            db.commit()
            return result
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise ConcurrentWriteError("The transition conflicts with durable state.") from exc
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()


def _capture_row_for_publication(db, key, after_sha, outcome):
    row = db.execute(
        "SELECT state,expected_parent_sha256,before_artifact_sha256,packet_artifact_sha256,actor_json,outcome FROM bundle_capture_operations WHERE idempotency_key=?",
        (key,),
    ).fetchone()
    if row is None or row[0] != "outcome_observed":
        raise ConcurrentWriteError("Capture outcome is not ready for commit.")
    _require_matching_capture_outcome(row, after_sha, outcome)
    _require_capture_lease(db, key)
    _verify_capture_artifacts(db, _capture_artifact_digests(after_sha, row[2], row[3], outcome))
    _require_capture_parent(db, row[1])
    return row


def _require_matching_capture_outcome(row, after_sha, outcome):
    if json.loads(row[5]) != outcome or after_sha != outcome["workspace_artifact_sha256"]:
        raise ConcurrentWriteError("Published capture outcome must match its observed journal state.")


def _require_capture_lease(db, key):
    if db.execute("SELECT 1 FROM bundle_capture_lease WHERE idempotency_key=?", (key,)).fetchone() is None:
        raise ConcurrentWriteError("The durable capture lease was lost before publication.")


def _verify_capture_artifacts(db, digests):
    for digest in digests:
        artifact = db.execute("SELECT content FROM bundle_artifacts WHERE digest=?", (digest,)).fetchone()
        _verify_artifact_row(artifact, digest)


def _capture_artifact_digests(after_sha, before_sha, packet_sha, outcome):
    values = [after_sha, before_sha, packet_sha]
    patch_sha = outcome.get("patch_artifact_sha256")
    if patch_sha is not None:
        values.append(patch_sha)
    return tuple(values)


def _require_capture_parent(db, expected_sha):
    current = db.execute("SELECT digest FROM bundle_heads WHERE stream='workspace'").fetchone()
    current_sha = current[0] if current else None
    if current_sha != expected_sha:
        raise ConcurrentWriteError("The workspace head changed during capture.")


def _publish_capture_event(db, key, row, after_sha, outcome):
    current = db.execute("SELECT revision,digest FROM bundle_heads WHERE stream='workspace'").fetchone()
    revision, current_sha = current if current else (0, None)
    payload = {
        "capture_key": key, "before_artifact_sha256": row[2],
        "packet_artifact_sha256": row[3], "after_artifact_sha256": after_sha,
        "actor": json.loads(row[4]), "outcome": outcome,
    }
    payload_text = canonical_json(payload).decode("utf-8")
    _, event_sha, request_sha = _event_identity("workspace", revision, "workspace_edit_captured", payload_text, current_sha)
    capture_event_key = "capture:" + key
    _insert_event(db, "workspace", revision, "workspace_edit_captured", payload_text,
                  capture_event_key, request_sha, event_sha, current_sha)
    db.execute(
        "UPDATE bundle_capture_operations SET state='cleanup_pending',after_artifact_sha256=?,outcome=?,updated_at=?,committed_event_sha256=? WHERE idempotency_key=?",
        (after_sha, canonical_json(outcome).decode("utf-8"), time.time(), event_sha, key),
    )


def _select_one(db, statement, key):
    return db.execute(statement, (key,)).fetchone()


def _prior_identity(prior):
    if prior is None:
        return None
    return {
        "receipt_id": prior[2], "principal_id": prior[3], "issuer": prior[4],
        "request_digest": prior[1], "receipt": json.loads(prior[7]),
        "target": json.loads(prior[8]), "event_revision": prior[5], "event_sha256": prior[6],
    }


def _resolve_completed_transition(db, prior, admission, stream, *, request_digest, receipt_id,
                                  event_type, payload_text, receipt_payload, target_payload,
                                  idempotency_key):
    principal_id, issuer = admission["principal_id"], admission["issuer"]
    if prior[:5] != (stream, request_digest, receipt_id, principal_id, issuer):
        raise ConcurrentWriteError("The idempotency key names another authority transition.")
    if json.loads(prior[7]) != receipt_payload or json.loads(prior[8]) != target_payload:
        raise ConcurrentWriteError("A retry must preserve the original receipt and exact target.")
    _require_current_read(db, admission)
    row = _completed_event_row(db, prior, stream, event_type, payload_text)
    grant = _select_one(
        db, "SELECT receipt_id,principal_id,request_digest,issuer FROM bundle_authority_grants WHERE idempotency_key=?",
        idempotency_key,
    )
    if grant != (receipt_id, principal_id, request_digest, issuer):
        raise ConcurrentWriteError("The completed authority grant does not match its transition.")
    event = _event_from_row(stream, (row[0], row[1], row[2], row[3], row[4], row[5], row[6]))
    return {"replayed": True, "admission": admission, "event": event}


def _require_current_read(db, admission):
    receipt_id = admission.get("read_receipt_id")
    if not isinstance(receipt_id, str) or not receipt_id.strip():
        raise ConcurrentWriteError("A historical retry needs a distinct current read receipt.")
    if db.execute("SELECT 1 FROM bundle_authority_revocations WHERE receipt_id=?", (receipt_id,)).fetchone():
        raise ConcurrentWriteError("A revoked current read receipt cannot read a completed result.")


def _completed_event_row(db, prior, stream, event_type, payload_text):
    row = db.execute(
        "SELECT revision,event_type,payload,idempotency_key,created_at,event_sha256,parent_sha256 FROM bundle_events WHERE stream=? AND revision=?",
        (stream, prior[5]),
    ).fetchone()
    if row is None or row[5] != prior[6] or row[1] != event_type or row[2] != payload_text:
        raise ConcurrentWriteError("The completed transition record does not match its request.")
    return row


def _publish_new_transition(db, admission, stream, expected_revision, expected_head_sha256,
                            receipt_id, event_type, payload, payload_text, idempotency_key,
                            receipt_payload, target_payload, state_writes):
    if db.execute("SELECT 1 FROM bundle_authority_revocations WHERE receipt_id=?", (receipt_id,)).fetchone():
        raise ConcurrentWriteError("A revoked receipt cannot authorize a new transition.")
    current_revision, current_sha = _read_head(db, stream)
    if (current_revision, current_sha) != (expected_revision, expected_head_sha256):
        raise ConcurrentWriteError("The authority transition parent is stale.")
    revision = expected_revision + 1
    event_sha = _insert_authority_event(
        db, stream, expected_revision, event_type, payload_text, idempotency_key,
        admission["request_digest"], current_sha,
    )
    _insert_authority_grant(db, idempotency_key, receipt_id, admission)
    _insert_transition_record(
        db, idempotency_key, stream, admission, receipt_id, revision, event_sha,
        receipt_payload, target_payload,
    )
    _apply_context_writes(db, state_writes, event_sha)
    event = _new_event(stream, revision, event_type, payload, idempotency_key, event_sha, current_sha)
    return {"replayed": False, "admission": admission, "event": event}


def _read_head(db, stream):
    row = db.execute("SELECT revision,digest FROM bundle_heads WHERE stream=?", (stream,)).fetchone()
    return row if row else (0, None)


def _insert_authority_event(db, stream, revision, event_type, payload_text, key, request_digest, parent_sha):
    _, event_sha, _ = _event_identity(stream, revision, event_type, payload_text, parent_sha)
    _insert_event(db, stream, revision, event_type, payload_text, key, request_digest, event_sha, parent_sha)
    return event_sha


def _insert_authority_grant(db, key, receipt_id, admission):
    db.execute(
        "INSERT INTO bundle_authority_grants(idempotency_key,receipt_id,principal_id,request_digest,created_at,issuer) VALUES(?,?,?,?,?,?)",
        (key, receipt_id, admission["principal_id"], admission["request_digest"], time.time(), admission["issuer"]),
    )


def _insert_transition_record(db, key, stream, admission, receipt_id, revision, event_sha,
                              receipt_payload, target_payload):
    db.execute(
        "INSERT INTO bundle_authority_transitions VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (key, stream, admission["request_digest"], receipt_id, admission["principal_id"], admission["issuer"],
         revision, event_sha, time.time(), canonical_json(receipt_payload).decode("utf-8"),
         canonical_json(target_payload).decode("utf-8")),
    )


def _new_event(stream, revision, event_type, payload, key, event_sha, parent_sha):
    return {"stream": stream, "revision": revision, "event_type": event_type, "payload": payload,
            "idempotency_key": key, "created_at": time.time(), "event_sha256": event_sha,
            "parent_sha256": parent_sha}


def _require_media_type(media_type):
    if not isinstance(media_type, str) or not media_type.strip():
        raise ValidationError("Provide an artifact media type.")


def _artifact_bytes(content):
    return content if isinstance(content, bytes) else canonical_json(content)


def _verify_artifact_row(row, digest, missing_message="Stored artifact bytes do not match their digest."):
    if row is None:
        raise DigestMismatchError(missing_message)
    if sha256_bytes(row[0]) != digest:
        raise DigestMismatchError("Stored artifact bytes do not match their digest.")


def _validate_event_input(stream, expected_revision, event_type, idempotency_key=None):
    if not all(isinstance(value, str) and value.strip() for value in (stream, event_type)):
        raise ValidationError("Provide an event stream and type.")
    if type(expected_revision) is not int or expected_revision < 0:
        raise ValidationError("Expected revision must be a non-negative integer.")
    if idempotency_key is not None and (not isinstance(idempotency_key, str) or not idempotency_key.strip()):
        raise ValidationError("An idempotency key must be non-empty text when provided.")


def _event_parent(db, stream, expected_revision):
    head = db.execute("SELECT revision FROM bundle_heads WHERE stream=?", (stream,)).fetchone()
    current = head[0] if head else 0
    if expected_revision > current:
        raise ConcurrentWriteError(f"Expected revision {expected_revision}, found {current}.")
    if expected_revision == 0:
        return current, None
    row = db.execute(
        "SELECT event_sha256 FROM bundle_events WHERE stream=? AND revision=?",
        (stream, expected_revision),
    ).fetchone()
    if row is None:
        raise ConcurrentWriteError("The expected parent event is unavailable.")
    return current, row[0]


def _event_identity(stream, expected_revision, event_type, payload_text, parent_digest):
    next_revision = expected_revision + 1
    identity = {
        "identity_version": "bundle-event-v1", "stream": stream,
        "revision": next_revision, "event_type": event_type,
        "payload": json.loads(payload_text), "parent_sha256": parent_digest,
    }
    event_sha256 = sha256_json(identity)
    request_digest = sha256_json({**identity, "expected_revision": expected_revision})
    return identity, event_sha256, request_digest


def _event_from_row(stream, row):
    revision, event_type, payload_text, key, created_at, event_sha, parent_sha = row
    payload = json.loads(payload_text)
    return {
        "stream": stream, "revision": revision, "event_type": event_type,
        "payload": payload, "idempotency_key": key, "created_at": created_at,
        "event_sha256": event_sha, "parent_sha256": parent_sha,
    }


def _grant_from_row(row):
    if row is None:
        return None
    receipt_id, principal_id, request_digest = row[:3]
    return {
        "receipt_id": receipt_id,
        "principal_id": principal_id,
        "request_digest": request_digest,
    }


def _capture_from_row(key, row):
    if row is None:
        return None
    from .capture import CaptureJournal, CaptureState
    request_sha, state, before_sha, packet_sha, after_sha, parent_sha, outcome, actor, host_lease_id, event_sha = row
    return CaptureJournal(key, request_sha, CaptureState(state), before_sha, packet_sha, after_sha, parent_sha, json.loads(outcome), json.loads(actor), host_lease_id, event_sha)


def _validate_capture_outcome(state, after_sha, outcome):
    if state == "callback_running":
        _validate_running_capture(after_sha, outcome)
        return
    _validate_observed_capture(state, after_sha, outcome)


def _validate_running_capture(after_sha, outcome):
    if after_sha is not None or outcome != {}:
        raise ValidationError("A running capture has no observed outcome yet.")


def _validate_observed_capture(state, after_sha, outcome):
    allowed = _capture_outcome_categories()
    if state not in allowed or not isinstance(outcome, dict):
        raise ValidationError("Capture state and outcome are not a supported pair.")
    category = outcome.get("category")
    if category not in allowed[state] or not _is_sha256_text(after_sha):
        raise ValidationError("Capture outcomes need a fixed category and observed artifact digest.")
    _validate_capture_patch(category, outcome)
    if outcome != _expected_capture_outcome(category, after_sha, outcome):
        raise ValidationError("Capture outcomes cannot persist callback data or arbitrary labels.")


def _capture_outcome_categories():
    return {
        "outcome_observed": {"completed"},
        "incomplete": {"callback_error", "lease_lost", "capture_conflict"},
        "unknown_after_restart": {"unknown_after_restart"},
        "reconciled": {"observed_gap"},
        "cleanup_pending": {"completed"},
    }


def _validate_capture_patch(category, outcome):
    patch = outcome.get("patch_sha256")
    if patch is not None and (category != "completed" or not _is_sha256_text(patch)):
        raise ValidationError("Capture patch identity must be a SHA-256 digest.")
    artifact = outcome.get("patch_artifact_sha256")
    if artifact is not None and (artifact != patch or not _is_sha256_text(artifact)):
        raise ValidationError("Capture patch artifact must be its exact immutable patch digest.")


def _expected_capture_outcome(category, after_sha, outcome):
    expected = {"category": category, "workspace_artifact_sha256": after_sha}
    if outcome.get("patch_sha256") is not None:
        expected["patch_sha256"] = outcome["patch_sha256"]
    if outcome.get("patch_artifact_sha256") is not None:
        expected["patch_artifact_sha256"] = outcome["patch_artifact_sha256"]
    return expected


def _validate_capture_update(key, state, after_sha, outcome):
    if not isinstance(state, str) or not isinstance(key, str) or not key.strip():
        raise ValidationError("Capture state updates need a valid key and state.")
    _validate_capture_outcome(state, after_sha, outcome)


def _is_sha256_text(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _apply_context_writes(db, writes, event_sha):
    for item in writes:
        if not isinstance(item, (tuple, list)) or len(item) != 3:
            raise ValidationError("Context state writes use namespace, key, and JSON value triples.")
        namespace, key, value = item
        if not all(isinstance(part, str) and part.strip() for part in (namespace, key)):
            raise ValidationError("Context state write namespace and key must be non-empty text.")
        value_text = canonical_json(_validated_context_references(db, value)).decode("utf-8")
        value_sha = sha256_bytes(value_text.encode("utf-8"))
        db.execute(
            "INSERT INTO bundle_context_state VALUES(?,?,?,?,?) ON CONFLICT(namespace,state_key) DO UPDATE SET value_json=excluded.value_json,value_sha256=excluded.value_sha256,updated_event_sha256=excluded.updated_event_sha256",
            (namespace, key, value_text, value_sha, event_sha),
        )


def _validated_context_references(db, value):
    from .identity import RecordRef
    _require_context_envelope(value)
    record_ref = RecordRef.from_value(value["record_ref"])
    reference = value["artifact_ref"]
    artifact_ref = _context_artifact_reference(reference)
    row = _read_context_artifact(db, artifact_ref)
    record, envelope = _decode_context_record(row[1])
    _match_context_record(record, envelope, row[1], record_ref)
    return {"record_ref": record_ref.to_mapping(), "artifact_ref": reference}


def _require_context_envelope(value):
    if not isinstance(value, dict) or set(value) != {"record_ref", "artifact_ref"}:
        raise ValidationError("Context writes must store an exact record and immutable artifact reference.")


def _context_artifact_reference(value):
    if not isinstance(value, dict) or set(value) != {"digest", "media_type", "byte_length"}:
        raise ValidationError("Context writes need a complete artifact reference.")
    from .contracts import ArtifactReference
    return ArtifactReference(**value)


def _read_context_artifact(db, reference):
    row = db.execute(
        "SELECT media_type,content FROM bundle_artifacts WHERE digest=?", (reference.digest,),
    ).fetchone()
    if row is None or row[0] != reference.media_type or len(row[1]) != reference.byte_length:
        raise DigestMismatchError("Context artifact reference does not match stored immutable bytes.")
    _verify_artifact_row((row[1],), reference.digest)
    return row


def _decode_context_record(raw):
    from .identity import parse_json_strict
    if not raw.startswith(b"{"):
        raise DigestMismatchError("Canonical state artifacts must contain their pinned record envelope.")
    envelope = parse_json_strict(raw)
    if not isinstance(envelope, dict) or set(envelope) != {"id", "revision", "kind", "schema_version", "body"}:
        raise DigestMismatchError("State artifact record identity does not match its pinned reference.")
    from .identity import CanonicalRecord
    return CanonicalRecord(**envelope), envelope


def _match_context_record(record, envelope, raw, record_ref):
    from .identity import canonical_json
    if record.reference() != record_ref or canonical_json(envelope) != raw:
        raise DigestMismatchError("State artifact record identity does not match its pinned reference.")


def _existing_event(db, key, stream, event_type, payload_text, request_digest):
    if key is None:
        return None
    prior = _select_one(
        db, "SELECT stream, revision, event_type, payload, request_digest FROM bundle_events WHERE idempotency_key=?", key,
    )
    if prior is None:
        return None
    if not _event_request_matches(prior, stream, event_type, payload_text, request_digest):
        raise ConcurrentWriteError("The idempotency key names a different operation.")
    return prior[1]


def _event_request_matches(prior, stream, event_type, payload_text, request_digest):
    return (
        prior[0] == stream
        and prior[2] == event_type
        and prior[3] == payload_text
        and prior[4] == request_digest
    )


def _require_current_revision(current, expected_revision):
    if current != expected_revision:
        raise ConcurrentWriteError(f"Expected revision {expected_revision}, found {current}.")


def _insert_event(db, stream, expected_revision, event_type, payload_text, key, request_digest, event_sha256, parent_digest):
    revision = expected_revision + 1
    db.execute(
        "INSERT INTO bundle_events(stream,revision,event_type,payload,idempotency_key,request_digest,event_sha256,parent_sha256,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
        (stream, revision, event_type, payload_text, key, request_digest, event_sha256, parent_digest, time.time()),
    )
    db.execute(
        "INSERT INTO bundle_heads(stream,revision,digest) VALUES(?,?,?) "
        "ON CONFLICT(stream) DO UPDATE SET revision=excluded.revision,digest=excluded.digest",
        (stream, revision, event_sha256),
    )
