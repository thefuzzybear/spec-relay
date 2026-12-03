"""Isolated, additive SQLite storage for immutable artifacts and event heads."""

import json
from contextlib import closing
from pathlib import Path
import sqlite3
import time
import uuid
from dataclasses import dataclass
from typing import Any

from .errors import ConcurrentWriteError, DigestMismatchError, ValidationError
from .identity import _canonical_json_with_limit, canonical_json, context_identity_sha256, json_value, parse_json_strict, sha256_bytes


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


@dataclass(frozen=True)
class _VerifiedStreamLineage:
    retained_events: dict[str, dict[str, Any]]
    recovery_gap_event_sha256: str | None
    recovery_gap_match_count: int


@dataclass(frozen=True)
class EventCursor:
    stream: str
    revision: int
    event_sha256: str | None

    def __post_init__(self):
        _validate_event_cursor_stream(self.stream)
        _validate_event_cursor_revision(self.revision)
        _validate_event_cursor_digest_state(self.revision, self.event_sha256)


def _validate_event_cursor_stream(stream):
    if not isinstance(stream, str) or not stream.strip():
        raise ValidationError("Event cursors need a stream and non-negative revision.")


def _validate_event_cursor_revision(revision):
    if type(revision) is not int or revision < 0:
        raise ValidationError("Event cursors need a stream and non-negative revision.")


def _validate_event_cursor_digest_state(revision, digest):
    if revision == 0 and digest is not None:
        raise ValidationError("Genesis event cursors cannot carry a digest.")
    if revision and not _is_sha256_text(digest):
        raise ValidationError("Non-genesis event cursors need the exact predecessor SHA.")


@dataclass(frozen=True)
class VerifiedEventPage:
    events: tuple[BundleEvent, ...]
    next_cursor: EventCursor
    has_more: bool
    page_chain_verified: bool = True
    start_cursor: EventCursor | None = None


@dataclass(frozen=True)
class ProfileArtifactBudgetV1:
    """A declared profile budget. It does not grant access to artifact bytes."""

    budget_id: str
    policy_sha256: str
    byte_ceiling: int
    profile_scope: str

    def __post_init__(self):
        _validate_profile_artifact_budget_identity(self.budget_id, self.policy_sha256)
        _validate_profile_artifact_budget_ceiling(self.byte_ceiling)
        _validate_profile_artifact_budget_scope(self.profile_scope)


def _validate_profile_artifact_budget_identity(budget_id, policy_sha256):
    if not _nonempty_profile_text(budget_id) or not _is_sha256_text(policy_sha256):
        raise ValidationError("Profile artifact budgets need an ID and full policy SHA.")


def _validate_profile_artifact_budget_ceiling(byte_ceiling):
    if type(byte_ceiling) is not int or byte_ceiling < 0:
        raise ValidationError("Profile artifact budgets need a non-negative byte ceiling.")


def _validate_profile_artifact_budget_scope(profile_scope):
    if not _nonempty_profile_text(profile_scope):
        raise ValidationError("Profile artifact budgets need an exact profile scope.")


@dataclass(frozen=True)
class ProfileArtifactAccessRequestV1:
    """Exact operation and artifact request sent to the composed host provider."""

    action: str
    artifact_reference: Any
    budget_id: str
    policy_sha256: str
    byte_ceiling: int
    profile_scope: str
    scope: str
    operation_id: str

    def __post_init__(self):
        from .contracts import ArtifactReference

        if self.action not in {"read", "write"}:
            raise ValidationError("Profile artifact access needs a read or write action.")
        if not isinstance(self.artifact_reference, ArtifactReference):
            raise ValidationError("Profile artifact access needs an immutable artifact reference.")
        ProfileArtifactBudgetV1(
            self.budget_id, self.policy_sha256, self.byte_ceiling, self.profile_scope,
        )
        if self.scope != "profile_artifact" or not _nonempty_profile_text(self.operation_id):
            raise ValidationError("Profile artifact access needs its fixed scope and operation ID.")


@dataclass(frozen=True)
class ProfileArtifactAdmissionV1:
    """Provider response held for the complete bounded artifact operation."""

    request: ProfileArtifactAccessRequestV1
    lease_id: str
    expires_at: float
    lease_guarantee: str


MAX_EVENT_PAGE_ROWS = 32
MAX_EVENT_PAGE_BYTES = 4 * 1024 * 1024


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
                CREATE UNIQUE INDEX IF NOT EXISTS bundle_events_stream_revision
                    ON bundle_events(stream,revision);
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
                    committed_event_sha256 TEXT, actor_json TEXT NOT NULL DEFAULT '{}',
                    capture_policy_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS bundle_capture_observations (
                    operation_key TEXT NOT NULL, sequence INTEGER NOT NULL, prior_sha256 TEXT,
                    observation_json TEXT NOT NULL, observation_sha256 TEXT NOT NULL,
                    created_at REAL NOT NULL, PRIMARY KEY(operation_key,sequence)
                );
                CREATE TABLE IF NOT EXISTS bundle_capture_lease (
                    lease_id INTEGER PRIMARY KEY CHECK(lease_id=1),
                    idempotency_key TEXT NOT NULL UNIQUE, acquired_at REAL NOT NULL,
                    lease_state TEXT NOT NULL DEFAULT 'active', recovery_lease_id TEXT
                );
                CREATE TABLE IF NOT EXISTS bundle_capture_recovery_attempt (
                    operation_key TEXT NOT NULL, generation INTEGER NOT NULL,
                    ticket_id TEXT NOT NULL UNIQUE, origin_sha256 TEXT NOT NULL,
                    inventory_sha256 TEXT NOT NULL, original_journal_version INTEGER,
                    operation_journal_version INTEGER NOT NULL, owner_nonce TEXT NOT NULL,
                    phase TEXT NOT NULL, attempt_row_version INTEGER NOT NULL,
                    published_observation_sequence INTEGER, published_event_sha256 TEXT,
                    updated_at REAL NOT NULL, PRIMARY KEY(operation_key,generation)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS bundle_capture_one_unresolved_attempt
                    ON bundle_capture_recovery_attempt(operation_key)
                    WHERE phase NOT IN ('closed_prepublication','closed_published');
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
                CREATE TRIGGER IF NOT EXISTS bundle_capture_observations_no_update
                    BEFORE UPDATE ON bundle_capture_observations BEGIN SELECT RAISE(ABORT, 'capture observations are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS bundle_capture_observations_no_delete
                    BEFORE DELETE ON bundle_capture_observations BEGIN SELECT RAISE(ABORT, 'capture observations are append-only'); END;
            """)
            capture_columns = {row[1] for row in db.execute("PRAGMA table_info(bundle_capture_operations)")}
            if "actor_json" not in capture_columns:
                db.execute("ALTER TABLE bundle_capture_operations ADD COLUMN actor_json TEXT NOT NULL DEFAULT '{}'")
            if "capture_policy_json" not in capture_columns:
                db.execute("ALTER TABLE bundle_capture_operations ADD COLUMN capture_policy_json TEXT NOT NULL DEFAULT '{}'")
            for column, declaration in (
                ("journal_version", "INTEGER NOT NULL DEFAULT 0"),
                ("observation_sequence", "INTEGER NOT NULL DEFAULT 0"),
                ("observation_sha256", "TEXT"),
            ):
                if column not in capture_columns:
                    db.execute(f"ALTER TABLE bundle_capture_operations ADD COLUMN {column} {declaration}")
            lease_columns = {row[1] for row in db.execute("PRAGMA table_info(bundle_capture_lease)")}
            if "lease_state" not in lease_columns:
                db.execute("ALTER TABLE bundle_capture_lease ADD COLUMN lease_state TEXT NOT NULL DEFAULT 'active'")
            if "recovery_lease_id" not in lease_columns:
                db.execute("ALTER TABLE bundle_capture_lease ADD COLUMN recovery_lease_id TEXT")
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
            row = db.execute("SELECT media_type,content FROM bundle_artifacts WHERE digest=?", (digest,)).fetchone()
        _verify_artifact_row((row[1],) if row else None, digest)
        if row[0] != media_type:
            raise DigestMismatchError("The artifact digest is already bound to another media type.")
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

    def read_artifact_reference(self, reference):
        """Read bytes only when the complete immutable media reference matches."""
        from .contracts import ArtifactReference
        if not isinstance(reference, ArtifactReference):
            raise ValidationError("Typed artifact reads need an immutable artifact reference.")
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT media_type,content FROM bundle_artifacts WHERE digest=?", (reference.digest,),
            ).fetchone()
        if row is None:
            raise DigestMismatchError("The requested artifact is unavailable.")
        media_type, content = row
        if (media_type, len(content)) != (reference.media_type, reference.byte_length):
            raise DigestMismatchError("Stored artifact metadata does not match its typed reference.")
        _verify_artifact_row((content,), reference.digest)
        return content

    def _prepare_profile_artifact_write(self, content, media_type, budget):
        from .contracts import ArtifactReference

        _validate_profile_artifact_budget(budget)
        _require_media_type(media_type)
        if type(content) is not bytes:
            raise ValidationError("Profile artifact writes need immutable bytes.")
        if len(content) > budget.byte_ceiling:
            raise ValidationError("Profile artifact exceeds its admitted byte ceiling.")
        reference = ArtifactReference(sha256_bytes(content), media_type, len(content))
        return content, reference

    def _write_profile_artifact(self, content, reference, budget, commit_guard):
        _validate_profile_artifact_reference(reference, budget)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT OR IGNORE INTO bundle_artifacts(digest,media_type,content,created_at) VALUES(?,?,?,?)",
                (reference.digest, reference.media_type, content, time.time()),
            )
            row = db.execute(
                "SELECT media_type,length(content),content=? FROM bundle_artifacts WHERE digest=?",
                (content, reference.digest),
            ).fetchone()
            if row is None or (row[0], row[1], row[2]) != (
                reference.media_type, reference.byte_length, 1,
            ):
                raise DigestMismatchError("Stored artifact metadata does not match the profile write.")
            commit_guard()
            db.commit()
            return reference
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _read_profile_artifact(self, reference, budget):
        _validate_profile_artifact_reference(reference, budget)
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT media_type,length(content),"
                "CASE WHEN length(content)<=? THEN substr(content,1,length(content)) ELSE NULL END "
                "FROM bundle_artifacts WHERE digest=?",
                (min(budget.byte_ceiling, db.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)), reference.digest),
            ).fetchone()
        if row is None:
            raise DigestMismatchError("The requested artifact is unavailable.")
        media_type, stored_length, content = row
        if stored_length > budget.byte_ceiling:
            raise ValidationError("Stored profile artifact exceeds its admitted byte ceiling.")
        if (media_type, stored_length) != (reference.media_type, reference.byte_length):
            raise DigestMismatchError("Stored artifact metadata does not match its typed reference.")
        if not isinstance(content, bytes) or len(content) != stored_length:
            raise DigestMismatchError("The bounded profile read returned incomplete artifact bytes.")
        _verify_artifact_row((content,), reference.digest)
        return content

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
        return parse_json_strict(row[0])

    def read_head(self, stream: str) -> BundleHead | None:
        db = self._connect()
        try:
            db.execute("BEGIN")
            last_event = _last_verified_stream_event(db, stream)
            _verify_stream_head_row(db, stream, last_event)
            db.commit()
            if last_event is None:
                return None
            return BundleHead(
                stream, last_event["revision"], last_event["event_sha256"], last_event["parent_sha256"],
            )
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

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
        db = self._connect()
        try:
            db.execute("BEGIN")
            last_event = None
            result = []
            for event in _verified_stream_events(db, stream):
                last_event = event
                if event["revision"] > after_revision:
                    result.append(event)
            _verify_stream_head_row(db, stream, last_event)
            db.commit()
            return result
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def read_event_page(self, cursor: EventCursor, *, limit: int = MAX_EVENT_PAGE_ROWS,
                        max_bytes: int = MAX_EVENT_PAGE_BYTES) -> VerifiedEventPage:
        """Read a bounded, cursor-linked page; ancestry before cursor is not asserted."""
        _validate_event_page_request(cursor, limit, max_bytes)
        with closing(self._connect()) as db:
            _verify_event_page_cursor(db, cursor)
            rows = _load_event_page_rows(db, cursor, limit)
        has_more = len(rows) > limit
        page = _build_event_page(cursor, rows[:limit], has_more)
        _canonical_json_with_limit(_event_page_envelope(page), max_bytes)
        return page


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
        result = []
        for row in rows:
            target, operation_intent = _split_transition_payload(parse_json_strict(row[9]))
            result.append({
                "idempotency_key": row[0], "stream": row[1], "request_digest": row[2], "receipt_id": row[3],
                "principal_id": row[4], "issuer": row[5], "event_revision": row[6],
                "event_sha256": row[7], "receipt": parse_json_strict(row[8]), "target": target,
                "operation_intent": operation_intent,
            })
        return result

    def bounded_authority_transitions(self, stream, *, max_rows, max_bytes):
        """Read bounded transition evidence for one exact stream."""
        if (not isinstance(stream, str) or not stream.strip() or type(max_rows) is not int
                or type(max_bytes) is not int or max_rows < 1 or max_bytes < 1):
            raise ValidationError("Authority transition traversal needs positive host limits.")
        with closing(self._connect()) as db:
            db.execute("BEGIN")
            fields = ("idempotency_key", "stream", "request_digest", "receipt_id", "principal_id",
                      "issuer", "event_sha256", "receipt_json", "target_json")
            byte_sum = " + ".join(f"COALESCE(length(CAST({field} AS BLOB)),0)" for field in fields)
            columns = ",".join(fields)
            count, total_bytes = db.execute(
                f"SELECT COUNT(*), COALESCE(SUM({byte_sum} + 8),0) FROM (SELECT {columns} "
                "FROM bundle_authority_transitions WHERE stream=? ORDER BY event_revision LIMIT ?)",
                (stream, max_rows + 1),
            ).fetchone()
            if count > max_rows or total_bytes > max_bytes:
                raise ValidationError("Authority transitions exceed the admitted traversal limits.")
            rows = db.execute(
                "SELECT idempotency_key,stream,request_digest,receipt_id,principal_id,issuer,"
                "event_revision,event_sha256,receipt_json,target_json FROM bundle_authority_transitions "
                "WHERE stream=? ORDER BY event_revision LIMIT ?", (stream, max_rows),
            ).fetchall()
            db.commit()
        result = []
        for row in rows:
            target, operation_intent = _split_transition_payload(parse_json_strict(row[9]))
            result.append({"idempotency_key": row[0], "stream": row[1], "request_digest": row[2],
                "receipt_id": row[3], "principal_id": row[4], "issuer": row[5], "event_revision": row[6],
                "event_sha256": row[7], "receipt": parse_json_strict(row[8]), "target": target,
                "operation_intent": operation_intent})
        return result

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
        request_sha = context_identity_sha256("capture_request", request)
        actor_text = canonical_json(actor).decode("utf-8")
        now = time.time()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT idempotency_key FROM bundle_capture_lease WHERE lease_id=1").fetchone()
            if current is not None:
                raise ConcurrentWriteError("Another logical edit owns the workspace capture lease.")
            db.execute(
                "INSERT INTO bundle_capture_operations(idempotency_key,request_sha256,state,before_artifact_sha256,packet_artifact_sha256,after_artifact_sha256,expected_parent_sha256,outcome,created_at,updated_at,host_lease_id,committed_event_sha256,actor_json,capture_policy_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL,?,?)",
                (key, request_sha, "begun", before_sha, packet_sha, None, expected_parent, "{}", now, now, host_lease_id, actor_text,
                 canonical_json(request.get("capture_policy", {})).decode("utf-8")),
            )
            db.execute(
                "INSERT INTO bundle_capture_lease(lease_id,idempotency_key,acquired_at,lease_state) "
                "VALUES(1,?,?,'active')",
                (key, now),
            )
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
                "UPDATE bundle_capture_operations SET state=?,after_artifact_sha256=COALESCE(?,after_artifact_sha256),outcome=?,updated_at=?,journal_version=journal_version+1 WHERE idempotency_key=? AND state=?",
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
        db = self._connect()
        try:
            db.execute("BEGIN")
            row = db.execute(
                "SELECT request_sha256,state,before_artifact_sha256,packet_artifact_sha256,after_artifact_sha256,expected_parent_sha256,outcome,actor_json,host_lease_id,committed_event_sha256,capture_policy_json FROM bundle_capture_operations WHERE idempotency_key=?",
                (key,),
            ).fetchone()
            if row is not None and row[1] in {"cleanup_pending", "committed"}:
                _verify_published_capture_event_tx(db, key)
            db.commit()
            return _capture_from_row(key, row)
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def capture_pending_recovery(self, key):
        return self._fetch_one(
            "SELECT lease_state,recovery_lease_id FROM bundle_capture_lease WHERE idempotency_key=?",
            (key,),
        )

    def capture_recovery_attempts(self, key):
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT operation_key,generation,ticket_id,origin_sha256,inventory_sha256,"
                "original_journal_version,operation_journal_version,owner_nonce,phase,"
                "attempt_row_version,published_observation_sequence,published_event_sha256,updated_at "
                "FROM bundle_capture_recovery_attempt WHERE operation_key=? ORDER BY generation",
                (key,),
            ).fetchall()
        return tuple(_capture_attempt_mapping(row) for row in rows)

    def verify_capture_recovery_publication(self, key, attempt):
        """Verify the exact saved observation and event under one read snapshot."""
        db = self._connect()
        try:
            db.execute("BEGIN")
            event = _verify_attempt_publication_tx(db, key, attempt)
            db.commit()
            return event
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def import_legacy_capture_recovery_attempt(self, key, *, origin_sha256, inventory_sha256):
        """Import a verified old published recovery fence as cleanup-only generation zero."""
        _require_capture_digest(origin_sha256)
        _require_capture_digest(inventory_sha256)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            lease, operation = _legacy_capture_state_tx(db, key, origin_sha256, inventory_sha256)
            ticket_id = _validate_legacy_recovery_ticket(lease, operation)
            observation = _legacy_published_observation_tx(db, key, operation)
            event_sha = _legacy_recovery_event_sha_tx(db, key, operation)
            attempt = _legacy_recovery_attempt_mapping(
                key, ticket_id, origin_sha256, inventory_sha256, operation, event_sha,
            )
            _verify_capture_recovery_event_tx(db, key, _capture_attempt_tuple(attempt), observation)
            _insert_legacy_capture_recovery_attempt_tx(db, attempt)
            db.commit()
            return attempt
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def reserve_capture_recovery_attempt(self, key, *, origin_sha256, inventory_sha256):
        """Persist a generation ticket before its host adapter can acquire the lock."""
        _require_capture_digest(origin_sha256)
        _require_capture_digest(inventory_sha256)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            operation = _validate_capture_recovery_reservation_tx(
                db, key, origin_sha256, inventory_sha256,
            )
            active = _existing_capture_recovery_attempt_tx(db, key, origin_sha256, inventory_sha256)
            if active is not None:
                db.commit()
                return active
            result = _insert_capture_recovery_reservation_tx(
                db, key, operation, origin_sha256, inventory_sha256,
            )
            db.commit()
            return result
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def acquire_capture_recovery_attempt(self, key, attempt, adapter):
        """Acquire one exact ticket under the SQLite writer fence."""
        db = self._connect()
        acquired_lease = False
        committed = False
        current = None
        new_nonce = None
        try:
            db.execute("BEGIN IMMEDIATE")
            current = _capture_attempt_for_acquisition_tx(db, key, attempt)
            new_nonce = _acquire_preassigned_capture_ticket(adapter, current)
            acquired_lease = True
            result = _record_capture_attempt_acquired_tx(db, key, current, new_nonce)
            db.commit()
            committed = True
            return result
        except BaseException:
            db.rollback()
            restore = getattr(adapter, "recovery_lease_restore_owner", None)
            if acquired_lease and not committed and callable(restore):
                restore(current[2], current[1], current[7])
            raise
        finally:
            db.close()

    def mark_capture_recovery_release_pending(self, key, attempt, adapter=None):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = _select_capture_attempt(db, key, attempt.get("generation"))
            _require_same_capture_attempt(current, attempt)
            _verify_capture_attempt_identity_tx(db, key, current)
            _validate_prepublication_cleanup_owner(current, adapter)
            _validate_recovery_journal_version(db, key, current)
            _mark_recovery_release_pending_tx(db, key, current)
            db.commit()
            return _capture_attempt_mapping(_select_capture_attempt(db, key, current[1]))
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def release_capture_recovery_attempt(self, key, attempt, adapter, *, published):
        """Release this ticket or prove it free, then close its exact generation."""
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = _validate_capture_recovery_release_tx(db, key, attempt, published)
            release = _capture_recovery_lease_method(adapter, "release_recovery_lease")
            valid = _capture_recovery_lease_method(adapter, "recovery_lease_valid")
            acquire = _capture_recovery_lease_method(adapter, "acquire_recovery_lease")
            if valid(current[2], current[1], current[7]) is not True:
                acquire(current[2], current[1], current[7])
                proved = _mark_capture_recovery_retirement_tx(db, current)
                db.commit()
                return self.release_capture_recovery_attempt(key, proved, adapter, published=published)
            if release(current[2], current[1], current[7]) is not True:
                db.commit()
                return False
            if published:
                result = _mark_capture_recovery_retirement_tx(db, current)
                db.commit()
                return result
            _close_prepublication_capture_attempt_tx(db, current)
            db.commit()
            return True
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _fetch_one(self, query, parameters):
        with closing(self._connect()) as db:
            return db.execute(query, parameters).fetchone()

    def capture_observations(self, key):
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT sequence,prior_sha256,observation_json,observation_sha256 FROM bundle_capture_observations "
                "WHERE operation_key=? ORDER BY sequence", (key,),
            ).fetchall()
            pointer = db.execute(
                "SELECT observation_sequence,observation_sha256 FROM bundle_capture_operations WHERE idempotency_key=?",
                (key,),
            ).fetchone()
        return _capture_observation_history(rows, pointer)

    def observe_capture(self, key, *, expected_state, next_state, after_sha, category,
                        patch_sha=None, patch_unavailable=None, policy_identity=None):
        """Atomically append one observed outcome and advance the journal pointer."""
        outcome = _capture_outcome_value(category, after_sha, patch_sha, patch_unavailable)
        _validate_capture_update(key, next_state, after_sha, outcome)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state,journal_version,observation_sequence,observation_sha256,host_lease_id "
                "FROM bundle_capture_operations WHERE idempotency_key=?", (key,),
            ).fetchone()
            if row is None or row[0] != expected_state:
                raise ConcurrentWriteError("Capture observation state changed concurrently.")
            _require_capture_lease(db, key)
            sequence = row[2] + 1
            observation = {
                "operation_key": key, "sequence": sequence, "prior_observation_sha256": row[3],
                "category": category, "after_artifact_sha256": after_sha,
                "patch_artifact_sha256": patch_sha, "patch_unavailable": patch_unavailable,
                "policy_identity": policy_identity,
            }
            observation_text = canonical_json(observation).decode("utf-8")
            observation_sha = context_identity_sha256("capture_observation", observation)
            db.execute(
                "INSERT INTO bundle_capture_observations VALUES(?,?,?,?,?,?)",
                (key, sequence, row[3], observation_text, observation_sha, time.time()),
            )
            outcome = _capture_outcome_value(category, after_sha, patch_sha, patch_unavailable)
            cursor = db.execute(
                "UPDATE bundle_capture_operations SET state=?,after_artifact_sha256=?,outcome=?,updated_at=?,journal_version=journal_version+1,observation_sequence=?,observation_sha256=? "
                "WHERE idempotency_key=? AND state=? AND journal_version=?",
                (next_state, after_sha, canonical_json(outcome).decode("utf-8"), time.time(), sequence,
                 observation_sha, key, expected_state, row[1]),
            )
            if cursor.rowcount != 1:
                raise ConcurrentWriteError("Capture journal changed while recording an observation.")
            db.execute(
                "UPDATE bundle_capture_lease SET lease_state='release_pending' WHERE idempotency_key=? AND lease_state='active'",
                (key,),
            )
            db.commit()
            return observation_sha
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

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


    def finish_capture_cleanup(self, key, *, recovery_attempt=None):
        """Mark publication complete only after the host lease is released."""
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            _require_capture_cleanup_ready_tx(db, key)
            _commit_capture_cleanup_tx(db, key, recovery_attempt)
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def finish_capture_reconciliation(self, key, *, expected_state, recovery_attempt=None):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            lease = db.execute(
                "SELECT lease_state FROM bundle_capture_lease WHERE idempotency_key=?", (key,),
            ).fetchone()
            if lease is None:
                if recovery_attempt is not None:
                    raise ConcurrentWriteError("The exact recovery fence was finalized by another owner.")
                db.rollback()
                return
            if lease != ("release_pending",):
                raise ConcurrentWriteError("Reconciliation cleanup is not pending for this capture.")
            row = db.execute(
                "SELECT state,journal_version FROM bundle_capture_operations WHERE idempotency_key=?",
                (key,),
            ).fetchone()
            if row is None or row[0] != expected_state:
                raise ConcurrentWriteError("Capture reconciliation changed before lease cleanup.")
            _advance_capture_reconciliation_state(db, key, expected_state, row[1])
            if recovery_attempt is not None:
                _close_published_capture_attempt_tx(db, key, recovery_attempt)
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

    def finish_capture_failure_cleanup(self, key):
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT lease_state FROM bundle_capture_lease WHERE idempotency_key=?", (key,),
            ).fetchone()
            if row is None:
                db.rollback()
                return
            if row != ("release_pending",):
                raise ConcurrentWriteError("Capture lease cleanup is not pending for this operation.")
            db.execute("DELETE FROM bundle_capture_lease WHERE idempotency_key=? AND lease_state='release_pending'", (key,))
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def recover_capture(self, key, *, expected_state, old_lease_id, recovery_lease_id, after_sha, patch_sha=None, patch_unavailable=False, recovery_attempt=None):
        """Append restart evidence and retire only the exact stale durable lease."""
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            result = _recover_capture_tx(
                db, key, expected_state=expected_state, old_lease_id=old_lease_id,
                recovery_lease_id=recovery_lease_id, after_sha=after_sha,
                patch_sha=patch_sha, patch_unavailable=patch_unavailable,
                recovery_attempt=recovery_attempt,
            )
            db.commit()
            return result
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def resolve_authority_transition(
        self, *, idempotency_key, receipt_id, stream, expected_revision,
        expected_head_sha256, event_type, payload,
        fresh_admission, receipt_payload, target_payload, state_writes=(),
        operation_intent=None, validate_dependencies=None, validate_before_commit=None,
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
                    idempotency_key=idempotency_key, operation_intent=operation_intent,
                )
                db.commit()
                return result
            if validate_dependencies is not None:
                validate_dependencies(db)
            result = _publish_new_transition(
                db, admission, stream, expected_revision, expected_head_sha256, receipt_id,
                event_type, payload, payload_text, idempotency_key, receipt_payload,
                target_payload, state_writes, operation_intent,
            )
            if validate_before_commit is not None:
                validate_before_commit(db)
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

    def reconcile_authority_transition(self, *, idempotency_key, stream, receipt_payload,
                                       target_payload, event_type, payload, state_writes,
                                       operation_intent, absence_is_safe,
                                       provider_event_sha256=None):
        """Reconcile one provider-fenced operation without replaying its writes."""
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            result = _reconcile_authority_transition_tx(
                db, idempotency_key=idempotency_key, stream=stream,
                receipt_payload=receipt_payload, target_payload=target_payload,
                event_type=event_type, payload=payload, state_writes=state_writes,
                operation_intent=operation_intent, absence_is_safe=absence_is_safe,
                provider_event_sha256=provider_event_sha256,
            )
            db.commit()
            return result
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def validate_freeze_dependencies(self, db, dependencies):
        """Recheck each sealed source proof against this transition transaction."""
        return _validate_freeze_dependencies_tx(db, dependencies)


def _verify_attempt_publication_tx(db, key, attempt):
    current = _select_capture_attempt(db, key, attempt.get("generation"))
    _require_same_capture_attempt(current, attempt)
    _verify_capture_attempt_identity_tx(db, key, current)
    return _verify_recovery_publication_tx(db, key, current)


def _require_capture_cleanup_ready_tx(db, key):
    row = db.execute(
        "SELECT state,committed_event_sha256 FROM bundle_capture_operations WHERE idempotency_key=?",
        (key,),
    ).fetchone()
    if row is None or row[0] != "cleanup_pending" or not row[1]:
        raise ConcurrentWriteError("Capture cleanup is not pending for a published event.")
    _verify_published_capture_event_tx(db, key)
    lease = db.execute(
        "SELECT lease_state FROM bundle_capture_lease WHERE idempotency_key=?", (key,),
    ).fetchone()
    if lease != ("release_pending",):
        raise ConcurrentWriteError("The exact capture lease is not pending cleanup.")


def _commit_capture_cleanup_tx(db, key, recovery_attempt):
    cursor = db.execute(
        "UPDATE bundle_capture_operations SET state='committed',updated_at=?,journal_version=journal_version+1 "
        "WHERE idempotency_key=? AND state='cleanup_pending'",
        (time.time(), key),
    )
    if cursor.rowcount != 1:
        raise ConcurrentWriteError("Capture cleanup state changed concurrently.")
    if recovery_attempt is not None:
        _close_published_capture_attempt_tx(db, key, recovery_attempt)
    db.execute("DELETE FROM bundle_capture_lease WHERE idempotency_key=?", (key,))


def _validate_event_page_request(cursor, limit, max_bytes):
    if not isinstance(cursor, EventCursor):
        raise ValidationError("Event page reads need an immutable cursor.")
    if type(limit) is not int or not 1 <= limit <= MAX_EVENT_PAGE_ROWS:
        raise ValidationError("Event page row limits must be within the fixed ceiling.")
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_EVENT_PAGE_BYTES:
        raise ValidationError("Event page byte limits must be within the fixed ceiling.")


def _verify_event_page_cursor(db, cursor):
    if cursor.revision == 0:
        return
    predecessor = _event_page_predecessor(db, cursor)
    predecessor_event = _event_from_row(cursor.stream, predecessor) if predecessor else None
    if predecessor_event is None:
        raise ConcurrentWriteError("Event page cursor does not identify the exact stored predecessor.")
    if predecessor_event["event_sha256"] != cursor.event_sha256:
        raise ConcurrentWriteError("Event page cursor does not identify the exact stored predecessor.")
    if _event_digest(predecessor_event) != cursor.event_sha256:
        raise ConcurrentWriteError("Event page cursor does not identify the exact stored predecessor.")


def _event_page_predecessor(db, cursor):
    return db.execute(
        "SELECT revision,event_type,payload,idempotency_key,created_at,event_sha256,parent_sha256 "
        "FROM bundle_events WHERE stream=? AND revision=?",
        (cursor.stream, cursor.revision),
    ).fetchone()


def _load_event_page_rows(db, cursor, limit):
    return db.execute(
        "SELECT revision,event_type,payload,idempotency_key,created_at,event_sha256,parent_sha256 "
        "FROM bundle_events WHERE stream=? AND revision>? ORDER BY revision LIMIT ?",
        (cursor.stream, cursor.revision, limit + 1),
    ).fetchall()


def _last_verified_stream_event(db, stream):
    last_event = None
    for event in _verified_stream_events(db, stream):
        last_event = event
    return last_event


def _verify_stream_head_row(db, stream, last_event):
    row = db.execute(
        "SELECT revision,digest FROM bundle_heads WHERE stream=?", (stream,),
    ).fetchone()
    expected = None if last_event is None else (last_event["revision"], last_event["event_sha256"])
    if row != expected:
        raise DigestMismatchError("Stored stream head does not match its verified event lineage.")


def _verified_stream_events(db, stream):
    rows = db.execute(
        "SELECT revision,event_type,payload,idempotency_key,created_at,event_sha256,parent_sha256 "
        "FROM bundle_events WHERE stream=? ORDER BY revision", (stream,),
    )
    prior_digest = None
    expected_revision = 1
    page = rows.fetchmany(MAX_EVENT_PAGE_ROWS)
    while page:
        for row in page:
            event = _event_from_row(stream, row)
            if event["parent_sha256"] != prior_digest:
                raise DigestMismatchError("Event parent SHA does not match its preceding event.")
            if event["revision"] != expected_revision:
                raise DigestMismatchError("Event stream revisions are not contiguous from genesis.")
            actual = context_identity_sha256("event", {
                "revision": event["revision"], "event_type": event["event_type"],
                "stream": stream, "payload": event["payload"], "parent_sha256": prior_digest,
            })
            if event["event_sha256"] != actual:
                raise DigestMismatchError("Event content does not match its recorded SHA.")
            yield event
            prior_digest = actual
            expected_revision += 1
        page = rows.fetchmany(MAX_EVENT_PAGE_ROWS)


def _build_event_page(cursor, selected, has_more):
    expected_revision = cursor.revision + 1
    parent = cursor.event_sha256
    result = []
    for row in selected:
        event = _event_from_row(cursor.stream, row)
        _verify_event_page_item(event, expected_revision, parent)
        result.append(_bundle_event_from_row(event))
        expected_revision += 1
        parent = event["event_sha256"]
    if result:
        last_event = result[-1]
        next_cursor = EventCursor(cursor.stream, last_event.revision, last_event.event_sha256)
    else:
        next_cursor = cursor
    return VerifiedEventPage(tuple(result), next_cursor, has_more, True, cursor)


def _verify_event_page_item(event, expected_revision, parent):
    if event["revision"] != expected_revision or event["parent_sha256"] != parent:
        raise DigestMismatchError("Event page is not contiguous with its pinned predecessor.")
    if event["event_sha256"] != _event_digest(event):
        raise DigestMismatchError("Event page contains a mismatched event digest.")


def _bundle_event_from_row(event):
    return BundleEvent(
        event["stream"], event["revision"], event["event_type"], event["payload"],
        event["idempotency_key"], event["created_at"], event["event_sha256"],
        event["parent_sha256"],
    )


def _advance_capture_reconciliation_state(db, key, expected_state, version):
    if expected_state not in {"unknown_after_restart", "incomplete"}:
        return
    db.execute(
        "UPDATE bundle_capture_operations SET state='reconciled',updated_at=?,journal_version=journal_version+1 "
        "WHERE idempotency_key=? AND state=? AND journal_version=?",
        (time.time(), key, expected_state, version),
    )


def _recover_capture_tx(db, key, *, expected_state, old_lease_id, recovery_lease_id,
                        after_sha, patch_sha, patch_unavailable, recovery_attempt=None):
    row = _capture_operation_recovery_row(db, key)
    _validate_capture_recovery_cas(row, expected_state, old_lease_id, recovery_lease_id)
    _validate_capture_recovery_observation_history(db, key, row)
    if expected_state == "cleanup_pending":
        _verify_published_capture_event_tx(db, key)
    lease = db.execute(
        "SELECT idempotency_key,lease_state FROM bundle_capture_lease WHERE lease_id=1",
    ).fetchone()
    _validate_capture_recovery_lease(lease, key, expected_state)
    repeated = _capture_recovery_repeat_result(
        db, key, row, expected_state, recovery_lease_id, after_sha,
    )
    if repeated is not None:
        if recovery_attempt is not None:
            _set_capture_recovery_lease(db, key, lease, recovery_lease_id, recovery_attempt)
            _publish_capture_attempt_tx(db, key, recovery_attempt, recovery_lease_id)
        return repeated
    cleanup_only = expected_state == "cleanup_pending"
    category = _capture_recovery_category(expected_state, cleanup_only)
    _append_capture_observation_tx(
        db, key, category, after_sha, patch_sha, patch_unavailable, parse_json_strict(row[10]),
    )
    if cleanup_only:
        _advance_published_capture_cleanup(db, key, row)
    else:
        _recover_capture_gap(db, key, row, expected_state, after_sha, patch_sha, patch_unavailable)
    _set_capture_recovery_lease(db, key, lease, recovery_lease_id, recovery_attempt)
    if recovery_attempt is not None:
        _publish_capture_attempt_tx(db, key, recovery_attempt, recovery_lease_id)
    if cleanup_only:
        return "cleanup_pending"
    return "unknown_after_restart" if category == "unknown_after_restart" else "observed_gap"


def _publish_capture_attempt_tx(db, key, expected, recovery_lease_id):
    row = _select_capture_attempt(db, key, expected.get("generation"))
    _require_same_capture_attempt(row, expected)
    _verify_capture_attempt_identity_tx(db, key, row)
    if row[2] != recovery_lease_id or row[8] != "acquired" or row[10] is not None:
        raise ConcurrentWriteError("The recovery attempt is not the acquired ticket for publication.")
    operation = db.execute(
        "SELECT journal_version,observation_sequence,committed_event_sha256 FROM bundle_capture_operations WHERE idempotency_key=?",
        (key,),
    ).fetchone()
    event_sha = _capture_recovery_publication_event_sha_tx(db, key, operation)
    _record_capture_attempt_publication_tx(db, key, row, operation, event_sha)
    published = _select_capture_attempt(db, key, row[1])
    _verify_published_attempt_tx(db, key, published, operation[1])


def _capture_recovery_publication_event_sha_tx(db, key, operation):
    if operation is None or operation[1] <= 0:
        raise ConcurrentWriteError("Recovery publication did not create a durable observation.")
    if _is_sha256_text(operation[2]):
        return operation[2]
    return _find_recovery_gap_event_sha_tx(db, key, operation[1])


def _find_recovery_gap_event_sha_tx(db, key, sequence):
    event_key = f"capture-recovery:{key}:{sequence}"
    lineage = _verified_stream_events_tx(
        db, "workspace", recovery_gap_event_key=event_key,
    )
    if lineage.recovery_gap_match_count > 1:
        raise DigestMismatchError("The exact recovery event is unavailable for its generation.")
    return lineage.recovery_gap_event_sha256


def _is_matching_recovery_gap_event(event, event_key):
    return event["event_type"] == "workspace_capture_gap" and event["idempotency_key"] == event_key


def _record_capture_attempt_publication_tx(db, key, row, operation, event_sha):
    operation_version = operation[0]
    observation_sequence = operation[1]
    updated_at = time.time()
    operation_key = key
    generation = row[1]
    ticket_id = row[2]
    owner_nonce = row[7]
    attempt_version = row[9]
    parameters = (
        operation_version, observation_sequence, event_sha, updated_at,
        operation_key, generation, ticket_id, owner_nonce, attempt_version,
    )
    cursor = db.execute(
        "UPDATE bundle_capture_recovery_attempt SET phase='release_pending',"
        "operation_journal_version=?,attempt_row_version=attempt_row_version+1,"
        "published_observation_sequence=?,published_event_sha256=?,updated_at=? "
        "WHERE operation_key=? AND generation=? AND ticket_id=? AND owner_nonce=? "
        "AND phase='acquired' AND attempt_row_version=? AND published_observation_sequence IS NULL",
        parameters,
    )
    if cursor.rowcount != 1:
        raise ConcurrentWriteError("The recovery attempt changed during publication.")

def _verify_published_attempt_tx(db, key, published, sequence):
    observations = _capture_observations_for_operation_tx(db, key)
    history = _capture_observation_history(
        observations,
        db.execute(
            "SELECT observation_sequence,observation_sha256 FROM bundle_capture_operations WHERE idempotency_key=?",
            (key,),
        ).fetchone(),
    )
    _verify_capture_recovery_event_tx(db, key, published, history[sequence - 1])


def _validate_capture_recovery_observation_history(db, key, row):
    observations = db.execute(
        "SELECT sequence,prior_sha256,observation_json,observation_sha256 "
        "FROM bundle_capture_observations WHERE operation_key=? ORDER BY sequence", (key,),
    ).fetchall()
    history = _capture_observation_history(observations, (row[2], row[3]))
    if history and row[0] in {
        "incomplete", "cleanup_pending", "unknown_after_restart", "reconciled", "committed",
    }:
        _validate_capture_after_observation_tx(db, key, history)


def _validate_capture_after_observation_tx(db, key, history):
    operation_after = db.execute(
        "SELECT after_artifact_sha256 FROM bundle_capture_operations WHERE idempotency_key=?", (key,),
    ).fetchone()
    if operation_after is None or operation_after[0] != history[-1].get("after_artifact_sha256"):
        raise DigestMismatchError("The capture after artifact does not match its latest observation.")


def _capture_observation_history(rows, pointer):
    result = []
    prior = None
    expected_sequence = 1
    for sequence, previous, text, digest in rows:
        value = parse_json_strict(text)
        if sequence != expected_sequence or previous != prior:
            raise DigestMismatchError("Capture observation lineage is not contiguous.")
        actual = context_identity_sha256("capture_observation", value)
        if digest != actual:
            raise DigestMismatchError("Capture observation digest does not match its content.")
        result.append(value)
        expected_sequence += 1
        prior = actual
    if pointer is None or pointer != (expected_sequence - 1, prior):
        raise DigestMismatchError("Capture observation tail does not match the journal pointer.")
    return tuple(result)


def _capture_operation_recovery_row(db, key):
    return db.execute(
        "SELECT state,journal_version,observation_sequence,observation_sha256,host_lease_id,"
        "expected_parent_sha256,before_artifact_sha256,packet_artifact_sha256,actor_json,committed_event_sha256,capture_policy_json "
        "FROM bundle_capture_operations WHERE idempotency_key=?", (key,),
    ).fetchone()


def _validate_capture_recovery_cas(row, expected_state, old_lease_id, recovery_lease_id):
    if not _capture_recovery_row_matches(row, expected_state, old_lease_id):
        raise ConcurrentWriteError("Capture recovery compare-and-swap failed.")
    if not _capture_recovery_lease_id_is_valid(recovery_lease_id):
        raise ConcurrentWriteError("Capture recovery compare-and-swap failed.")


def _capture_recovery_row_matches(row, expected_state, old_lease_id):
    return row is not None and row[0] == expected_state and row[4] == old_lease_id


def _capture_recovery_lease_id_is_valid(lease_id):
    return isinstance(lease_id, str) and bool(lease_id.strip())


def _validate_capture_recovery_lease(lease, key, expected_state):
    if (lease is not None and lease[0] != key) or (lease is None and expected_state != "incomplete"):
        raise ConcurrentWriteError("The exact stale capture lease is unavailable.")


def _capture_recovery_repeat_result(db, key, row, state, recovery_lease_id, after_sha):
    result = _unknown_capture_recovery_repeat(db, key, row, state, recovery_lease_id)
    if result is not None:
        return result
    result = _observed_gap_recovery_repeat(db, key, row, state, recovery_lease_id, after_sha)
    if result is not None:
        return result
    if _cleanup_pending_recovery_repeat(db, key, row, state, recovery_lease_id):
        return "cleanup_pending"
    return None


def _unknown_capture_recovery_repeat(db, key, row, state, recovery_lease_id):
    if state != "unknown_after_restart" or row[2] <= 0:
        return None
    _retain_capture_recovery_fence(db, key, recovery_lease_id)
    return "unknown_after_restart"


def _observed_gap_recovery_repeat(db, key, row, state, recovery_lease_id, after_sha):
    if not _recovery_state_has_observation(state, row):
        return None
    if _capture_after_sha(db, key) != after_sha:
        return None
    _retain_capture_recovery_fence(db, key, recovery_lease_id)
    return "observed_gap"


def _recovery_state_has_observation(state, row):
    return state == "reconciled" and row[2] > 0


def _cleanup_pending_recovery_repeat(db, key, row, state, recovery_lease_id):
    if state != "cleanup_pending":
        return False
    if not _capture_cleanup_observed(db, key, row[2]):
        return False
    _retain_capture_recovery_fence(db, key, recovery_lease_id)
    return True


def _capture_after_sha(db, key):
    row = db.execute(
        "SELECT after_artifact_sha256 FROM bundle_capture_operations WHERE idempotency_key=?",
        (key,),
    ).fetchone()
    return row[0]


def _capture_cleanup_observed(db, key, sequence):
    latest = db.execute(
        "SELECT observation_json FROM bundle_capture_observations WHERE operation_key=? AND sequence=?",
        (key, sequence),
    ).fetchone()
    return latest is not None and parse_json_strict(latest[0]).get("category") == "cleanup_recovered"


def _retain_capture_recovery_fence(db, key, recovery_lease_id):
    db.execute(
        "UPDATE bundle_capture_lease SET recovery_lease_id=? WHERE lease_id=1 AND idempotency_key=?",
        (recovery_lease_id, key),
    )


def _capture_recovery_category(state, cleanup_only):
    if cleanup_only:
        return "cleanup_recovered"
    if state in {"begun", "callback_running"}:
        return "unknown_after_restart"
    return "observed_gap"


def _verify_published_capture_event_tx(db, key):
    operation = db.execute(
        "SELECT before_artifact_sha256,packet_artifact_sha256,after_artifact_sha256,"
        "expected_parent_sha256,outcome,actor_json,committed_event_sha256 "
        "FROM bundle_capture_operations WHERE idempotency_key=?", (key,),
    ).fetchone()
    before_sha, packet_sha, after_sha, parent_sha, outcome_text, actor_text, event_sha = operation
    if not _is_sha256_text(event_sha):
        raise DigestMismatchError("The capture operation has no valid published event digest.")
    try:
        outcome = parse_json_strict(outcome_text)
        actor = parse_json_strict(actor_text)
        _validate_capture_outcome("cleanup_pending", after_sha, outcome)
    except ValidationError as exc:
        raise DigestMismatchError("The published capture operation has an invalid outcome.") from exc
    expected_payload = {
        "capture_key": key,
        "before_artifact_sha256": before_sha,
        "packet_artifact_sha256": packet_sha,
        "after_artifact_sha256": after_sha,
        "actor": actor,
        "outcome": outcome,
    }
    row = db.execute(
        "SELECT revision,event_type,payload,idempotency_key,created_at,event_sha256,parent_sha256 "
        "FROM bundle_events WHERE stream='workspace' AND event_sha256=?", (event_sha,),
    ).fetchone()
    if row is None:
        raise DigestMismatchError("The exact published capture event is unavailable.")
    event = _event_from_row("workspace", row)
    capture_event_key = "capture:" + key
    actual_identity = (
        event["event_type"], event["idempotency_key"], event["parent_sha256"], event["payload"],
    )
    expected_identity = (
        "workspace_edit_captured", capture_event_key, parent_sha, expected_payload,
    )
    if actual_identity != expected_identity:
        raise DigestMismatchError("The published workspace event does not bind its exact capture operation.")
    lineage = _verified_stream_events_tx(
        db, "workspace", retain_event_sha256s=(event_sha,),
    )
    if event_sha not in lineage.retained_events:
        raise DigestMismatchError("The exact published capture event is unavailable.")
    # The event row was loaded from this stream inside the same transaction.
    # The full scan above proves the exact loaded row and the current head.
    return event


def _advance_published_capture_cleanup(db, key, row):
    parameters = (time.time(), key, row[1])
    cursor = db.execute(
        "UPDATE bundle_capture_operations SET updated_at=?,journal_version=journal_version+1 "
        "WHERE idempotency_key=? AND state='cleanup_pending' AND journal_version=?",
        parameters,
    )
    if cursor.rowcount != 1:
        raise ConcurrentWriteError("Capture cleanup state changed during recovery.")


def _recover_capture_gap(db, key, row, state, after_sha, patch_sha, patch_unavailable):
    if state in {"begun", "callback_running", "unknown_after_restart"} or after_sha != row[6]:
        observation_sequence = row[2] + 1
        _append_capture_gap_event(
            db, key, row[6], row[7], after_sha, row[8], state, observation_sequence,
        )
    next_state = _capture_reconciled_state(state)
    category = "unknown_after_restart" if next_state == "unknown_after_restart" else "observed_gap"
    outcome = _capture_outcome_value(
        category, after_sha, patch_sha, "adapter_unavailable" if patch_unavailable else None,
    )
    journal_version = row[1]
    cursor = db.execute(
        "UPDATE bundle_capture_operations SET state=?,after_artifact_sha256=?,"
        "outcome=?,updated_at=?,journal_version=journal_version+1 "
        "WHERE idempotency_key=? AND state=? AND journal_version=?",
        (next_state, after_sha, canonical_json(outcome).decode("utf-8"), time.time(), key, state, journal_version),
    )
    if cursor.rowcount != 1:
        raise ConcurrentWriteError("Capture recovery lost its journal compare-and-swap.")


def _capture_reconciled_state(state):
    if state in {"begun", "callback_running"}:
        return "unknown_after_restart"
    if state == "incomplete":
        return "incomplete"
    return "reconciled"


def _set_capture_recovery_lease(db, key, lease, recovery_lease_id, recovery_attempt=None):
    if recovery_attempt is not None:
        if lease is not None:
            cursor = db.execute(
                "UPDATE bundle_capture_lease SET lease_state='release_pending',recovery_lease_id=NULL "
                "WHERE lease_id=1 AND idempotency_key=? AND lease_state IN ('active','release_pending')",
                (key,),
            )
            if cursor.rowcount != 1:
                raise ConcurrentWriteError("The original capture fence changed during publication.")
            return
        db.execute(
            "INSERT INTO bundle_capture_lease(lease_id,idempotency_key,acquired_at,lease_state,recovery_lease_id) "
            "VALUES(1,?,?,'release_pending',NULL)", (key, time.time()),
        )
        return
    if lease is not None:
        _retain_capture_recovery_fence(db, key, recovery_lease_id)
        db.execute(
            "UPDATE bundle_capture_lease SET lease_state='release_pending' "
            "WHERE lease_id=1 AND idempotency_key=?", (key,),
        )
        return
    db.execute(
        "INSERT INTO bundle_capture_lease(lease_id,idempotency_key,acquired_at,lease_state,recovery_lease_id) "
        "VALUES(1,?,?,'release_pending',?)", (key, time.time(), recovery_lease_id),
    )


def _reconcile_authority_transition_tx(db, *, idempotency_key, stream, receipt_payload,
                                      target_payload, event_type, payload, state_writes,
                                      operation_intent, absence_is_safe, provider_event_sha256):
    row = _authority_transition_row_tx(db, idempotency_key)
    if row is None:
        if not absence_is_safe:
            raise ConcurrentWriteError("An absent transition is not proof of abort without the same provider fence.")
        return {"status": "aborted", "event": None}
    event = _verify_saved_transition_tx(
        db, row, idempotency_key=idempotency_key, stream=stream,
        receipt_payload=receipt_payload, target_payload=target_payload,
        event_type=event_type, payload=payload, state_writes=state_writes,
        operation_intent=operation_intent, provider_event_sha256=provider_event_sha256,
    )
    return {"status": "committed", "event": event}


def _verify_saved_transition_tx(db, row, *, idempotency_key, stream, receipt_payload,
                                target_payload, event_type, payload, state_writes,
                                operation_intent, provider_event_sha256):
    stored_stream, request_sha, receipt_id, principal, issuer, revision, event_sha, receipt_text, target_text = row
    stored_target, stored_intent = _split_transition_payload(parse_json_strict(target_text))
    _validate_recovered_claim(row, stored_stream, stored_target, stored_intent,
                              stream, receipt_payload, target_payload, operation_intent)
    _validate_recovered_grant_tx(db, idempotency_key, receipt_id, principal, request_sha, issuer)
    expected_writes = json_value(state_writes)
    _validate_recovered_operation_intent(
        stored_target, stored_intent, receipt_text, request_sha, receipt_id, principal, issuer,
        event_type, payload, expected_writes, operation_intent,
    )
    _validate_recovered_dependencies_tx(db, stored_intent)
    event = _load_recovered_event_tx(
        db, stream, revision, event_sha, event_type, payload, idempotency_key, provider_event_sha256,
    )
    pointer_event_shas = _recovered_state_pointer_event_shas(db, expected_writes)
    lineage = _verified_stream_events_tx(
        db, stream, retain_event_sha256s=pointer_event_shas | {event_sha},
    )
    if event_sha not in lineage.retained_events:
        raise ConcurrentWriteError("The committed event is not in the verified stream lineage.")
    _verify_recovered_state_writes(db, stream, event, expected_writes, lineage.retained_events)
    return event


def _validate_recovered_claim(row, stored_stream, stored_target, stored_intent,
                              stream, receipt_payload, target_payload, operation_intent):
    if stored_stream != stream:
        raise ConcurrentWriteError("The recovered operation has a different stored stream.")
    if stored_target != target_payload:
        raise ConcurrentWriteError("The recovered operation has a different stored target claim.")
    if stored_intent != operation_intent:
        raise ConcurrentWriteError("The recovered operation has a different stored operation intent.")
    if parse_json_strict(row[7]) != receipt_payload:
        raise ConcurrentWriteError("The recovered operation has a different stored receipt.")


def _validate_recovered_grant_tx(db, key, receipt_id, principal, request_sha, issuer):
    grant = _authority_grant_row_tx(db, key)
    if grant != (receipt_id, principal, request_sha, issuer):
        raise ConcurrentWriteError("The recovered transition grant does not match its immutable record.")


def _validate_recovered_operation_intent(stored_target, stored_intent, receipt_text, request_sha,
                                         receipt_id, principal, issuer, event_type, payload,
                                         expected_writes, operation_intent):
    if not isinstance(stored_intent, dict):
        raise ConcurrentWriteError("A recovered transition must contain the exact operation intent.")
    expected_intent = json_value(operation_intent)
    if stored_intent != expected_intent:
        raise ConcurrentWriteError("The persisted operation intent differs from the recovery request.")
    event_payload = json_value(payload)
    _validate_recovered_intent_event(stored_intent, event_type, event_payload, expected_writes)
    _validate_recovered_intent_operation(stored_target, stored_intent, receipt_text,
                                         event_type, event_payload, expected_writes)
    _validate_recovered_intent_request(stored_target, request_sha, receipt_id, principal,
                                       issuer, event_type, event_payload, expected_writes)


def _validate_recovered_intent_event(stored_intent, event_type, event_payload, expected_writes):
    if not _stored_intent_matches_event(stored_intent, event_type, event_payload, expected_writes):
        raise ConcurrentWriteError("The stored intent does not match the recovered event and writes.")


def _validate_recovered_intent_operation(stored_target, stored_intent, receipt_text,
                                         event_type, event_payload, expected_writes):
    operation_sha = context_identity_sha256("authority_operation", {
        "target": stored_target, "event_type": event_type,
        "payload": event_payload, "state_writes": expected_writes,
    })
    receipt = parse_json_strict(receipt_text)
    if (stored_intent["operation_sha256"] != operation_sha
            or receipt.get("operation_sha256") != operation_sha):
        raise DigestMismatchError("The stored signed operation digest does not recompute.")


def _validate_recovered_intent_request(stored_target, request_sha, receipt_id, principal,
                                       issuer, event_type, event_payload, expected_writes):
    request_sha_check = context_identity_sha256("authority_transition_request", {
        "receipt_id": receipt_id, "principal_id": principal, "issuer": issuer,
        "delegation_id": stored_target["delegation_id"],
        "delegation_version": stored_target["delegation_version"],
        "target": stored_target, "event_type": event_type,
        "payload": event_payload, "state_writes": expected_writes,
    })
    if request_sha_check != request_sha:
        raise DigestMismatchError("The durable transition request digest does not recompute.")


def _stored_intent_matches_event(intent, event_type, payload, expected_writes):
    return all((
        intent["event_type"] == event_type,
        intent["payload_sha256"] == sha256_bytes(canonical_json(payload)),
        intent["state_writes"] == expected_writes,
    ))


def _validate_recovered_dependencies_tx(db, stored_intent):
    dependencies = stored_intent["source_dependencies"]
    if not dependencies:
        return
    from .authority import SourceApprovalDependency
    allow_revoked = True
    _validate_freeze_dependencies_tx(
        db, tuple(SourceApprovalDependency.from_mapping(item) for item in dependencies),
        allow_revoked=allow_revoked,
    )


def _load_recovered_event_tx(db, stream, revision, event_sha, event_type,
                             payload, idempotency_key, provider_event_sha256):
    row = db.execute(
        "SELECT revision,event_type,payload,idempotency_key,created_at,event_sha256,parent_sha256 "
        "FROM bundle_events WHERE stream=? AND revision=?", (stream, revision),
    ).fetchone()
    if row is None:
        raise ConcurrentWriteError("The committed operation event is missing.")
    event = _event_from_row(stream, row)
    if not _recovered_event_matches(event, event_sha, event_type, payload,
                                    idempotency_key, provider_event_sha256):
        raise ConcurrentWriteError("The committed event does not match the provider operation outcome.")
    return event


def _recovered_event_matches(event, event_sha, event_type, payload, key, provider_event_sha256):
    return all((
        event["event_sha256"] == event_sha,
        event["event_type"] == event_type,
        event["payload"] == json_value(payload),
        event["idempotency_key"] == key,
        provider_event_sha256 is None or provider_event_sha256 == event_sha,
    ))


def _authority_transition_row_tx(db, key):
    return _select_one(
        db,
        "SELECT stream,request_digest,receipt_id,principal_id,issuer,event_revision,event_sha256,receipt_json,target_json "
        "FROM bundle_authority_transitions WHERE idempotency_key=?", key,
    )


def _authority_grant_row_tx(db, key):
    return _select_one(
        db,
        "SELECT receipt_id,principal_id,request_digest,issuer FROM bundle_authority_grants WHERE idempotency_key=?",
        key,
    )


def _capture_row_for_publication(db, key, after_sha, outcome):
    row = db.execute(
        "SELECT state,expected_parent_sha256,before_artifact_sha256,packet_artifact_sha256,actor_json,outcome,capture_policy_json FROM bundle_capture_operations WHERE idempotency_key=?",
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
    if parse_json_strict(row[5]) != outcome or after_sha != outcome["workspace_artifact_sha256"]:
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
    _append_capture_observation_tx(db, key, "completed", after_sha,
                                   outcome.get("patch_artifact_sha256"), None,
                                   parse_json_strict(row[6]))
    db.execute(
        "UPDATE bundle_capture_operations SET state='cleanup_pending',after_artifact_sha256=?,outcome=?,updated_at=?,committed_event_sha256=?,journal_version=journal_version+1 WHERE idempotency_key=? AND state='outcome_observed'",
        (after_sha, canonical_json(outcome).decode("utf-8"), time.time(), event_sha, key),
    )
    db.execute("UPDATE bundle_capture_lease SET lease_state='release_pending' WHERE idempotency_key=? AND lease_state='active'", (key,))


def _append_capture_observation_tx(db, key, category, after_sha, patch_sha, patch_unavailable, policy_identity=None):
    row = db.execute(
        "SELECT observation_sequence,observation_sha256 FROM bundle_capture_operations WHERE idempotency_key=?",
        (key,),
    ).fetchone()
    if row is None:
        raise ConcurrentWriteError("Capture journal is unavailable for observation.")
    sequence = row[0] + 1
    previous_observation_sha = row[1]
    value = {
        "operation_key": key, "sequence": sequence,
        "prior_observation_sha256": previous_observation_sha,
        "category": category, "after_artifact_sha256": after_sha,
        "patch_artifact_sha256": patch_sha,
        "patch_unavailable": "adapter_unavailable" if patch_unavailable else None,
        "policy_identity": policy_identity,
    }
    digest = context_identity_sha256("capture_observation", value)
    observation_text = canonical_json(value).decode("utf-8")
    observed_at = time.time()
    insert_values = (key, sequence, previous_observation_sha, observation_text, digest, observed_at)
    db.execute(
        "INSERT INTO bundle_capture_observations VALUES(?,?,?,?,?,?)",
        insert_values,
    )
    update_values = (sequence, digest, key)
    db.execute(
        "UPDATE bundle_capture_operations SET observation_sequence=?,observation_sha256=? WHERE idempotency_key=?",
        update_values,
    )


def _append_capture_gap_event(db, key, before_sha, packet_sha, after_sha, actor_text, state, observation_sequence):
    current = db.execute("SELECT revision,digest FROM bundle_heads WHERE stream='workspace'").fetchone()
    revision, parent = current if current else (0, None)
    payload = {
        "capture_key": key, "category": "observed_gap", "prior_state": state,
        "before_artifact_sha256": before_sha, "packet_artifact_sha256": packet_sha,
        "observed_after_artifact_sha256": after_sha, "actor": parse_json_strict(actor_text),
    }
    payload_text = canonical_json(payload).decode("utf-8")
    _, event_sha, request_sha = _event_identity(
        "workspace", revision, "workspace_capture_gap", payload_text, parent,
    )
    _insert_event(db, "workspace", revision, "workspace_capture_gap", payload_text,
                  f"capture-recovery:{key}:{observation_sequence}", request_sha, event_sha, parent)


def _select_one(db, statement, key):
    parameters = key if isinstance(key, tuple) else (key,)
    return db.execute(statement, parameters).fetchone()


def _prior_identity(prior):
    if prior is None:
        return None
    target, operation_intent = _split_transition_payload(parse_json_strict(prior[8]))
    return {
        "receipt_id": prior[2], "principal_id": prior[3], "issuer": prior[4],
        "request_digest": prior[1], "receipt": json.loads(prior[7]),
        "target": target, "operation_intent": operation_intent,
        "event_revision": prior[5], "event_sha256": prior[6],
    }


_TARGET_CLAIM_FIELDS = frozenset({
    "action", "workflow_stream", "target_record_ref", "source_record_refs",
    "independent_intent_review_ref", "classification_target_sha256", "graph_binding_sha256",
    "prior_manifest_sha256", "report_set_sha256", "policy_sha256", "scope",
    "expected_parent_revision", "expected_state_head_sha256", "delegation_id",
    "delegation_version", "classification_context",
})
_OPERATION_INTENT_FIELDS = frozenset({
    "event_type", "payload_sha256", "state_writes", "operation_sha256",
    "dependency_set_sha256", "source_dependencies",
})
_RECORD_REF_FIELDS = frozenset({"id", "revision", "kind", "schema_version", "content_sha256"})
_ARTIFACT_REF_FIELDS = frozenset({"digest", "media_type", "byte_length"})
_SOURCE_DEPENDENCY_FIELDS = frozenset({
    "source_ref", "raw_artifact_ref", "policy_sha256", "scope",
    "independent_review_ref", "classification_target_sha256", "receipt_id",
    "grant_id", "delegation_id", "delegation_version", "event_stream",
    "event_revision", "event_sha256", "proof_sha256",
})


def _split_transition_payload(value):
    if isinstance(value, dict):
        target_payload = {}
        for key, item in value.items():
            is_target_field = key != "operation_intent"
            if is_target_field:
                target_payload[key] = item
    else:
        target_payload = value
    _require_exact_mapping_keys(
        target_payload,
        _TARGET_CLAIM_FIELDS,
        "Persisted authority target must be a closed object with exact claim fields.",
    )
    if "operation_intent" not in value:
        return value, None
    operation_intent = value["operation_intent"]
    _validate_operation_intent_shape(operation_intent)
    return target_payload, operation_intent


def _require_exact_mapping_keys(value, fields, message):
    if not isinstance(value, dict):
        raise DigestMismatchError(message)
    if set(value) != fields:
        raise DigestMismatchError(message)


def _is_nonblank_stored_text(value):
    return isinstance(value, str) and bool(value.strip())


def _validate_operation_intent_shape(intent):
    _require_exact_mapping_keys(intent, _OPERATION_INTENT_FIELDS,
                                "Persisted operation intent has unknown or missing fields.")
    if not all((
        _is_nonblank_stored_text(intent["event_type"]),
        _is_sha256_text(intent["payload_sha256"]),
        isinstance(intent["state_writes"], list),
        _is_sha256_text(intent["operation_sha256"]),
        _is_sha256_text(intent["dependency_set_sha256"]),
        isinstance(intent["source_dependencies"], list),
    )):
        raise DigestMismatchError("Persisted operation intent values are invalid.")
    for dependency in intent["source_dependencies"]:
        _validate_stored_dependency_shape(dependency)
    actual_dependency_digest = context_identity_sha256("freeze_dependencies", {
        "dependencies": intent["source_dependencies"],
    })
    if actual_dependency_digest != intent["dependency_set_sha256"]:
        raise DigestMismatchError("Persisted source dependencies do not match their set digest.")
    for write in intent["state_writes"]:
        _validate_stored_write_shape(write)


def _validate_stored_dependency_shape(dependency):
    _require_exact_mapping_keys(dependency, _SOURCE_DEPENDENCY_FIELDS,
                                "Persisted source dependency is malformed.")
    _require_exact_mapping_keys(dependency["source_ref"], _RECORD_REF_FIELDS,
                                "Persisted source dependency is malformed.")
    _require_exact_mapping_keys(dependency["raw_artifact_ref"], _ARTIFACT_REF_FIELDS,
                                "Persisted source dependency is malformed.")
    _require_exact_mapping_keys(dependency["independent_review_ref"], _RECORD_REF_FIELDS,
                                "Persisted source dependency is malformed.")
    if not all((
        isinstance(dependency["scope"], list),
        _is_nonblank_stored_text(dependency["delegation_id"]),
        type(dependency["delegation_version"]) is int,
        type(dependency["event_revision"]) is int,
    )):
        raise DigestMismatchError("Persisted source dependency is malformed.")


def _validate_stored_write_shape(write):
    if not isinstance(write, list) or len(write) != 3:
        raise DigestMismatchError("Persisted state-write intent is malformed.")
    if not all(_is_nonblank_stored_text(write[index]) for index in (0, 1)):
        raise DigestMismatchError("Persisted state-write intent is malformed.")
    envelope = write[2]
    _require_exact_mapping_keys(envelope, frozenset({"record_ref", "artifact_ref"}),
                                "Persisted state-write intent is malformed.")
    _require_exact_mapping_keys(envelope["record_ref"], _RECORD_REF_FIELDS,
                                "Persisted state-write intent is malformed.")
    _require_exact_mapping_keys(envelope["artifact_ref"], _ARTIFACT_REF_FIELDS,
                                "Persisted state-write intent is malformed.")


def _validate_freeze_dependencies_tx(db, dependencies, *, allow_revoked=False):
    entries = tuple(dependencies)
    keys = [(item.source_ref.id, item.source_ref.revision, item.source_ref.content_sha256,
             item.raw_artifact_ref.digest) for item in entries]
    if keys != sorted(keys) or len(keys) != len(set(keys)):
        raise ConcurrentWriteError("Freeze source dependencies must be unique and in canonical order.")
    return tuple(_validate_one_freeze_dependency_tx(db, item, allow_revoked) for item in entries)


def _validate_one_freeze_dependency_tx(db, dependency, allow_revoked):
    key = dependency.grant_id
    transition = _select_one(
        db,
        "SELECT stream,request_digest,receipt_id,principal_id,issuer,event_revision,event_sha256,receipt_json,target_json "
        "FROM bundle_authority_transitions WHERE idempotency_key=?", key,
    )
    grant = _select_one(
        db,
        "SELECT receipt_id,principal_id,request_digest,issuer FROM bundle_authority_grants WHERE idempotency_key=?",
        key,
    )
    if transition is None or grant is None:
        raise ConcurrentWriteError("A required source approval transition or grant is missing.")
    stream, request_sha, receipt_id, principal, issuer, revision, event_sha, receipt_text, target_text = transition
    if (stream, revision, event_sha) != (
            dependency.event_stream, dependency.event_revision, dependency.event_sha256):
        raise ConcurrentWriteError("The source approval event reference differs from its sealed dependency.")
    target, intent = _split_transition_payload(parse_json_strict(target_text))
    receipt = parse_json_strict(receipt_text)
    _validate_source_grant_tx(db, dependency, target, receipt, grant, receipt_id,
                              principal, request_sha, issuer, allow_revoked)
    event = _validate_source_event_tx(db, dependency, key, stream, revision, event_sha)
    _validate_source_operation_tx(dependency, target, intent, receipt, event,
                                  receipt_id, principal, issuer, request_sha)
    _validate_source_artifact_and_proof_tx(db, dependency, receipt_id, stream, event_sha)
    return {"receipt": receipt, "target": target, "principal_id": principal, "issuer": issuer}


def _validate_source_grant_tx(db, dependency, target, receipt, grant, receipt_id,
                              principal, request_sha, issuer, allow_revoked):
    if receipt_id != dependency.receipt_id or grant != (receipt_id, principal, request_sha, issuer):
        raise ConcurrentWriteError("The exact source approval grant does not match its sealed dependency.")
    revoked = db.execute(
        "SELECT 1 FROM bundle_authority_revocations WHERE receipt_id=?", (receipt_id,),
    ).fetchone()
    if revoked is not None and not allow_revoked:
        raise ConcurrentWriteError("A required source approval receipt has been revoked.")
    _validate_source_target(target, dependency)
    if receipt.get("receipt_id") != receipt_id or receipt.get("target") != target:
        raise ConcurrentWriteError("The stored source approval receipt does not bind its exact target.")


def _validate_source_event_tx(db, dependency, key, stream, revision, event_sha):
    row = _load_exact_event_tx(db, stream, revision)
    event = _source_event_from_row(stream, row)
    _validate_source_event_identity(event, key, event_sha)
    _verify_event_lineage_tx(db, stream, event_sha)
    _validate_source_event_payload(event, dependency)
    return event


def _load_exact_event_tx(db, stream, revision):
    return db.execute(
        "SELECT revision,event_type,payload,idempotency_key,created_at,event_sha256,parent_sha256 "
        "FROM bundle_events WHERE stream=? AND revision=?", (stream, revision),
    ).fetchone()


def _source_event_from_row(stream, row):
    if row is None:
        raise ConcurrentWriteError("The source approval event is missing.")

    return _event_from_row(stream, row)


def _validate_source_event_identity(event, key, event_sha):
    if (event["event_sha256"] != event_sha or event["idempotency_key"] != key
            or event["event_type"] != "source_approved"):
        raise ConcurrentWriteError("The source approval event identity differs from its transition.")


def _validate_source_event_payload(event, dependency):
    expected_payload = {
        "source_ref": dependency.source_ref.to_mapping(),
        "raw_source_sha256": dependency.raw_artifact_ref.digest,
        "classification_target_sha256": dependency.classification_target_sha256,
        "policy_sha256": dependency.policy_sha256,
        "scope": "source:approve",
        "independent_review_ref": dependency.independent_review_ref.to_mapping(),
    }
    if event["payload"] != expected_payload:
        raise ConcurrentWriteError("The source approval payload differs from its sealed dependency.")


def _validate_source_operation_tx(dependency, target, intent, receipt, event,
                                  receipt_id, principal, issuer, request_sha):
    payload = event["payload"]
    operation_sha = context_identity_sha256("authority_operation", {
        "target": target, "event_type": event["event_type"], "payload": payload, "state_writes": [],
    })
    if receipt.get("operation_sha256") != operation_sha:
        raise ConcurrentWriteError("The source approval operation digest does not recompute from its event.")
    if intent is not None and not _source_intent_matches(intent, event, payload, operation_sha):
        raise ConcurrentWriteError("The source approval operation intent is malformed.")
    transition_sha = context_identity_sha256("authority_transition_request", {
        "receipt_id": receipt_id, "principal_id": principal, "issuer": issuer,
        "delegation_id": target["delegation_id"],
        "delegation_version": target["delegation_version"], "target": target,
        "event_type": event["event_type"], "payload": payload, "state_writes": [],
    })
    if transition_sha != request_sha:
        raise ConcurrentWriteError("The source approval transition request digest does not recompute.")


def _source_intent_matches(intent, event, payload, operation_sha):
    empty_dependencies_sha = context_identity_sha256("freeze_dependencies", {"dependencies": []})
    return all((
        intent["event_type"] == event["event_type"],
        intent["payload_sha256"] == sha256_bytes(canonical_json(payload)),
        intent["state_writes"] == [], intent["source_dependencies"] == [],
        intent["dependency_set_sha256"] == empty_dependencies_sha,
        intent["operation_sha256"] == operation_sha,
    ))


def _validate_source_artifact_and_proof_tx(db, dependency, receipt_id, stream, event_sha):
    artifact = db.execute(
        "SELECT media_type,content FROM bundle_artifacts WHERE digest=?",
        (dependency.raw_artifact_ref.digest,),
    ).fetchone()
    _validate_source_artifact_row(artifact, dependency)
    proof_sha = _source_proof_sha(dependency, receipt_id, stream, event_sha)
    if proof_sha != dependency.proof_sha256:
        raise ConcurrentWriteError("The source proof digest does not match its exact stored evidence.")


def _validate_source_artifact_row(artifact, dependency):
    if (artifact is None or artifact[0] != dependency.raw_artifact_ref.media_type
            or len(artifact[1]) != dependency.raw_artifact_ref.byte_length
            or sha256_bytes(artifact[1]) != dependency.raw_artifact_ref.digest):
        raise DigestMismatchError("The source approval raw artifact does not match its pinned reference.")


def _source_proof_sha(dependency, receipt_id, stream, event_sha):
    proof = {
        "record_id": dependency.source_ref.id,
        "record_revision": dependency.source_ref.revision,
        "record_sha256": dependency.source_ref.content_sha256,
        "classification_target_sha256": dependency.classification_target_sha256,
        "policy_sha256": dependency.policy_sha256,
        "receipt_id": receipt_id, "workflow_stream": stream,
        "event_sha256": event_sha, "action": "source_approval",
        "raw_source_sha256": dependency.raw_artifact_ref.digest,
        "raw_source_media_type": dependency.raw_artifact_ref.media_type,
        "raw_source_byte_length": dependency.raw_artifact_ref.byte_length,
        "approval_scope": "source:approve",
        "independent_review_ref": dependency.independent_review_ref.to_mapping(),
    }
    return context_identity_sha256("classification_proof", proof)


def _validate_source_target(target, dependency):
    _validate_source_target_fields(target, dependency)
    _validate_source_target_context(target, dependency)


def _validate_source_target_fields(target, dependency):
    expected = {
        "action": "source_approval",
        "target_record_ref": dependency.source_ref.to_mapping(),
        "policy_sha256": dependency.policy_sha256,
        "scope": ["source:approve"],
        "delegation_id": dependency.delegation_id,
        "delegation_version": dependency.delegation_version,
        "classification_target_sha256": dependency.classification_target_sha256,
        "independent_intent_review_ref": dependency.independent_review_ref.to_mapping(),
    }
    if any(target.get(field) != value for field, value in expected.items()):
        raise ConcurrentWriteError("The source approval target differs from its sealed dependency.")


def _validate_source_target_context(target, dependency):
    context = target.get("classification_context")
    if not isinstance(context, dict):
        raise ConcurrentWriteError("The source approval target has no exact raw-source context.")
    expected_reference = dependency.source_ref.to_mapping()
    matches = []
    for item in context.get("raw_source_artifacts", []):
        is_mapping = isinstance(item, dict)
        if not is_mapping:
            continue
        has_exact_source_reference = item.get("source_ref") == expected_reference
        if has_exact_source_reference:
            matches.append(item)
    expected = {
        "source_ref": dependency.source_ref.to_mapping(),
        "raw_sha256": dependency.raw_artifact_ref.digest,
        "media_type": dependency.raw_artifact_ref.media_type,
        "byte_length": dependency.raw_artifact_ref.byte_length,
    }
    if matches != [expected]:
        raise ConcurrentWriteError("The source approval does not bind one exact raw artifact reference.")


def _verify_event_lineage_tx(db, stream, event_sha256=None):
    retain_event_sha256s = (event_sha256,) if event_sha256 is not None else ()
    lineage = _verified_stream_events_tx(
        db, stream, retain_event_sha256s=retain_event_sha256s,
    )
    if event_sha256 is not None and event_sha256 not in lineage.retained_events:
        raise DigestMismatchError("The source approval event lineage is invalid.")


def _verified_stream_events_tx(db, stream, *, retain_event_sha256s=(), recovery_gap_event_key=None):
    requested_event_shas = set(retain_event_sha256s)
    rows = db.execute(
        "SELECT revision,event_type,payload,idempotency_key,created_at,event_sha256,parent_sha256 "
        "FROM bundle_events WHERE stream=? ORDER BY revision", (stream,),
    )
    parent = None
    retained_events = {}
    recovery_gap_event_sha256 = None
    recovery_gap_match_count = 0
    expected_revision = 1
    page = rows.fetchmany(MAX_EVENT_PAGE_ROWS)
    while page:
        for row in page:
            event = _event_from_row(stream, row)
            _validate_event_lineage_item(event, expected_revision, parent)
            event_sha256 = event["event_sha256"]
            if event_sha256 in requested_event_shas:
                retained_events[event_sha256] = event
            if (recovery_gap_event_key is not None
                    and _is_matching_recovery_gap_event(event, recovery_gap_event_key)):
                recovery_gap_match_count += 1
                if recovery_gap_match_count == 1:
                    recovery_gap_event_sha256 = event_sha256
            parent = event_sha256
            expected_revision += 1
        page = rows.fetchmany(MAX_EVENT_PAGE_ROWS)
    head = db.execute("SELECT revision,digest FROM bundle_heads WHERE stream=?", (stream,)).fetchone()
    last_revision = expected_revision - 1
    _validate_verified_stream_head_tail(last_revision, parent, head)
    return _VerifiedStreamLineage(
        retained_events, recovery_gap_event_sha256, recovery_gap_match_count,
    )


def _validate_event_lineage_item(event, expected_revision, parent):
    if event["revision"] != expected_revision or event["parent_sha256"] != parent:
        raise DigestMismatchError("The source approval event lineage is invalid.")
    if _event_digest(event) != event["event_sha256"]:
        raise DigestMismatchError("The source approval event lineage is invalid.")


def _validate_verified_stream_head_tail(last_revision, last_event_sha256, head):
    if last_revision and head != (last_revision, last_event_sha256):
        raise DigestMismatchError("The current stream head does not match its verified event lineage.")
    if not last_revision and head is not None:
        raise DigestMismatchError("The current stream head does not match its verified event lineage.")


def _recovered_state_pointer_event_shas(db, state_writes):
    event_shas = set()
    for namespace, key, _expected_value in state_writes:
        row = db.execute(
            "SELECT updated_event_sha256 FROM bundle_context_state WHERE namespace=? AND state_key=?",
            (namespace, key),
        ).fetchone()
        if row is not None:
            event_shas.add(row[0])
    return event_shas


def _verify_recovered_state_writes(db, stream, event, state_writes, events_by_sha):
    for write in state_writes:
        _verify_recovered_state_write(db, stream, event, events_by_sha, write)


def _verify_recovered_state_write(db, stream, event, events_by_sha, write):
    namespace, key, expected_value = write
    _verify_recovered_write_value(db, expected_value)
    current = _load_recovered_context_pointer(db, namespace, key)
    parsed_current = _parse_recovered_context_pointer(db, current)
    _verify_recovered_pointer_lineage(
        db, stream, event, events_by_sha, namespace, key, current, parsed_current,
        expected_value,
    )


def _verify_recovered_write_value(db, expected_value):
    _require_context_envelope(expected_value)
    if _validated_context_references(db, expected_value) != expected_value:
        raise DigestMismatchError("The recovered write no longer resolves to its exact immutable record and artifact.")


def _load_recovered_context_pointer(db, namespace, key):
    current = db.execute(
        "SELECT value_json,value_sha256,updated_event_sha256 FROM bundle_context_state "
        "WHERE namespace=? AND state_key=?", (namespace, key),
    ).fetchone()
    if current is None or sha256_bytes(current[0].encode("utf-8")) != current[1]:
        raise DigestMismatchError("A recovered context pointer is missing or has a bad digest.")
    return current


def _parse_recovered_context_pointer(db, current):
    parsed = parse_json_strict(current[0])
    if _validated_context_references(db, parsed) != parsed:
        raise DigestMismatchError("The current context pointer no longer resolves to its exact immutable record.")
    return parsed


def _verify_recovered_pointer_lineage(db, stream, event, events_by_sha, namespace, key,
                                     current, parsed_current, expected_value):
    updater = events_by_sha.get(current[2])
    if updater is None:
        raise DigestMismatchError("The current context pointer updater is not in the verified workflow lineage.")
    if updater["revision"] < event["revision"]:
        raise DigestMismatchError("The current context pointer predates the recovered operation.")
    if updater["revision"] == event["revision"]:
        _verify_original_recovered_pointer(updater, event, parsed_current, expected_value)
        return
    _require_authorized_pointer_successor(
        db, stream, updater, namespace, key, parsed_current,
    )


def _verify_original_recovered_pointer(updater, event, parsed_current, expected_value):
    if updater["event_sha256"] != event["event_sha256"] or parsed_current != expected_value:
        raise DigestMismatchError("The original operation pointer differs from its exact state write.")


def _require_authorized_pointer_successor(db, stream, updater, namespace, key, current_value):
    row = db.execute(
        "SELECT idempotency_key,request_digest,receipt_id,principal_id,issuer,event_revision,"
        "event_sha256,receipt_json,target_json FROM bundle_authority_transitions "
        "WHERE stream=? AND event_revision=? AND event_sha256=?",
        (stream, updater["revision"], updater["event_sha256"]),
    ).fetchone()
    if row is None:
        raise DigestMismatchError("A superseding context pointer has no authority transition lineage.")
    _verify_pointer_successor_operation_tx(db, row, updater, namespace, key, current_value)


def _verify_pointer_successor_operation_tx(db, row, updater, namespace, key, current_value):
    idempotency_key, request_sha, receipt_id, principal, issuer, _revision, _event_sha, receipt_text, target_text = row
    stored_target, stored_intent = _split_transition_payload(parse_json_strict(target_text))
    if stored_intent is None:
        raise ConcurrentWriteError("A superseding context pointer has no exact operation intent.")
    receipt = parse_json_strict(receipt_text)
    _require_pointer_successor_receipt(receipt, receipt_id, stored_target, updater["stream"])
    _validate_recovered_grant_tx(db, idempotency_key, receipt_id, principal, request_sha, issuer)
    if updater["idempotency_key"] != idempotency_key:
        raise ConcurrentWriteError("A superseding authority transition event does not match its pointer.")
    successor_event = updater
    state_writes = stored_intent["state_writes"]
    event_type = successor_event["event_type"]
    payload = successor_event["payload"]
    _validate_recovered_intent_event(stored_intent, event_type, payload, state_writes)
    _validate_recovered_intent_operation(
        stored_target, stored_intent, receipt_text, event_type, payload, state_writes,
    )
    _validate_recovered_intent_request(
        stored_target, request_sha, receipt_id, principal, issuer,
        event_type, payload, state_writes,
    )
    _validate_recovered_dependencies_tx(db, stored_intent)
    _require_pointer_successor_write(state_writes, namespace, key, current_value)


def _require_pointer_successor_receipt(receipt, receipt_id, target, stream):
    if (not isinstance(receipt, dict) or receipt.get("receipt_id") != receipt_id
            or receipt.get("target") != target or target.get("workflow_stream") != stream):
        raise ConcurrentWriteError("A superseding transition receipt does not bind its exact target.")


def _require_pointer_successor_write(state_writes, namespace, key, current_value):
    current_value_bytes = canonical_json(current_value)
    for write in state_writes:
        if (write[0] == namespace and write[1] == key
                and canonical_json(write[2]) == current_value_bytes):
            return
    raise DigestMismatchError("A superseding transition does not prove the exact context state write.")

def _resolve_completed_transition(db, prior, admission, stream, *, request_digest, receipt_id,
                                  event_type, payload_text, receipt_payload, target_payload,
                                  idempotency_key, operation_intent=None):
    principal_id, issuer = admission["principal_id"], admission["issuer"]
    _validate_completed_transition_identity(
        prior, stream, request_digest, receipt_id, principal_id, issuer,
    )
    stored_target, stored_intent = _split_transition_payload(parse_json_strict(prior[8]))
    _validate_completed_transition_request(
        prior, receipt_payload, stored_target, target_payload, stored_intent, operation_intent,
    )
    _require_current_read(db, admission)
    row = _completed_event_row(db, prior, stream, event_type, payload_text)
    _verify_completed_intent_retry(stored_target, stored_intent, event_type,
                                   payload_text, receipt_payload, operation_intent)
    _validate_completed_grant(db, idempotency_key, receipt_id, principal_id,
                              request_digest, issuer)
    event = _event_from_row(stream, (row[0], row[1], row[2], row[3], row[4], row[5], row[6]))
    return {"replayed": True, "admission": admission, "event": event}


def _validate_completed_transition_identity(prior, stream, request_digest, receipt_id,
                                            principal_id, issuer):
    expected = (stream, request_digest, receipt_id, principal_id, issuer)
    if prior[:5] != expected:
        raise ConcurrentWriteError("The idempotency key names another authority transition.")


def _validate_completed_transition_request(prior, receipt_payload, stored_target,
                                           target_payload, stored_intent, operation_intent):
    if json.loads(prior[7]) != receipt_payload or stored_target != target_payload:
        raise ConcurrentWriteError("A retry must preserve the original receipt and exact target.")
    if stored_intent is not None and operation_intent is not None and stored_intent != operation_intent:
        raise ConcurrentWriteError("A retry must preserve the original receipt and exact target.")


def _verify_completed_intent_retry(stored_target, stored_intent, event_type,
                                   payload_text, receipt_payload, operation_intent):
    if stored_intent is None or operation_intent is not None:
        return
    payload = parse_json_strict(payload_text)
    operation_sha = context_identity_sha256("authority_operation", {
        "target": stored_target, "event_type": event_type,
        "payload": payload, "state_writes": stored_intent["state_writes"],
    })
    comparisons = (
        (stored_intent["event_type"], event_type),
        (stored_intent["payload_sha256"], sha256_bytes(canonical_json(payload))),
        (stored_intent["operation_sha256"], operation_sha),
        (receipt_payload.get("operation_sha256"), operation_sha),
    )
    if any(left != right for left, right in comparisons):
        raise ConcurrentWriteError("The completed transition intent does not match its signed event.")


def _validate_completed_grant(db, idempotency_key, receipt_id, principal_id, request_digest, issuer):
    grant = _select_one(
        db, "SELECT receipt_id,principal_id,request_digest,issuer FROM bundle_authority_grants WHERE idempotency_key=?",
        idempotency_key,
    )
    if grant != (receipt_id, principal_id, request_digest, issuer):
        raise ConcurrentWriteError("The completed authority grant does not match its transition.")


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
                            receipt_payload, target_payload, state_writes, operation_intent):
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
        receipt_payload, target_payload, operation_intent,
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
                              receipt_payload, target_payload, operation_intent):
    stored_target = dict(target_payload)
    if operation_intent is not None:
        stored_target["operation_intent"] = operation_intent
    db.execute(
        "INSERT INTO bundle_authority_transitions VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (key, stream, admission["request_digest"], receipt_id, admission["principal_id"], admission["issuer"],
         revision, event_sha, time.time(), canonical_json(receipt_payload).decode("utf-8"),
         canonical_json(stored_target).decode("utf-8")),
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
        "stream": stream,
        "revision": next_revision, "event_type": event_type,
        "payload": json.loads(payload_text), "parent_sha256": parent_digest,
    }
    event_sha256 = context_identity_sha256("event", identity)
    request_digest = context_identity_sha256("event_request", {**identity, "expected_revision": expected_revision})
    return identity, event_sha256, request_digest


def _event_from_row(stream, row):
    revision, event_type, payload_text, key, created_at, event_sha, parent_sha = row
    payload = parse_json_strict(payload_text)
    return {
        "stream": stream, "revision": revision, "event_type": event_type,
        "payload": payload, "idempotency_key": key, "created_at": created_at,
        "event_sha256": event_sha, "parent_sha256": parent_sha,
    }


def _event_digest(event):
    return context_identity_sha256("event", {
        "stream": event["stream"], "revision": event["revision"],
        "event_type": event["event_type"], "payload": event["payload"],
        "parent_sha256": event["parent_sha256"],
    })


def _event_page_envelope(page):
    return {
        "stream": page.next_cursor.stream,
        "from": {"revision": page.start_cursor.revision, "event_sha256": page.start_cursor.event_sha256},
        "next": {"revision": page.next_cursor.revision, "event_sha256": page.next_cursor.event_sha256},
        "has_more": page.has_more,
        "events": [
            {"revision": event.revision, "event_type": event.event_type, "payload": event.payload,
             "idempotency_key": event.idempotency_key, "created_at": event.created_at,
             "event_sha256": event.event_sha256, "parent_sha256": event.parent_sha256}
            for event in page.events
        ],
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


def _capture_lease_resource(lease_id):
    try:
        label, device, inode = lease_id.rsplit(":", 2)
        if not all((label, device, inode)):
            raise ValueError
        return int(device), int(inode)
    except (AttributeError, ValueError) as exc:
        raise ConcurrentWriteError("The original capture lease has no exact lock resource identity.") from exc


def _require_capture_digest(value):
    if not _is_sha256_text(value):
        raise ValidationError("Recovery origin and inventory identities must be lowercase SHA-256 values.")


def _stored_capture_identity_tx(db, key):
    from types import SimpleNamespace
    from .capture import _capture_inventory_sha256, _capture_origin_sha256, _parse_snapshot

    row = db.execute(
        "SELECT request_sha256,before_artifact_sha256,packet_artifact_sha256,expected_parent_sha256,"
        "actor_json,host_lease_id,capture_policy_json,journal_version "
        "FROM bundle_capture_operations WHERE idempotency_key=?", (key,),
    ).fetchone()
    if row is None:
        raise ConcurrentWriteError("The capture operation is unavailable for identity validation.")
    before_artifact_sha256 = row[1]
    artifact_parameters = (before_artifact_sha256,)
    artifact = db.execute(
        "SELECT content FROM bundle_artifacts WHERE digest=?", artifact_parameters,
    ).fetchone()
    _verify_artifact_row(artifact, before_artifact_sha256, missing_message="The original before artifact is unavailable.")
    manifest = _parse_snapshot(artifact[0], None)
    paths = tuple(manifest["selected_paths"])
    inventory_sha = _capture_inventory_sha256(key, paths)
    idempotency_key = key
    request_sha256 = row[0]
    before_artifact_sha256 = row[1]
    packet_artifact_sha256 = row[2]
    expected_parent_sha256 = row[3]
    actor = parse_json_strict(row[4])
    host_lease_id = row[5]
    capture_policy = parse_json_strict(row[6])
    journal = SimpleNamespace(
        idempotency_key=idempotency_key, request_sha256=request_sha256,
        before_artifact_sha256=before_artifact_sha256,
        packet_artifact_sha256=packet_artifact_sha256,
        expected_parent_sha256=expected_parent_sha256, actor=actor,
        host_lease_id=host_lease_id, capture_policy=capture_policy,
    )
    return _capture_origin_sha256(journal, inventory_sha), inventory_sha, row[7]


def _verify_capture_attempt_identity_tx(db, key, row):
    if row is None:
        raise ConcurrentWriteError("The exact capture recovery generation is unavailable.")
    origin_sha, inventory_sha, _ = _stored_capture_identity_tx(db, key)
    if row[3] != origin_sha or row[4] != inventory_sha:
        raise DigestMismatchError("The recovery generation does not match the immutable capture origin.")


def _select_capture_attempt(db, key, generation):
    return db.execute(
        "SELECT operation_key,generation,ticket_id,origin_sha256,inventory_sha256,"
        "original_journal_version,operation_journal_version,owner_nonce,phase,"
        "attempt_row_version,published_observation_sequence,published_event_sha256,updated_at "
        "FROM bundle_capture_recovery_attempt WHERE operation_key=? AND generation=?",
        (key, generation),
    ).fetchone()


def _capture_attempt_mapping(row):
    names = (
        "operation_key", "generation", "ticket_id", "origin_sha256", "inventory_sha256",
        "original_journal_version", "operation_journal_version", "owner_nonce", "phase",
        "attempt_row_version", "published_observation_sequence", "published_event_sha256", "updated_at",
    )
    return dict(zip(names, row, strict=True))


def _legacy_capture_state_tx(db, key, origin_sha256, inventory_sha256):
    lease = db.execute(
        "SELECT lease_state,recovery_lease_id FROM bundle_capture_lease "
        "WHERE lease_id=1 AND idempotency_key=?", (key,),
    ).fetchone()
    operation = _capture_operation_recovery_row(db, key)
    stored_origin, stored_inventory, _ = _stored_capture_identity_tx(db, key)
    if stored_origin != origin_sha256 or stored_inventory != inventory_sha256:
        raise DigestMismatchError("The legacy recovery fence does not match the saved capture origin.")
    return lease, operation


def _validate_legacy_recovery_ticket(lease, operation):
    if (lease is None or lease[0] != "release_pending" or not lease[1]
            or operation is None or operation[0] not in {"cleanup_pending", "unknown_after_restart", "reconciled"}):
        raise ConcurrentWriteError("The legacy recovery fence is not a completed publication.")
    ticket_id = lease[1]
    if ticket_id == operation[4]:
        raise ConcurrentWriteError("An original editing lease cannot be reused as a recovery ticket.")
    if _capture_lease_resource(ticket_id) != _capture_lease_resource(operation[4]):
        raise DigestMismatchError("The legacy recovery fence names another Git lock resource.")
    return ticket_id


def _legacy_published_observation_tx(db, key, operation):
    rows = db.execute(
        "SELECT sequence,prior_sha256,observation_json,observation_sha256 "
        "FROM bundle_capture_observations WHERE operation_key=? ORDER BY sequence", (key,),
    ).fetchall()
    history = _capture_observation_history(rows, (operation[2], operation[3]))
    if not history:
        raise DigestMismatchError("The legacy recovery fence has no published observation.")
    _validate_capture_after_observation_tx(db, key, history)
    return history[-1]


def _legacy_recovery_event_sha_tx(db, key, operation):
    if operation[0] == "cleanup_pending":
        return operation[9]
    row = db.execute(
        "SELECT event_sha256 FROM bundle_events WHERE stream='workspace' AND idempotency_key=?",
        (f"capture-recovery:{key}:{operation[2]}",),
    ).fetchone()
    return row[0] if row is not None else None


def _legacy_recovery_attempt_mapping(key, ticket_id, origin_sha256, inventory_sha256, operation, event_sha):
    return {
        "operation_key": key, "generation": 0, "ticket_id": ticket_id,
        "origin_sha256": origin_sha256, "inventory_sha256": inventory_sha256,
        "original_journal_version": None, "operation_journal_version": operation[1],
        "owner_nonce": uuid.uuid4().hex, "phase": "release_pending",
        "attempt_row_version": 0, "published_observation_sequence": operation[2],
        "published_event_sha256": event_sha, "updated_at": time.time(),
    }


def _capture_attempt_tuple(attempt):
    names = (
        "operation_key", "generation", "ticket_id", "origin_sha256", "inventory_sha256",
        "original_journal_version", "operation_journal_version", "owner_nonce", "phase",
        "attempt_row_version", "published_observation_sequence", "published_event_sha256", "updated_at",
    )
    return tuple(attempt[name] for name in names)


def _validate_prepublication_cleanup_owner(attempt, adapter):
    if attempt[10] is not None:
        raise ConcurrentWriteError("Only an unpublished recovery attempt can enter pre-publication cleanup.")
    if attempt[8] == "release_pending":
        return
    cleanup_ready = getattr(adapter, "recovery_lease_cleanup_ready", None)
    if (attempt[8] == "acquired" and callable(cleanup_ready)
            and cleanup_ready(attempt[2], attempt[1], attempt[7]) is True):
        return
    local_lock = getattr(adapter, "recovery_lease_valid", None)
    if attempt[8] == "reserved" and callable(local_lock) and local_lock(attempt[2], attempt[1], attempt[7]) is True:
        return
    raise ConcurrentWriteError("Only an unpublished recovery attempt can enter pre-publication cleanup.")


def _validate_recovery_journal_version(db, key, attempt):
    operation = db.execute(
        "SELECT journal_version FROM bundle_capture_operations WHERE idempotency_key=?", (key,),
    ).fetchone()
    if operation is None or operation[0] != attempt[6]:
        raise ConcurrentWriteError("The recovery attempt no longer matches the capture journal.")


def _capture_attempt_for_acquisition_tx(db, key, expected):
    current = _load_exact_capture_attempt_tx(db, key, expected)
    operation = db.execute(
        "SELECT state,journal_version FROM bundle_capture_operations WHERE idempotency_key=?",
        (key,),
    ).fetchone()
    if operation is None or operation[1] != current[6]:
        raise ConcurrentWriteError("The recovery attempt no longer matches the capture journal.")
    if current[8] not in {"reserved", "acquired", "retirement_proven"}:
        raise ConcurrentWriteError("The recovery attempt is not available for acquisition.")
    return current


def _acquire_preassigned_capture_ticket(adapter, attempt):
    nonce = uuid.uuid4().hex
    acquire = getattr(adapter, "acquire_recovery_lease", None)
    if not callable(acquire):
        raise ValidationError("The recovery adapter cannot acquire a preassigned recovery ticket.")
    lease_id = acquire(attempt[2], attempt[1], nonce)
    if lease_id != attempt[2]:
        raise ConcurrentWriteError("The recovery adapter changed the preassigned ticket identity.")
    return nonce


def _record_capture_attempt_acquired_tx(db, key, current, nonce):
    updated_at = time.time()
    operation_key = key
    generation = current[1]
    ticket_id = current[2]
    expected_nonce = current[7]
    expected_phase = current[8]
    attempt_version = current[9]
    parameters = (
        nonce, updated_at, operation_key, generation, ticket_id,
        expected_nonce, expected_phase, attempt_version,
    )
    cursor = db.execute(
        "UPDATE bundle_capture_recovery_attempt SET phase='acquired',owner_nonce=?,"
        "attempt_row_version=attempt_row_version+1,updated_at=? WHERE operation_key=? AND generation=? "
        "AND ticket_id=? AND owner_nonce=? AND phase=? AND attempt_row_version=?",
        parameters,
    )
    if cursor.rowcount != 1:
        raise ConcurrentWriteError("The recovery attempt changed during lock acquisition.")
    return _capture_attempt_mapping(_select_capture_attempt(db, key, current[1]))


def _mark_recovery_release_pending_tx(db, key, attempt):
    _transition_capture_attempt_tx(
        db, key, attempt, "release_pending",
        "The recovery attempt changed during cleanup preparation.",
    )


def _insert_legacy_capture_recovery_attempt_tx(db, attempt):
    db.execute(
        "INSERT INTO bundle_capture_recovery_attempt(operation_key,generation,ticket_id,origin_sha256,"
        "inventory_sha256,original_journal_version,operation_journal_version,owner_nonce,phase,"
        "attempt_row_version,published_observation_sequence,published_event_sha256,updated_at) "
        "VALUES(?,0,?,?,?,NULL,?,?,?,0,?,?,?)",
        (attempt["operation_key"], attempt["ticket_id"], attempt["origin_sha256"],
         attempt["inventory_sha256"], attempt["operation_journal_version"], attempt["owner_nonce"],
         attempt["phase"], attempt["published_observation_sequence"],
         attempt["published_event_sha256"], attempt["updated_at"]),
    )


def _validate_capture_recovery_reservation_tx(db, key, origin_sha256, inventory_sha256):
    operation = db.execute(
        "SELECT state,journal_version,host_lease_id FROM bundle_capture_operations WHERE idempotency_key=?",
        (key,),
    ).fetchone()
    if operation is None:
        raise ConcurrentWriteError("The capture operation is unavailable for recovery.")
    stored_origin, stored_inventory, stored_version = _stored_capture_identity_tx(db, key)
    if stored_origin != origin_sha256 or stored_inventory != inventory_sha256 or stored_version != operation[1]:
        raise ConcurrentWriteError("The capture identity changed before recovery reservation.")
    return operation


def _existing_capture_recovery_attempt_tx(db, key, origin_sha256, inventory_sha256):
    row = db.execute(
        "SELECT operation_key,generation,ticket_id,origin_sha256,inventory_sha256,"
        "original_journal_version,operation_journal_version,owner_nonce,phase,"
        "attempt_row_version,published_observation_sequence,published_event_sha256,updated_at "
        "FROM bundle_capture_recovery_attempt WHERE operation_key=? "
        "AND phase NOT IN ('closed_prepublication','closed_published')",
        (key,),
    ).fetchone()
    if row is None:
        return None
    result = _capture_attempt_mapping(row)
    if result["origin_sha256"] != origin_sha256 or result["inventory_sha256"] != inventory_sha256:
        raise ConcurrentWriteError("An unresolved recovery attempt has another capture origin.")
    return result


def _insert_capture_recovery_reservation_tx(db, key, operation, origin_sha256, inventory_sha256):
    device, inode = _capture_lease_resource(operation[2])
    _require_capture_recovery_fence_tx(db, key, operation[0])
    generation_row = db.execute(
        "SELECT COALESCE(MAX(generation),0) FROM bundle_capture_recovery_attempt WHERE operation_key=?",
        (key,),
    ).fetchone()
    generation = generation_row[0] + 1
    ticket_id = f"{uuid.uuid4().hex}:{device}:{inode}"
    owner_nonce = uuid.uuid4().hex
    now = time.time()
    original_journal_version = operation[1]
    operation_journal_version = operation[1]
    insert_values = (
        key, generation, ticket_id, origin_sha256, inventory_sha256,
        original_journal_version, operation_journal_version, owner_nonce, now,
    )
    db.execute(
        "INSERT INTO bundle_capture_recovery_attempt(operation_key,generation,ticket_id,origin_sha256,"
        "inventory_sha256,original_journal_version,operation_journal_version,owner_nonce,phase,"
        "attempt_row_version,published_observation_sequence,published_event_sha256,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?, 'reserved',0,NULL,NULL,?)",
        insert_values,
    )
    return {
        "operation_key": key, "generation": generation, "ticket_id": ticket_id,
        "origin_sha256": origin_sha256, "inventory_sha256": inventory_sha256,
        "original_journal_version": operation[1], "operation_journal_version": operation[1],
        "owner_nonce": owner_nonce, "phase": "reserved", "attempt_row_version": 0,
        "published_observation_sequence": None, "published_event_sha256": None, "updated_at": now,
    }


def _require_capture_recovery_fence_tx(db, key, operation_state):
    lease = db.execute(
        "SELECT idempotency_key FROM bundle_capture_lease WHERE lease_id=1",
    ).fetchone()
    if lease is None and operation_state == "incomplete":
        db.execute(
            "INSERT INTO bundle_capture_lease(lease_id,idempotency_key,acquired_at,lease_state,recovery_lease_id) "
            "VALUES(1,?,?,'active',NULL)", (key, time.time()),
        )
        lease = (key,)
    if lease is None or lease[0] != key:
        raise ConcurrentWriteError("The durable logical-edit lease is unavailable for recovery.")


def _validate_capture_recovery_release_tx(db, key, attempt, published):
    current = _load_exact_capture_attempt_tx(db, key, attempt)
    if current[8] not in {"release_pending", "retirement_proven"}:
        raise ConcurrentWriteError("The recovery attempt is not pending exact cleanup.")
    if (current[10] is not None) != published:
        raise ConcurrentWriteError("The recovery attempt cleanup path does not match its publication state.")
    operation = db.execute(
        "SELECT journal_version FROM bundle_capture_operations WHERE idempotency_key=?", (key,),
    ).fetchone()
    if operation is None or operation[0] != current[6]:
        raise ConcurrentWriteError("The recovery attempt journal version changed before cleanup.")
    return current


def _load_exact_capture_attempt_tx(db, key, expected):
    current = _select_capture_attempt(db, key, expected.get("generation"))
    _require_same_capture_attempt(current, expected)
    _verify_capture_attempt_identity_tx(db, key, current)
    return current


def _capture_recovery_lease_method(adapter, name):
    method = getattr(adapter, name, None)
    if not callable(method):
        raise ValidationError("The recovery adapter cannot prove and release its exact ticket.")
    return method


def _mark_capture_recovery_retirement_tx(db, current):
    operation_key = current[0]
    generation = current[1]
    _transition_capture_attempt_tx(
        db, operation_key, current, "retirement_proven",
        "The recovery attempt changed while proving lock retirement.",
    )
    return _capture_attempt_mapping(_select_capture_attempt(db, operation_key, generation))


def _close_prepublication_capture_attempt_tx(db, current):
    operation_key = current[0]
    _transition_capture_attempt_tx(
        db, operation_key, current, "closed_prepublication",
        "The recovery attempt changed while closing its exact ticket.",
    )


def _transition_capture_attempt_tx(db, operation_key, attempt, next_phase, failure_message):
    updated_at = time.time()
    generation = attempt[1]
    parameters = (
        next_phase, updated_at, operation_key, generation, attempt[2], attempt[7], attempt[8], attempt[9],
    )
    cursor = db.execute(
        "UPDATE bundle_capture_recovery_attempt SET phase=?,"
        "attempt_row_version=attempt_row_version+1,updated_at=? WHERE operation_key=? AND generation=? "
        "AND ticket_id=? AND owner_nonce=? AND phase=? AND attempt_row_version=?",
        parameters,
    )
    if cursor.rowcount != 1:
        raise ConcurrentWriteError(failure_message)


def _require_same_capture_attempt(row, expected):
    if row is None or not isinstance(expected, dict):
        raise ConcurrentWriteError("The exact capture recovery generation is unavailable.")
    actual = _capture_attempt_mapping(row)
    for key in (
        "operation_key", "generation", "ticket_id", "origin_sha256", "inventory_sha256",
        "original_journal_version", "operation_journal_version", "owner_nonce", "phase", "attempt_row_version",
        "published_observation_sequence", "published_event_sha256",
    ):
        if actual[key] != expected.get(key):
            raise ConcurrentWriteError("The exact capture recovery generation changed concurrently.")


def _close_published_capture_attempt_tx(db, key, expected):
    row = _select_capture_attempt(db, key, expected.get("generation"))
    _require_same_capture_attempt(row, expected)
    _verify_capture_attempt_identity_tx(db, key, row)
    if row[8] not in {"release_pending", "retirement_proven"} or row[10] is None:
        raise ConcurrentWriteError("Only a published recovery generation can close with the capture fence.")
    operation_version = _verify_published_attempt_lineage_tx(db, key, row)
    _record_closed_published_attempt_tx(db, key, row, operation_version)


def _verify_published_attempt_lineage_tx(db, key, row):
    operation_row = _capture_operation_recovery_row(db, key)
    observation_rows = db.execute(
        "SELECT sequence,prior_sha256,observation_json,observation_sha256 "
        "FROM bundle_capture_observations WHERE operation_key=? ORDER BY sequence", (key,),
    ).fetchall()
    history = _capture_observation_history(
        observation_rows, (operation_row[2], operation_row[3]),
    )
    if row[10] > len(history):
        raise DigestMismatchError("The published recovery observation is missing.")
    _verify_capture_recovery_event_tx(db, key, row, history[row[10] - 1])
    operation_version = db.execute(
        "SELECT journal_version FROM bundle_capture_operations WHERE idempotency_key=?", (key,),
    ).fetchone()
    if operation_version is None:
        raise ConcurrentWriteError("The published recovery operation is unavailable.")
    return operation_version[0]


def _record_closed_published_attempt_tx(db, key, row, operation_version):
    updated_at = time.time()
    operation_key = key
    generation = row[1]
    ticket_id = row[2]
    owner_nonce = row[7]
    phase = row[8]
    attempt_version = row[9]
    observation_sequence = row[10]
    event_sha256 = row[11]
    parameters = (
        operation_version, updated_at, operation_key, generation, ticket_id,
        owner_nonce, phase, attempt_version, observation_sequence, event_sha256,
    )
    cursor = db.execute(
        "UPDATE bundle_capture_recovery_attempt SET phase='closed_published',operation_journal_version=?,"
        "attempt_row_version=attempt_row_version+1,updated_at=? WHERE operation_key=? AND generation=? "
        "AND ticket_id=? AND owner_nonce=? AND phase=? AND attempt_row_version=? "
        "AND published_observation_sequence=? AND published_event_sha256 IS ?",
        parameters,
    )
    if cursor.rowcount != 1:
        raise ConcurrentWriteError("The published recovery generation changed before fence release.")


def _verify_capture_recovery_event_tx(db, key, attempt_row, observation):
    return _event_for_recovery_observation_tx(db, key, attempt_row, observation)


def _event_for_recovery_observation_tx(db, key, attempt_row, observation):
    if observation.get("category") == "cleanup_recovered":
        return _verify_published_capture_event_tx(db, key)
    event = _verify_capture_gap_event_tx(db, key, attempt_row, observation)
    retain_event_sha256s = (event["event_sha256"],) if event is not None else ()
    lineage = _verified_stream_events_tx(
        db, "workspace", retain_event_sha256s=retain_event_sha256s,
    )
    if event is not None and event["event_sha256"] not in lineage.retained_events:
        raise DigestMismatchError("The exact recovery gap event is unavailable.")
    return event


def _verify_recovery_publication_tx(db, key, attempt):
    observation = _published_recovery_observation_tx(db, key, attempt)
    event = _verify_capture_recovery_event_tx(db, key, attempt, observation)
    _verify_published_recovery_event_digest(event, attempt[11])
    return event


def _published_recovery_observation_tx(db, key, attempt):
    _validate_published_recovery_pointer(attempt)
    operation = _capture_operation_recovery_row(db, key)
    _validate_recovery_journal_observation_pointer(operation, attempt[10])
    observations = _capture_observations_for_operation_tx(db, key)
    history = _capture_observation_history(observations, (operation[2], operation[3]))
    return _published_observation_from_history(history, attempt[10])


def _validate_published_recovery_pointer(attempt):
    if attempt[10] is None or (attempt[11] is not None and not _is_sha256_text(attempt[11])):
        raise ConcurrentWriteError("The recovery generation has no published evidence.")


def _validate_recovery_journal_observation_pointer(operation, sequence):
    if operation is None or operation[2] < sequence:
        raise DigestMismatchError("The recovery observation is not present in the capture journal.")


def _published_observation_from_history(history, sequence):
    if sequence > len(history):
        raise DigestMismatchError("The published recovery observation is missing.")
    return history[sequence - 1]


def _verify_published_recovery_event_digest(event, expected_sha256):
    actual_sha256 = event["event_sha256"] if event is not None else None
    if actual_sha256 != expected_sha256:
        raise DigestMismatchError("The published recovery event does not match its attempt.")


def _capture_observations_for_operation_tx(db, key):
    return db.execute(
        "SELECT sequence,prior_sha256,observation_json,observation_sha256 "
        "FROM bundle_capture_observations WHERE operation_key=? ORDER BY sequence", (key,),
    ).fetchall()


def _verify_capture_gap_event_tx(db, key, attempt_row, observation):
    identity = _capture_gap_event_row_tx(db, key, attempt_row[10])
    if identity is None:
        return _verify_missing_capture_gap_event_tx(db, key, attempt_row, observation)
    return _verify_exact_capture_gap_event_tx(db, key, identity, observation)


def _verify_missing_capture_gap_event_tx(db, key, attempt_row, observation):
    if attempt_row[11] is None and _capture_gap_without_event_is_valid_tx(db, key, observation):
        return None
    raise DigestMismatchError("The exact recovery gap event is unavailable.")


def _verify_exact_capture_gap_event_tx(db, key, identity, observation):
    event = _event_from_row("workspace", identity)
    operation = _capture_operation_recovery_row(db, key)
    expected_payload = _expected_capture_gap_payload(key, operation, observation, event)
    _validate_capture_gap_event_identity(event, expected_payload)
    return event


def _validate_capture_gap_event_identity(event, expected_payload):
    if event["event_type"] != "workspace_capture_gap" or event["payload"] != expected_payload:
        raise DigestMismatchError("The recovery gap event does not bind its exact observation.")
    allowed_prior_states = {"begun", "callback_running", "unknown_after_restart", "incomplete", "outcome_observed"}
    if expected_payload["prior_state"] not in allowed_prior_states:
        raise DigestMismatchError("The recovery gap event does not bind its exact observation.")


def _capture_gap_event_row_tx(db, key, sequence):
    return db.execute(
        "SELECT revision,event_type,payload,idempotency_key,created_at,event_sha256,parent_sha256 "
        "FROM bundle_events WHERE stream='workspace' AND idempotency_key=?",
        (f"capture-recovery:{key}:{sequence}",),
    ).fetchone()


def _capture_gap_without_event_is_valid_tx(db, key, observation):
    operation = db.execute(
        "SELECT before_artifact_sha256,after_artifact_sha256,committed_event_sha256 "
        "FROM bundle_capture_operations WHERE idempotency_key=?", (key,),
    ).fetchone()
    return (
        operation is not None and operation[0] == operation[1]
        and operation[2] is None and observation.get("category") == "observed_gap"
    )


def _expected_capture_gap_payload(key, operation, observation, event):
    return {
        "capture_key": key,
        "category": "observed_gap",
        "prior_state": event["payload"].get("prior_state"),
        "before_artifact_sha256": operation[6],
        "packet_artifact_sha256": operation[7],
        "observed_after_artifact_sha256": observation.get("after_artifact_sha256"),
        "actor": parse_json_strict(operation[8]),
    }


def _capture_from_row(key, row):
    if row is None:
        return None
    from .capture import CaptureJournal, CaptureState
    request_sha, state, before_sha, packet_sha, after_sha, parent_sha, outcome, actor, host_lease_id, event_sha, policy_json = row
    return CaptureJournal(
        key, request_sha, CaptureState(state), before_sha, packet_sha, after_sha, parent_sha,
        parse_json_strict(outcome), parse_json_strict(actor), host_lease_id, event_sha,
        parse_json_strict(policy_json),
    )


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
    if _validate_unavailable_capture_observation(state, after_sha, category, outcome):
        return
    _validate_available_capture_observation(state, after_sha, category, outcome, allowed)


def _validate_unavailable_capture_observation(state, after_sha, category, outcome):
    if after_sha is not None or category not in {"observation_blocked_by_policy", "lease_lost"}:
        return False
    reason = "policy_denied" if category == "observation_blocked_by_policy" else "lease_lost"
    expected = {"category": category, "workspace_artifact_sha256": None, "blocked_reason": reason}
    if state != "incomplete" or outcome != expected:
        raise ValidationError("An unavailable capture observation has a fixed reason and shape.")
    return True


def _validate_available_capture_observation(state, after_sha, category, outcome, allowed):
    if category not in allowed[state] or not _is_sha256_text(after_sha):
        raise ValidationError("Capture outcomes need a fixed category and observed artifact digest.")
    _validate_capture_patch(category, outcome)
    if outcome != _expected_capture_outcome(category, after_sha, outcome):
        raise ValidationError("Capture outcomes cannot persist callback data or arbitrary labels.")


def _capture_outcome_categories():
    return {
        "outcome_observed": {"completed"},
        "incomplete": {"callback_error", "lease_lost", "capture_conflict", "observation_blocked_by_policy", "observed_gap"},
        "unknown_after_restart": {"unknown_after_restart"},
        "reconciled": {"observed_gap"},
        "cleanup_pending": {"completed"},
    }


def _validate_capture_patch(category, outcome):
    patch = outcome.get("patch_sha256")
    if patch is not None and (category not in {"completed", "callback_error", "capture_conflict", "lease_lost", "observed_gap", "unknown_after_restart"} or not _is_sha256_text(patch)):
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
    if outcome.get("patch_unavailable") is not None:
        expected["patch_unavailable"] = "adapter_unavailable"
    if category == "observation_blocked_by_policy":
        expected["blocked_reason"] = "policy_denied"
    return expected


def _capture_outcome_value(category, after_sha, patch_sha=None, patch_unavailable=None):
    outcome = {"category": category, "workspace_artifact_sha256": after_sha}
    if patch_sha is not None:
        outcome["patch_sha256"] = patch_sha
        outcome["patch_artifact_sha256"] = patch_sha
    if patch_unavailable:
        outcome["patch_unavailable"] = "adapter_unavailable"
    if category == "observation_blocked_by_policy" or (category == "lease_lost" and after_sha is None):
        outcome["blocked_reason"] = "policy_denied" if category == "observation_blocked_by_policy" else "lease_lost"
    return outcome


def _validate_capture_update(key, state, after_sha, outcome):
    if not isinstance(state, str) or not isinstance(key, str) or not key.strip():
        raise ValidationError("Capture state updates need a valid key and state.")
    _validate_capture_outcome(state, after_sha, outcome)


def _is_sha256_text(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _nonempty_profile_text(value):
    return isinstance(value, str) and bool(value.strip())


def _validate_profile_artifact_budget(budget):
    if not isinstance(budget, ProfileArtifactBudgetV1):
        raise ValidationError("Profile artifact operations need an explicit typed budget.")


def _validate_profile_artifact_reference(reference, budget):
    from .contracts import ArtifactReference

    _validate_profile_artifact_budget(budget)
    if not isinstance(reference, ArtifactReference):
        raise ValidationError("Profile artifact operations need an immutable artifact reference.")
    if reference.byte_length > budget.byte_ceiling:
        raise ValidationError("Profile artifact exceeds its admitted byte ceiling.")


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
