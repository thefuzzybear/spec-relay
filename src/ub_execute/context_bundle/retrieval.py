"""Authorized, versioned hybrid retrieval at the knowledge-service boundary."""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass, replace
from typing import Callable, Protocol, Sequence
import json
import math
from pathlib import Path
import re
import sqlite3
import time
import uuid

from .errors import AuthorityError, ValidationError
from .identity import RecordRef, canonical_json, sha256_bytes


_SEMANTIC_STATES = {"unavailable", "indexing", "stale", "unsupported", "ready"}
_SOURCE_STATES = {"accepted", "proposed", "historical", "rejected"}


def _digest(value: str) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class RetrievalProfileV1:
    """Pinned model, text formatting, resource, and ranking policy."""

    profile_id: str
    model_id: str
    checkpoint_sha256: str
    tokenizer_sha256: str
    inference_sha256: str
    normalization_id: str
    dimension: int
    document_prefix: str
    code_query_prefix: str
    document_query_prefix: str
    chunking_policy_sha256: str
    exact_policy_id: str = "id-symbol-casefold-v1"
    lexical_policy_id: str = "sqlite-fts5-bm25-v1"
    dense_policy_id: str = "exact-cosine-l2-v1"
    graph_policy_id: str = "typed-context-graph-v1"
    fusion_policy_id: str = "rrf-v1"
    rrf_constant: int = 60
    max_query_chars: int = 4096
    max_query_tokens: int = 512
    max_document_chars: int = 12000
    max_batch: int = 8
    max_candidate_records: int = 4096
    max_graph_hops: int = 2
    max_graph_neighbors: int = 256
    max_result_count: int = 30
    max_result_chars: int = 24000
    timeout_ms: int = 5000

    def __post_init__(self):
        if (not self.profile_id.strip() or not self.model_id.strip()
                or any(not _digest(value) for value in (
                    self.checkpoint_sha256, self.tokenizer_sha256, self.inference_sha256,
                    self.chunking_policy_sha256))):
            raise ValidationError("Retrieval profile needs stable IDs and pinned artifact digests.")
        if self.normalization_id != "l2_unit_v1":
            raise ValidationError("Retrieval profile must name a supported vector normalization.")
        if (self.exact_policy_id != "id-symbol-casefold-v1"
                or self.lexical_policy_id != "sqlite-fts5-bm25-v1"
                or self.dense_policy_id != "exact-cosine-l2-v1"
                or self.graph_policy_id != "typed-context-graph-v1"
                or self.fusion_policy_id != "rrf-v1"):
            raise ValidationError("Retrieval profile names an unsupported ranking policy.")
        if (type(self.dimension) is not int or not 1 <= self.dimension <= 4096
                or type(self.rrf_constant) is not int or not 1 <= self.rrf_constant <= 10000
                or type(self.max_query_chars) is not int or not 1 <= self.max_query_chars <= 16384
                or type(self.max_query_tokens) is not int or not 1 <= self.max_query_tokens <= 4096
                or type(self.max_document_chars) is not int or not 256 <= self.max_document_chars <= 64000
                or type(self.max_batch) is not int or not 1 <= self.max_batch <= 64
                or type(self.max_candidate_records) is not int or not 1 <= self.max_candidate_records <= 100000
                or type(self.max_graph_hops) is not int or not 0 <= self.max_graph_hops <= 4
                or type(self.max_graph_neighbors) is not int or not 1 <= self.max_graph_neighbors <= 4096
                or type(self.max_result_count) is not int or not 1 <= self.max_result_count <= 100
                or type(self.max_result_chars) is not int or not 256 <= self.max_result_chars <= 100000
                or type(self.timeout_ms) is not int or not 1 <= self.timeout_ms <= 120000):
            raise ValidationError("Retrieval profile limits must use finite supported bounds.")
        if any(not isinstance(value, str) or not value.strip() for value in (
                self.document_prefix, self.code_query_prefix, self.document_query_prefix)):
            raise ValidationError("Retrieval prefixes must be explicit non-empty strings.")

    @property
    def sha256(self) -> str:
        body = {key: value for key, value in self.__dict__.items()}
        return sha256_bytes(canonical_json(body))


@dataclass(frozen=True)
class RetrievalNamespaceV1:
    project_id: str
    bundle_id: str
    run_id: str
    baseline_sha256: str
    overlay_sha256: str | None = None

    def __post_init__(self):
        if any(not value or not value.strip() for value in (self.project_id, self.bundle_id, self.run_id)):
            raise ValidationError("Retrieval namespace needs project, bundle, and run IDs.")
        if not _digest(self.baseline_sha256) or (self.overlay_sha256 is not None and not _digest(self.overlay_sha256)):
            raise ValidationError("Retrieval namespace needs exact baseline and overlay identities.")


@dataclass(frozen=True)
class RetrievalRequestV1:
    namespace: RetrievalNamespaceV1
    generation_id: str
    query: str
    query_kind: str
    exact_terms: tuple[str, ...] = ()
    limit: int = 10
    require_semantic: bool = False

    def __post_init__(self):
        if (not self.generation_id.strip() or not self.query.strip()
                or self.query_kind not in {"code", "document"}
                or type(self.limit) is not int or self.limit < 1
                or type(self.require_semantic) is not bool):
            raise ValidationError("Retrieval request fields must be explicit and bounded.")
        if any(not isinstance(term, str) or not term.strip() for term in self.exact_terms):
            raise ValidationError("Exact retrieval terms must be non-empty strings.")
        if len(self.exact_terms) > 64 or any(len(term) > 256 for term in self.exact_terms):
            raise ValidationError("Exact retrieval terms exceed the request limits.")


@dataclass(frozen=True)
class RetrievalRecordV1:
    namespace: RetrievalNamespaceV1
    generation_id: str
    profile_sha256: str
    ref: RecordRef
    source_revision: str
    source_state: str
    authority: str
    source_anchor: str
    content_sha256: str
    text: str
    exact_keys: tuple[str, ...] = ()
    vector: tuple[float, ...] | None = None

    def __post_init__(self):
        if (not self.generation_id or not _digest(self.profile_sha256)
                or not _digest(self.content_sha256) or not self.source_revision or not self.source_anchor
                or self.source_state not in _SOURCE_STATES or not self.authority
                or not isinstance(self.text, str) or not self.text
                or sha256_bytes(self.text.encode("utf-8")) != self.content_sha256):
            raise ValidationError("Indexed retrieval record needs complete, content-bound provenance.")
        if self.vector is not None and any(not math.isfinite(value) for value in self.vector):
            raise ValidationError("Indexed vectors must contain finite values.")


@dataclass(frozen=True)
class RetrievalSnapshotV1:
    namespace: RetrievalNamespaceV1
    generation_id: str
    profile_sha256: str
    lexical_policy_id: str
    semantic_state: str
    records: tuple[RetrievalRecordV1, ...]
    lexical_ranked_ids: tuple[str, ...]
    graph_relations: tuple["RetrievalGraphRelationV1", ...]
    total_records: int
    complete: bool

    def __post_init__(self):
        if (self.semantic_state not in _SEMANTIC_STATES or not self.generation_id
                or not _digest(self.profile_sha256) or not self.lexical_policy_id):
            raise ValidationError("Index snapshot needs an explicit state and pinned identities.")
        if (type(self.total_records) is not int or self.total_records < len(self.records)
                or type(self.complete) is not bool or self.complete != (self.total_records == len(self.records))):
            raise ValidationError("Index snapshot must state whether it contains the full authorized corpus.")
        if self.complete is False and self.semantic_state == "ready":
            raise ValidationError("An incomplete corpus snapshot cannot claim ready exact dense retrieval.")
        ids = [record.ref.id for record in self.records]
        if len(ids) != len(set(ids)) or len(set(self.lexical_ranked_ids)) != len(self.lexical_ranked_ids):
            raise ValidationError("Index snapshot must not repeat records or lexical ranks.")
        if not set(self.lexical_ranked_ids).issubset(set(ids)):
            raise ValidationError("Lexical index results must reference records in the same snapshot.")
        if len(self.graph_relations) > max(1, len(ids) * 16):
            raise ValidationError("Typed graph snapshot exceeds its edge bound.")
        if any(edge.source_id not in ids or edge.target_id not in ids for edge in self.graph_relations):
            raise ValidationError("Typed graph edges must remain inside the authorized snapshot.")


@dataclass(frozen=True)
class RetrievalGraphRelationV1:
    source_id: str
    target_id: str
    relation_type: str

    def __post_init__(self):
        if (not self.source_id or not self.target_id or self.source_id == self.target_id
                or not self.relation_type.strip()):
            raise ValidationError("Typed retrieval relations need exact endpoints and a relation type.")


@dataclass(frozen=True)
class RetrievalPermitV1:
    namespace: RetrievalNamespaceV1
    generation_id: str
    allowed_modes: frozenset[str]
    max_candidates: int
    expires_at_monotonic: float

    def __post_init__(self):
        if (not self.generation_id or not self.allowed_modes
                or not self.allowed_modes.issubset({"exact", "fts5", "dense", "graph"})
                or type(self.max_candidates) is not int or self.max_candidates < 1
                or not math.isfinite(self.expires_at_monotonic)):
            raise ValidationError("Retrieval permit must bind a bounded mode, namespace, and generation.")


class RetrievalAuthorizer(Protocol):
    def authorize(self, request: RetrievalRequestV1) -> RetrievalPermitV1: ...


class RetrievalIndex(Protocol):
    def search_snapshot(self, request: RetrievalRequestV1, allowed_modes: frozenset[str],
                        max_records: int) -> RetrievalSnapshotV1:
        """Return exact hits, SQLite FTS5 BM25 ranks, and a bounded generation snapshot."""
        ...


@dataclass(frozen=True)
class MlxAdapterStatusV1:
    semantic_state: str
    profile_sha256: str | None
    model_id: str | None
    dimension: int | None
    max_batch: int

    def __post_init__(self):
        if (self.semantic_state not in _SEMANTIC_STATES or type(self.max_batch) is not int
                or not 0 <= self.max_batch <= 64
                or (self.profile_sha256 is not None and not _digest(self.profile_sha256))):
            raise ValidationError("MLX adapter status must use an explicit bounded state.")


class MlxEmbeddingAdapter(Protocol):
    """Inject the resident MLX worker. The adapter must enforce timeout and cancellation."""

    def status(self) -> MlxAdapterStatusV1: ...

    def embed_batch(self, texts: Sequence[str], *, prefix: str, max_tokens: int,
                    timeout_ms: int, cancellation: Callable[[], bool]) -> Sequence[Sequence[float]]: ...


class ProfileAdmission(Protocol):
    def require_admitted(self, profile: RetrievalProfileV1, generation_id: str) -> None: ...


@dataclass(frozen=True)
class IndexInputV1:
    namespace: RetrievalNamespaceV1
    ref: RecordRef
    source_revision: str
    source_state: str
    authority: str
    source_anchor: str
    text: str
    exact_keys: tuple[str, ...] = ()

    def __post_init__(self):
        if (not self.source_revision or self.source_state not in _SOURCE_STATES or not self.source_anchor
                or not self.authority or not self.text):
            raise ValidationError("Index input needs source revision, state, authority, and text.")


class IndexGenerationWriter(Protocol):
    """Write into a private generation and publish it in one atomic host operation."""

    def begin(self, namespace: RetrievalNamespaceV1, profile_sha256: str,
              expected_active_generation: str | None) -> str: ...

    def add_batch(self, generation_id: str, records: Sequence[RetrievalRecordV1]) -> None: ...

    def publish(self, generation_id: str, *, expected_active_generation: str | None) -> None: ...

    def abort(self, generation_id: str) -> None: ...


class IndexInputAuthority(Protocol):
    """Reject inaccessible or restricted source before text reaches embedding or storage."""

    def require_indexable(self, item: IndexInputV1) -> None: ...


def fenced_generation_id(operation_id: str, request_sha256: str) -> str:
    if not isinstance(operation_id, str) or not operation_id.strip() or not _digest(request_sha256):
        raise ValidationError("A fenced generation needs its exact operation and request identities.")
    return sha256_bytes(b"spec-relay/index-generation/v1\0" + canonical_json({
        "operation_id": operation_id, "request_sha256": request_sha256,
    }))


class SQLiteRetrievalIndex:
    """Persistent FTS5 index with immutable, compare-and-swap generations.

    The index stores only content that the caller has already authorized. Read
    authorization and source freshness remain the responsibility of
    ``HybridContextRetriever`` and its injected host adapters.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS retrieval_generations (
                    generation_id TEXT PRIMARY KEY,
                    namespace_sha256 TEXT NOT NULL,
                    namespace_json TEXT NOT NULL,
                    profile_sha256 TEXT NOT NULL,
                    lexical_policy_id TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('building','published','aborted')),
                    semantic_state TEXT NOT NULL,
                    total_records INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS retrieval_fenced_operations (
                    operation_id TEXT PRIMARY KEY, request_sha256 TEXT NOT NULL,
                    generation_id TEXT NOT NULL UNIQUE, status TEXT NOT NULL,
                    outcome_sha256 TEXT
                );
                CREATE TABLE IF NOT EXISTS retrieval_active_generation (
                    namespace_sha256 TEXT PRIMARY KEY,
                    generation_id TEXT NOT NULL REFERENCES retrieval_generations(generation_id)
                );
                CREATE TABLE IF NOT EXISTS retrieval_records (
                    generation_id TEXT NOT NULL REFERENCES retrieval_generations(generation_id),
                    namespace_sha256 TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    has_vector INTEGER NOT NULL CHECK (has_vector IN (0,1)),
                    PRIMARY KEY (generation_id, record_id)
                );
                CREATE TABLE IF NOT EXISTS retrieval_exact_terms (
                    generation_id TEXT NOT NULL REFERENCES retrieval_generations(generation_id),
                    record_id TEXT NOT NULL,
                    exact_key TEXT NOT NULL,
                    PRIMARY KEY (generation_id, record_id, exact_key)
                );
                CREATE VIRTUAL TABLE IF NOT EXISTS retrieval_fts USING fts5(
                    generation_id UNINDEXED, namespace_sha256 UNINDEXED,
                    record_id UNINDEXED, text, tokenize='unicode61'
                );
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def begin(self, namespace: RetrievalNamespaceV1, profile_sha256: str,
              expected_active_generation: str | None) -> str:
        return self._begin(namespace, profile_sha256, expected_active_generation)

    def begin_fenced(self, namespace, profile_sha256, expected_active_generation, *, operation_id, request_sha256):
        if not isinstance(operation_id, str) or not operation_id.strip() or not _digest(request_sha256):
            raise ValidationError("Fenced index builds need exact operation and request identities.")
        return self._begin(namespace, profile_sha256, expected_active_generation, operation_id, request_sha256)

    def _begin(self, namespace, profile_sha256, expected_active_generation, operation_id=None, request_sha256=None):
        if not _digest(profile_sha256):
            raise ValidationError("Index generation needs an exact profile digest.")
        namespace_sha, namespace_json = _namespace_identity(namespace)
        generation_id = (fenced_generation_id(operation_id, request_sha256)
                         if operation_id is not None else uuid.uuid4().hex)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            active = db.execute(
                "SELECT generation_id FROM retrieval_active_generation WHERE namespace_sha256=?",
                (namespace_sha,),
            ).fetchone()
            active_id = active["generation_id"] if active else None
            if active_id != expected_active_generation:
                raise AuthorityError("Active retrieval generation changed before build admission.")
            # The profile's lexical policy is checked against each record on write.
            db.execute(
                "INSERT INTO retrieval_generations VALUES (?,?,?,?,?,'building','unavailable',0,?)",
                (generation_id, namespace_sha, namespace_json, profile_sha256,
                 "sqlite-fts5-bm25-v1", time.time()),
            )
            if operation_id is not None:
                db.execute("INSERT INTO retrieval_fenced_operations VALUES (?,?,?,'building',NULL)",
                           (operation_id, request_sha256, generation_id))
            db.commit()
        return generation_id

    def add_batch(self, generation_id: str, records: Sequence[RetrievalRecordV1]) -> None:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            generation = db.execute(
                "SELECT namespace_sha256,profile_sha256,status FROM retrieval_generations WHERE generation_id=?",
                (generation_id,),
            ).fetchone()
            if generation is None or generation["status"] != "building":
                raise AuthorityError("Only a private building generation accepts index records.")
            try:
                for item in records:
                    namespace_sha, _ = _namespace_identity(item.namespace)
                    if (item.generation_id != generation_id
                            or namespace_sha != generation["namespace_sha256"]
                            or item.profile_sha256 != generation["profile_sha256"]):
                        raise AuthorityError("Index record differs from its exact generation scope.")
                    db.execute(
                        "INSERT INTO retrieval_records VALUES (?,?,?,?,?)",
                        (generation_id, namespace_sha, item.ref.id,
                         _retrieval_record_json(item), int(item.vector is not None)),
                    )
                    db.execute(
                        "INSERT INTO retrieval_fts(generation_id,namespace_sha256,record_id,text) VALUES (?,?,?,?)",
                        (generation_id, namespace_sha, item.ref.id, item.text),
                    )
                    exact_keys = {item.ref.id.casefold(), *(key.casefold() for key in item.exact_keys)}
                    db.executemany(
                        "INSERT INTO retrieval_exact_terms(generation_id,record_id,exact_key) VALUES (?,?,?)",
                        ((generation_id, item.ref.id, key) for key in sorted(exact_keys)),
                    )
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise ValidationError("Retrieval generation contains a duplicate record ID.") from exc
            db.commit()

    def publish(self, generation_id: str, *, expected_active_generation: str | None) -> None:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            generation = db.execute(
                "SELECT namespace_sha256,status FROM retrieval_generations WHERE generation_id=?",
                (generation_id,),
            ).fetchone()
            if generation is None or generation["status"] != "building":
                raise AuthorityError("Only a private building generation can be published.")
            namespace_sha = generation["namespace_sha256"]
            active = db.execute(
                "SELECT generation_id FROM retrieval_active_generation WHERE namespace_sha256=?",
                (namespace_sha,),
            ).fetchone()
            active_id = active["generation_id"] if active else None
            if active_id != expected_active_generation:
                raise AuthorityError("Active retrieval generation changed before publication.")
            counts = db.execute(
                "SELECT COUNT(*) AS total, COALESCE(SUM(has_vector),0) AS vectors "
                "FROM retrieval_records WHERE generation_id=?", (generation_id,),
            ).fetchone()
            state = "ready" if counts["total"] > 0 and counts["vectors"] == counts["total"] else "unavailable"
            db.execute(
                "UPDATE retrieval_generations SET status='published',semantic_state=?,total_records=? "
                "WHERE generation_id=?",
                (state, counts["total"], generation_id),
            )
            operation = db.execute("SELECT operation_id,request_sha256 FROM retrieval_fenced_operations "
                                   "WHERE generation_id=?", (generation_id,)).fetchone()
            if operation is not None:
                outcome = sha256_bytes(b"spec-relay/index-published/v1\0" + canonical_json({
                    "operation_id": operation["operation_id"], "request_sha256": operation["request_sha256"],
                    "generation_id": generation_id, "namespace_sha256": namespace_sha,
                }))
                db.execute("UPDATE retrieval_fenced_operations SET status='published',outcome_sha256=? "
                           "WHERE generation_id=? AND status='building'", (outcome, generation_id))
            db.execute(
                "INSERT INTO retrieval_active_generation(namespace_sha256,generation_id) VALUES (?,?) "
                "ON CONFLICT(namespace_sha256) DO UPDATE SET generation_id=excluded.generation_id",
                (namespace_sha, generation_id),
            )
            db.commit()

    def abort(self, generation_id: str) -> None:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT status FROM retrieval_generations WHERE generation_id=?", (generation_id,),
            ).fetchone()
            if row and row["status"] == "building":
                db.execute("DELETE FROM retrieval_fts WHERE generation_id=?", (generation_id,))
                db.execute("DELETE FROM retrieval_exact_terms WHERE generation_id=?", (generation_id,))
                db.execute("DELETE FROM retrieval_records WHERE generation_id=?", (generation_id,))
                db.execute("UPDATE retrieval_generations SET status='aborted' WHERE generation_id=?", (generation_id,))
                db.execute("UPDATE retrieval_fenced_operations SET status='aborted' WHERE generation_id=?",
                           (generation_id,))
            db.commit()

    def reconcile_fenced_operation(self, operation_id, request_sha256):
        """Reconcile an operation after its exclusive process lock is held."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT request_sha256,generation_id,status,outcome_sha256 "
                             "FROM retrieval_fenced_operations WHERE operation_id=?", (operation_id,)).fetchone()
            if row is None:
                db.commit()
                return {"status": "aborted", "event_sha256": None}
            if row["request_sha256"] != request_sha256:
                raise AuthorityError("Index recovery found a different operation request.")
            if row["status"] == "building":
                db.execute("DELETE FROM retrieval_fts WHERE generation_id=?", (row["generation_id"],))
                db.execute("DELETE FROM retrieval_exact_terms WHERE generation_id=?", (row["generation_id"],))
                db.execute("DELETE FROM retrieval_records WHERE generation_id=?", (row["generation_id"],))
                db.execute("UPDATE retrieval_generations SET status='aborted' WHERE generation_id=? AND status='building'",
                           (row["generation_id"],))
                db.execute("UPDATE retrieval_fenced_operations SET status='aborted' WHERE operation_id=?", (operation_id,))
                db.commit()
                return {"status": "aborted", "event_sha256": None}
            if row["status"] == "aborted" and row["outcome_sha256"] is None:
                db.commit()
                return {"status": "aborted", "event_sha256": None}
            if row["status"] == "published" and _digest(row["outcome_sha256"]):
                generation = db.execute("SELECT status,namespace_sha256 FROM retrieval_generations WHERE generation_id=?",
                                        (row["generation_id"],)).fetchone()
                if generation is not None and generation["status"] == "published":
                    expected_outcome = sha256_bytes(b"spec-relay/index-published/v1\0" + canonical_json({
                        "operation_id": operation_id, "request_sha256": request_sha256,
                        "generation_id": row["generation_id"], "namespace_sha256": generation["namespace_sha256"],
                    }))
                    if expected_outcome != row["outcome_sha256"]:
                        raise AuthorityError("Index recovery found a corrupted publication outcome.")
                    db.commit()
                    return {"status": "committed", "event_sha256": expected_outcome}
            raise AuthorityError("Index recovery cannot prove the exact operation outcome.")

    def search_snapshot(self, request: RetrievalRequestV1, allowed_modes: frozenset[str],
                        max_records: int) -> RetrievalSnapshotV1:
        if type(max_records) is not int or max_records < 1:
            raise ValidationError("Retrieval index reads need a positive candidate bound.")
        namespace_sha, _ = _namespace_identity(request.namespace)
        with closing(self._connect()) as db:
            generation = db.execute(
                "SELECT profile_sha256,lexical_policy_id,semantic_state,total_records,status "
                "FROM retrieval_generations WHERE generation_id=? AND namespace_sha256=?",
                (request.generation_id, namespace_sha),
            ).fetchone()
            if generation is None or generation["status"] != "published":
                raise AuthorityError("Retrieval generation is unavailable or outside this namespace.")
            lexical_ids = ()
            lexical_candidates = ()
            if "fts5" in allowed_modes:
                terms = tuple(dict.fromkeys(re.findall(r"[^\W_]+", request.query, flags=re.UNICODE)))
                if terms:
                    # Quoted FTS phrases prevent query text from adding operators.
                    match = " OR ".join('"' + term.replace('"', '""') + '"' for term in terms[:128])
                    found = db.execute(
                        "SELECT record_id FROM retrieval_fts WHERE retrieval_fts MATCH ? "
                        "AND generation_id=? AND namespace_sha256=? "
                        "ORDER BY bm25(retrieval_fts),record_id COLLATE NOCASE,record_id LIMIT ?",
                        (match, request.generation_id, namespace_sha, max_records),
                    ).fetchall()
                    lexical_candidates = tuple(row["record_id"] for row in found)
            candidate_ids = []
            exact_terms = tuple(dict.fromkeys(term.casefold() for term in request.exact_terms))
            if "exact" in allowed_modes and exact_terms:
                placeholders = ",".join("?" for _ in exact_terms)
                exact_rows = db.execute(
                    "SELECT DISTINCT record_id FROM retrieval_exact_terms WHERE generation_id=? "
                    f"AND exact_key IN ({placeholders}) ORDER BY record_id COLLATE NOCASE,record_id LIMIT ?",
                    (request.generation_id, *exact_terms, max_records),
                ).fetchall()
                candidate_ids.extend(row["record_id"] for row in exact_rows
                                     if row["record_id"] not in candidate_ids)
            candidate_ids.extend(row for row in lexical_candidates
                                 if row not in candidate_ids and len(candidate_ids) < max_records)
            lexical_ids = tuple(row for row in lexical_candidates if row in candidate_ids)
            if len(candidate_ids) < max_records:
                placeholders = ",".join("?" for _ in candidate_ids)
                exclusion = f"AND record_id NOT IN ({placeholders})" if candidate_ids else ""
                filler = db.execute(
                    "SELECT record_id FROM retrieval_records WHERE generation_id=? "
                    f"{exclusion} ORDER BY record_id COLLATE NOCASE,record_id LIMIT ?",
                    (request.generation_id, *candidate_ids, max_records - len(candidate_ids)),
                ).fetchall()
                candidate_ids.extend(row["record_id"] for row in filler)
            if candidate_ids:
                placeholders = ",".join("?" for _ in candidate_ids)
                rows = db.execute(
                    "SELECT record_id,record_json FROM retrieval_records WHERE generation_id=? "
                    f"AND record_id IN ({placeholders})",
                    (request.generation_id, *candidate_ids),
                ).fetchall()
                record_json = {row["record_id"]: row["record_json"] for row in rows}
                records = tuple(_retrieval_record_from_json(record_json[item])
                                for item in candidate_ids if item in record_json)
            else:
                records = ()
            if "dense" not in allowed_modes:
                records = tuple(replace(item, vector=None) if item.vector is not None else item
                                for item in records)
            complete = generation["total_records"] == len(records)
            semantic_state = generation["semantic_state"] if complete else "unavailable"
            return RetrievalSnapshotV1(
                namespace=request.namespace, generation_id=request.generation_id,
                profile_sha256=generation["profile_sha256"],
                lexical_policy_id=generation["lexical_policy_id"],
                semantic_state=semantic_state, records=records,
                lexical_ranked_ids=lexical_ids, graph_relations=(),
                total_records=generation["total_records"], complete=complete,
            )


def _namespace_identity(namespace: RetrievalNamespaceV1) -> tuple[str, str]:
    payload = {
        "project_id": namespace.project_id, "bundle_id": namespace.bundle_id,
        "run_id": namespace.run_id, "baseline_sha256": namespace.baseline_sha256,
        "overlay_sha256": namespace.overlay_sha256,
    }
    encoded = canonical_json(payload).decode("utf-8")
    return sha256_bytes(encoded.encode("utf-8")), encoded


def _retrieval_record_json(record: RetrievalRecordV1) -> str:
    value = {
        "namespace": {
            "project_id": record.namespace.project_id, "bundle_id": record.namespace.bundle_id,
            "run_id": record.namespace.run_id, "baseline_sha256": record.namespace.baseline_sha256,
            "overlay_sha256": record.namespace.overlay_sha256,
        },
        "generation_id": record.generation_id, "profile_sha256": record.profile_sha256,
        "ref": record.ref.to_mapping(), "source_revision": record.source_revision,
        "source_state": record.source_state, "authority": record.authority,
        "source_anchor": record.source_anchor, "content_sha256": record.content_sha256,
        "text": record.text, "exact_keys": list(record.exact_keys),
        "vector": list(record.vector) if record.vector is not None else None,
    }
    return canonical_json(value).decode("utf-8")


def _retrieval_record_from_json(value: str) -> RetrievalRecordV1:
    body = json.loads(value)
    namespace = RetrievalNamespaceV1(**body["namespace"])
    return RetrievalRecordV1(
        namespace=namespace, generation_id=body["generation_id"],
        profile_sha256=body["profile_sha256"], ref=RecordRef.from_value(body["ref"]),
        source_revision=body["source_revision"], source_state=body["source_state"],
        authority=body["authority"], source_anchor=body["source_anchor"],
        content_sha256=body["content_sha256"], text=body["text"],
        exact_keys=tuple(body["exact_keys"]),
        vector=tuple(body["vector"]) if body["vector"] is not None else None,
    )


def build_index_generation(*, namespace: RetrievalNamespaceV1, inputs: Sequence[IndexInputV1],
                           profile: RetrievalProfileV1, embedder: MlxEmbeddingAdapter,
                           admission: ProfileAdmission, input_authority: IndexInputAuthority,
                           writer: IndexGenerationWriter,
                           expected_active_generation: str | None = None,
                           lexical_only: bool = False,
                           cancellation: Callable[[], bool] = lambda: False) -> str:
    """Build a profile-bound generation, then ask the host to publish it atomically."""
    if type(lexical_only) is not bool or (lexical_only and embedder is not None):
        raise ValidationError("Lexical-only indexing requires an explicit mode without an embedding adapter.")
    if len(inputs) > profile.max_candidate_records:
        raise ValidationError("Index input count exceeds the profile candidate limit.")
    if expected_active_generation is not None and not expected_active_generation.strip():
        raise ValidationError("Expected active generation must be an exact non-empty ID.")
    for item in inputs:
        if item.namespace != namespace:
            raise AuthorityError("Index input belongs to another authorized namespace.")
        if len(item.text) > profile.max_document_chars:
            raise ValidationError("Index document exceeds the profile character limit.")
    _require_indexable_inputs(input_authority, inputs)
    generation_id = writer.begin(namespace, profile.sha256, expected_active_generation)
    try:
        admission.require_admitted(profile, generation_id)
        status = None if lexical_only else _require_mlx_ready(embedder, profile)
        batch_size = profile.max_batch if lexical_only else min(profile.max_batch, status.max_batch)
        for offset in range(0, len(inputs), batch_size):
            if cancellation():
                raise TimeoutError("Index generation build was cancelled.")
            batch = inputs[offset:offset + batch_size]
            _require_indexable_inputs(input_authority, batch)
            vectors = [None] * len(batch) if lexical_only else embedder.embed_batch(
                [item.text for item in batch], prefix=profile.document_prefix,
                max_tokens=profile.max_query_tokens, timeout_ms=profile.timeout_ms,
                cancellation=cancellation,
            )
            if len(vectors) != len(batch):
                raise ValidationError("MLX adapter returned the wrong embedding batch length.")
            records = []
            for item, vector in zip(batch, vectors, strict=True):
                normalized = None if lexical_only else _unit_vector(vector, profile.dimension)
                text_sha = sha256_bytes(item.text.encode("utf-8"))
                records.append(RetrievalRecordV1(
                    namespace=namespace, generation_id=generation_id, profile_sha256=profile.sha256,
                    ref=item.ref, source_revision=item.source_revision, source_state=item.source_state,
                    authority=item.authority, source_anchor=item.source_anchor,
                    content_sha256=text_sha, text=item.text,
                    exact_keys=item.exact_keys, vector=normalized,
                ))
            writer.add_batch(generation_id, records)
        if cancellation():
            raise TimeoutError("Index generation build was cancelled before publication.")
        _require_indexable_inputs(input_authority, inputs)
        admission.require_admitted(profile, generation_id)
        if cancellation():
            raise TimeoutError("Index generation build was cancelled before publication.")
        writer.publish(generation_id, expected_active_generation=expected_active_generation)
        return generation_id
    except BaseException:
        writer.abort(generation_id)
        raise


def _require_indexable_inputs(authority, items):
    batch = getattr(authority, "require_indexable_batch", None)
    if callable(batch):
        if batch(items) is False:
            raise AuthorityError("The host denied this source.")
    else:
        for item in items:
            authority.require_indexable(item)


@dataclass(frozen=True)
class IndexBuildRequestV1:
    namespace: RetrievalNamespaceV1
    source_refs: tuple[RecordRef, ...]
    expected_active_generation: str | None = None

    def __post_init__(self):
        if (not isinstance(self.namespace, RetrievalNamespaceV1)
                or not isinstance(self.source_refs, tuple) or not self.source_refs
                or any(not isinstance(ref, RecordRef) for ref in self.source_refs)
                or len(set(self.source_refs)) != len(self.source_refs)
                or (self.expected_active_generation is not None
                    and (not isinstance(self.expected_active_generation, str)
                         or not self.expected_active_generation.strip()))):
            raise ValidationError("Index build needs exact unique source references and namespace.")


class AuthorizedIndexBuilder:
    """Load exact sources under a host lease and publish an index generation.

    The host lease must fence authorization changes through publication.
    The source loader supplies content for the exact requested references.
    """

    def __init__(self, *, profile, embedder, admission, input_authority, writer,
                 source_loader, build_authorizer, lexical_only=False):
        required = ((source_loader, "load_index_inputs"), (build_authorizer, "authorize_index"),
                    (input_authority, "require_indexable"), (admission, "require_admitted"))
        if not isinstance(profile, RetrievalProfileV1) or any(
                not callable(getattr(item, method, None)) for item, method in required):
            raise ValidationError("Index builder needs trusted source, authority, and admission adapters.")
        validate_composition = getattr(build_authorizer, "validate_composition", None)
        if callable(validate_composition):
            validate_composition(writer, input_authority, source_loader, admission)
        if type(lexical_only) is not bool or (lexical_only and embedder is not None):
            raise ValidationError("Lexical-only indexing requires an explicit mode without an embedding adapter.")
        if getattr(build_authorizer, "lexical_only", lexical_only) != lexical_only:
            raise AuthorityError("The host index authority does not admit this build mode.")
        self.profile, self.embedder, self.admission = profile, embedder, admission
        self.lexical_only = lexical_only
        self.input_authority, self.writer = input_authority, writer
        self.source_loader, self.build_authorizer = source_loader, build_authorizer

    def build(self, request: IndexBuildRequestV1, *, cancellation=lambda: False):
        if not isinstance(request, IndexBuildRequestV1):
            raise ValidationError("Index build needs a typed request.")
        if len(request.source_refs) > self.profile.max_candidate_records:
            raise ValidationError("Index source count exceeds the profile limit.")
        lease = self.build_authorizer.authorize_index(request, self.profile)
        if (getattr(lease, "lease_guarantee", None) != "through_publish"
                or not callable(getattr(lease, "check", None))
                or not callable(getattr(lease, "__enter__", None))
                or not callable(getattr(lease, "__exit__", None))):
            raise AuthorityError("The host did not provide an index lease through publication.")
        with lease as held:
            if held is not lease or lease.check(request, self.profile) is not True:
                raise AuthorityError("The exact index build lease is not current.")
            if cancellation():
                raise TimeoutError("Index generation build was cancelled.")
            inputs = self.source_loader.load_index_inputs(request)
            if (not isinstance(inputs, (tuple, list)) or len(inputs) != len(request.source_refs)
                    or any(not isinstance(item, IndexInputV1) for item in inputs)
                    or tuple(item.ref for item in inputs) != request.source_refs):
                raise AuthorityError("The source loader did not return the exact requested source identities.")
            writer = _LeasedIndexWriter(self.writer, lease, request, self.profile)
            return build_index_generation(namespace=request.namespace, inputs=tuple(inputs), profile=self.profile,
                embedder=self.embedder, admission=self.admission, input_authority=self.input_authority,
                writer=writer, expected_active_generation=request.expected_active_generation,
                lexical_only=self.lexical_only, cancellation=cancellation)


class _LeasedIndexWriter:
    def __init__(self, writer, lease, request, profile):
        self.writer, self.lease, self.request, self.profile = writer, lease, request, profile

    def _check(self):
        if self.lease.check(self.request, self.profile) is not True:
            raise AuthorityError("The exact index build lease is not current.")

    def begin(self, namespace, profile_sha256, expected_active_generation):
        self._check()
        binding = getattr(self.lease, "operation_binding", None)
        if binding is not None:
            if namespace != self.request.namespace or profile_sha256 != self.profile.sha256:
                raise AuthorityError("The index writer request differs from the held lease.")
            if not callable(getattr(self.writer, "begin_fenced", None)):
                raise AuthorityError("The index writer cannot persist a fenced operation.")
            return self.writer.begin_fenced(namespace, profile_sha256, expected_active_generation,
                operation_id=binding[0], request_sha256=binding[1])
        return self.writer.begin(namespace, profile_sha256, expected_active_generation)

    def add_batch(self, generation_id, records):
        self._check()
        return self.writer.add_batch(generation_id, records)

    def publish(self, generation_id, *, expected_active_generation):
        self._check()
        return self.writer.publish(generation_id, expected_active_generation=expected_active_generation)

    def abort(self, generation_id):
        return self.writer.abort(generation_id)


@dataclass(frozen=True)
class RetrievalHitV1:
    record: RetrievalRecordV1
    rank_score: float
    exact_rank: int | None
    lexical_rank: int | None
    dense_rank: int | None
    graph_rank: int | None
    dense_score: float | None

    def __post_init__(self):
        if (not math.isfinite(self.rank_score) or self.rank_score < 0
                or any(rank is not None and (type(rank) is not int or rank < 1)
                       for rank in (self.exact_rank, self.lexical_rank, self.dense_rank, self.graph_rank))
                or (self.dense_score is not None and
                    (not math.isfinite(self.dense_score) or not -1.0001 <= self.dense_score <= 1.0001))):
            raise ValidationError("Retrieval hit scores and ranks must be finite and valid.")


@dataclass(frozen=True)
class RetrievalResultV1:
    namespace: RetrievalNamespaceV1
    generation_id: str
    profile_sha256: str
    retrieval_policy_id: str
    semantic_state: str
    retrieval_mode: str
    hits: tuple[RetrievalHitV1, ...]
    truncated: bool

    def __post_init__(self):
        if (not _digest(self.profile_sha256) or not self.generation_id
                or self.semantic_state not in _SEMANTIC_STATES
                or self.retrieval_mode not in {"hybrid", "lexical_only", "exact_only"}
                or not self.retrieval_policy_id or type(self.truncated) is not bool
                or len({hit.record.ref.id for hit in self.hits}) != len(self.hits)):
            raise ValidationError("Retrieval result needs unique hits and explicit versioned state.")
        if self.retrieval_mode == "hybrid" and self.semantic_state != "ready":
            raise ValidationError("Hybrid retrieval cannot claim a non-ready semantic state.")


class HybridContextRetriever:
    """Combine exact, FTS5, and exact dense ranks inside an authorized snapshot."""

    def __init__(self, *, profile: RetrievalProfileV1, authorizer: RetrievalAuthorizer,
                 index: RetrievalIndex, embedder: MlxEmbeddingAdapter | None,
                 admission: ProfileAdmission | None,
                 source_is_current: Callable[[RetrievalRecordV1], bool],
                 clock: Callable[[], float] = time.monotonic):
        self.profile = profile
        self.authorizer = authorizer
        self.index = index
        self.embedder = embedder
        self.admission = admission
        self.source_is_current = source_is_current
        self.clock = clock

    def search(self, request: RetrievalRequestV1, *, cancellation: Callable[[], bool] = lambda: False) -> RetrievalResultV1:
        if len(request.query) > self.profile.max_query_chars:
            raise ValidationError("Retrieval query exceeds the profile character limit.")
        if request.limit > self.profile.max_result_count:
            raise ValidationError("Retrieval result count exceeds the profile limit.")
        permit = self.authorizer.authorize(request)
        if (permit.namespace != request.namespace or permit.generation_id != request.generation_id
                or permit.expires_at_monotonic <= self.clock()):
            raise AuthorityError("Retrieval authority does not match this namespace and generation.")
        candidate_limit = min(self.profile.max_candidate_records, permit.max_candidates)
        snapshot = self.index.search_snapshot(request, permit.allowed_modes, candidate_limit)
        if (snapshot.namespace != request.namespace or snapshot.generation_id != request.generation_id
                or snapshot.profile_sha256 != self.profile.sha256
                or snapshot.lexical_policy_id != self.profile.lexical_policy_id
                or len(snapshot.records) > candidate_limit):
            raise ValidationError("Knowledge index returned a mismatched or oversized snapshot.")
        if "fts5" not in permit.allowed_modes and snapshot.lexical_ranked_ids:
            raise AuthorityError("Retrieval authority does not allow lexical search.")
        if "dense" not in permit.allowed_modes and any(record.vector is not None for record in snapshot.records):
            raise AuthorityError("Retrieval authority does not allow dense vectors.")
        for record in snapshot.records:
            if (record.namespace != request.namespace or record.generation_id != request.generation_id
                    or record.profile_sha256 != self.profile.sha256
                    or len(record.text) > self.profile.max_document_chars):
                raise ValidationError("Index snapshot contains a record from another scope or profile.")
            if not self.source_is_current(record):
                raise ValidationError("Index snapshot contains stale source content.")
        if cancellation():
            raise TimeoutError("Retrieval was cancelled before ranking.")

        by_id = {record.ref.id: record for record in snapshot.records}
        exact_terms = {term.casefold() for term in request.exact_terms}
        exact_ranked = ([record.ref.id for record in snapshot.records
                         if record.ref.id.casefold() in exact_terms
                         or any(key.casefold() in exact_terms for key in record.exact_keys)]
                        if "exact" in permit.allowed_modes else [])
        exact_ranked.sort(key=lambda item: (item.casefold(), item))
        lexical_ranked = list(snapshot.lexical_ranked_ids) if "fts5" in permit.allowed_modes else []
        dense_ranked: list[tuple[str, float]] = []
        semantic_state = snapshot.semantic_state if snapshot.complete else "unavailable"
        admitted = False
        if (snapshot.complete and snapshot.semantic_state == "ready" and "dense" in permit.allowed_modes
                and self.embedder is not None and self.admission is not None):
            try:
                _require_mlx_ready(self.embedder, self.profile)
                self.admission.require_admitted(self.profile, request.generation_id)
                admitted = True
            except Exception:
                semantic_state = "unavailable"
        elif snapshot.semantic_state == "ready":
            semantic_state = "unavailable"

        if admitted:
            if snapshot.records and any(record.vector is None for record in snapshot.records):
                raise ValidationError("Ready semantic generation contains records without vectors.")
            if cancellation():
                raise TimeoutError("Retrieval was cancelled before embedding.")
            prefix = (self.profile.code_query_prefix if request.query_kind == "code"
                      else self.profile.document_query_prefix)
            query_batch = self.embedder.embed_batch(
                (request.query,), prefix=prefix, max_tokens=self.profile.max_query_tokens,
                timeout_ms=self.profile.timeout_ms, cancellation=cancellation,
            )
            if len(query_batch) != 1:
                raise ValidationError("MLX adapter returned the wrong query embedding count.")
            if cancellation():
                raise TimeoutError("Retrieval was cancelled during embedding.")
            normalized_query = _unit_vector(query_batch[0], self.profile.dimension)
            dense = []
            for record in snapshot.records:
                if record.vector is None:
                    continue
                normalized_record = _unit_vector(record.vector, self.profile.dimension)
                score = sum(left * right for left, right in zip(normalized_query, normalized_record))
                dense.append((record.ref.id, score))
            dense.sort(key=lambda pair: (-pair[1], pair[0].casefold(), pair[0]))
            dense_ranked = dense
        elif request.require_semantic:
            raise AuthorityError(f"Semantic retrieval is required but state is {semantic_state}.")

        graph_ranked = _expand_typed_graph(
            snapshot, (*exact_ranked[:8], *lexical_ranked[:8], *(item[0] for item in dense_ranked[:8])),
            max_hops=self.profile.max_graph_hops, max_neighbors=self.profile.max_graph_neighbors,
        ) if "graph" in permit.allowed_modes else []

        rank_score: dict[str, float] = {}
        ranks: dict[str, dict[str, int]] = {}
        dense_scores = {key: score for key, score in dense_ranked}
        for mode, ordered in (("exact", exact_ranked), ("lexical", lexical_ranked),
                              ("dense", [item[0] for item in dense_ranked]),
                              ("graph", graph_ranked)):
            for rank, record_id in enumerate(ordered, start=1):
                rank_score[record_id] = rank_score.get(record_id, 0.0) + 1.0 / (self.profile.rrf_constant + rank)
                ranks.setdefault(record_id, {})[mode] = rank
        ranked = sorted(rank_score, key=lambda key: (-rank_score[key], key.casefold(), key))
        char_budget = self.profile.max_result_chars
        hits: list[RetrievalHitV1] = []
        truncated = False
        for record_id in ranked[:request.limit]:
            record = by_id[record_id]
            if len(record.text) > char_budget:
                truncated = True
                if char_budget <= 0:
                    break
                record = RetrievalRecordV1(
                    namespace=record.namespace, generation_id=record.generation_id,
                    profile_sha256=record.profile_sha256, ref=record.ref,
                    source_revision=record.source_revision, source_state=record.source_state,
                    authority=record.authority, source_anchor=record.source_anchor,
                    text=record.text[:char_budget],
                    content_sha256=sha256_bytes(record.text[:char_budget].encode("utf-8")),
                    exact_keys=record.exact_keys, vector=record.vector,
                )
            char_budget -= len(record.text)
            row_ranks = ranks[record_id]
            hits.append(RetrievalHitV1(
                record=record, rank_score=rank_score[record_id],
                exact_rank=row_ranks.get("exact"), lexical_rank=row_ranks.get("lexical"),
                dense_rank=row_ranks.get("dense"), graph_rank=row_ranks.get("graph"),
                dense_score=dense_scores.get(record_id),
            ))
            if char_budget <= 0:
                truncated = True
                break
        mode = "hybrid" if dense_ranked else ("lexical_only" if lexical_ranked else "exact_only")
        return RetrievalResultV1(
            namespace=request.namespace, generation_id=request.generation_id,
            profile_sha256=self.profile.sha256, retrieval_policy_id=self.profile.fusion_policy_id,
            semantic_state=semantic_state, retrieval_mode=mode, hits=tuple(hits), truncated=truncated,
        )


def compose_sqlite_context_retriever(state_directory: str | Path, *,
                                    profile: RetrievalProfileV1,
                                    authorizer: RetrievalAuthorizer,
                                    admission: ProfileAdmission,
                                    source_is_current: Callable[[RetrievalRecordV1], bool],
                                    embedder: MlxEmbeddingAdapter | None = None
                                    ) -> HybridContextRetriever:
    """Compose the runtime reader from trusted host adapters and owned state.

    This factory has no public index-write route. A configured host must provide
    authorization, profile admission, and current-source checks before retrieval
    can read records. The embedding service is optional, so lexical retrieval can
    remain available while dense retrieval reports unavailable.
    """
    if (not isinstance(profile, RetrievalProfileV1)
            or not callable(getattr(authorizer, "authorize", None))
            or not callable(getattr(admission, "require_admitted", None))
            or not callable(source_is_current)
            or (embedder is not None and (
                not callable(getattr(embedder, "status", None))
                or not callable(getattr(embedder, "embed_batch", None))))):
        raise AuthorityError("SQLite retrieval needs trusted profile, authorization, admission, and freshness adapters.")
    return HybridContextRetriever(
        profile=profile, authorizer=authorizer,
        index=SQLiteRetrievalIndex(Path(state_directory) / "context-retrieval.sqlite3"),
        embedder=embedder, admission=admission, source_is_current=source_is_current,
    )


def _unit_vector(values: Sequence[float], dimension: int) -> tuple[float, ...]:
    if len(values) != dimension or any(not math.isfinite(value) for value in values):
        raise ValidationError("Embedding vector does not match the admitted finite dimension.")
    norm = math.sqrt(sum(value * value for value in values))
    if norm == 0.0 or abs(norm - 1.0) > 0.0001:
        raise ValidationError("Embedding vector does not satisfy the profile unit-normalization limit.")
    return tuple(float(value) / norm for value in values)


def _require_mlx_ready(adapter: MlxEmbeddingAdapter, profile: RetrievalProfileV1) -> MlxAdapterStatusV1:
    status = adapter.status()
    if (not isinstance(status, MlxAdapterStatusV1) or status.semantic_state != "ready"
            or status.profile_sha256 != profile.sha256 or status.model_id != profile.model_id
            or status.dimension != profile.dimension or status.max_batch < 1):
        raise AuthorityError("Resident MLX worker is unavailable or does not match the pinned profile.")
    return status


def _expand_typed_graph(snapshot: RetrievalSnapshotV1, seeds: Sequence[str], *,
                        max_hops: int, max_neighbors: int) -> list[str]:
    if max_hops == 0 or not seeds:
        return []
    adjacency: dict[str, list[str]] = {}
    for edge in snapshot.graph_relations:
        adjacency.setdefault(edge.source_id, []).append(edge.target_id)
    for targets in adjacency.values():
        targets.sort(key=lambda value: (value.casefold(), value))
    seen = set(seeds)
    frontier = list(dict.fromkeys(seeds))
    expanded: list[str] = []
    for _ in range(max_hops):
        following = []
        for source in frontier:
            for target in adjacency.get(source, ()):
                if target in seen:
                    continue
                seen.add(target)
                expanded.append(target)
                following.append(target)
                if len(expanded) >= max_neighbors:
                    return expanded
        frontier = following
        if not frontier:
            break
    return expanded
