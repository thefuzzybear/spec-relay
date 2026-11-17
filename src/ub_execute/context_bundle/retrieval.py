"""Authorized, versioned hybrid retrieval at the knowledge-service boundary."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Protocol, Sequence
import hashlib
import math
import re
import time

from .errors import AuthorityError, ValidationError
from .identity import CanonicalRecord, RecordRef, canonical_json, sha256_bytes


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


def build_index_generation(*, namespace: RetrievalNamespaceV1, inputs: Sequence[IndexInputV1],
                           profile: RetrievalProfileV1, embedder: MlxEmbeddingAdapter,
                           admission: ProfileAdmission, input_authority: IndexInputAuthority,
                           writer: IndexGenerationWriter,
                           expected_active_generation: str | None = None,
                           cancellation: Callable[[], bool] = lambda: False) -> str:
    """Build a profile-bound generation, then ask the host to publish it atomically."""
    if len(inputs) > profile.max_candidate_records:
        raise ValidationError("Index input count exceeds the profile candidate limit.")
    if expected_active_generation is not None and not expected_active_generation.strip():
        raise ValidationError("Expected active generation must be an exact non-empty ID.")
    for item in inputs:
        if item.namespace != namespace:
            raise AuthorityError("Index input belongs to another authorized namespace.")
        if len(item.text) > profile.max_document_chars:
            raise ValidationError("Index document exceeds the profile character limit.")
        input_authority.require_indexable(item)
    generation_id = writer.begin(namespace, profile.sha256, expected_active_generation)
    try:
        admission.require_admitted(profile, generation_id)
        status = _require_mlx_ready(embedder, profile)
        batch_size = min(profile.max_batch, status.max_batch)
        for offset in range(0, len(inputs), batch_size):
            if cancellation():
                raise TimeoutError("Index generation build was cancelled.")
            batch = inputs[offset:offset + profile.max_batch]
            vectors = embedder.embed_batch(
                [item.text for item in batch], prefix=profile.document_prefix,
                max_tokens=profile.max_query_tokens, timeout_ms=profile.timeout_ms,
                cancellation=cancellation,
            )
            if len(vectors) != len(batch):
                raise ValidationError("MLX adapter returned the wrong embedding batch length.")
            records = []
            for item, vector in zip(batch, vectors, strict=True):
                normalized = _unit_vector(vector, profile.dimension)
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
        writer.publish(generation_id, expected_active_generation=expected_active_generation)
        return generation_id
    except Exception:
        writer.abort(generation_id)
        raise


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
