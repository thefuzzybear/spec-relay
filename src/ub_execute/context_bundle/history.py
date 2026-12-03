"""Append-only runtime history with exact bounded traversal."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol

from .contracts import ArtifactReference
from .errors import ConcurrentWriteError, DigestMismatchError, ValidationError
from .identity import canonical_json, sha256_bytes
from .storage import BundleEvent, BundleHead, BundleStore, EventCursor, MAX_EVENT_PAGE_BYTES, MAX_EVENT_PAGE_ROWS


_HISTORY_EVENT_TYPES = frozenset({
    "runtime_initialized", "runtime_change_observed", "runtime_outcome",
    "context_packet_supplied", "context_source_supplied", "context_supplemented", "evidence_invalidated",
    "capture_gap_observed", "reversion_proposed", "reversion_applied",
    "diagnosis_recorded", "repair_recorded", "review_recorded",
    "execution_budget_changed", "task_map_amended",
    "worker_execution_started", "worker_execution_outcome", "worker_execution_cancelled",
    "context_task_claimed", "context_task_submitted", "context_task_accepted",
})
_SHA_LENGTH = 64


@dataclass(frozen=True)
class HistoryTraversal:
    """A bounded exact history result with an explicit ancestry claim."""

    events: tuple[BundleEvent, ...]
    target: BundleEvent | None
    head: BundleHead | None
    ancestry_verified: bool
    stream_head_verified: bool
    pages_read: int
    encoded_bytes: int


@dataclass(frozen=True)
class RuntimeChangeV1:
    """Immutable references required to explain one source change."""

    run_id: str
    task_id: str
    attempt_id: str
    actor_assignment_id: str
    operation_id: str
    parent_change_ids: tuple[str, ...]
    baseline_git_sha: str
    before_snapshot_sha256: str
    after_snapshot_sha256: str
    patch_sha256: str | None
    resulting_git_sha: str | None
    requirement_shas: tuple[str, ...]
    criterion_shas: tuple[str, ...]
    scope_sha256: str
    authority_sha256: str
    supplied_packet_shas: tuple[str, ...]
    workflow_sha256: str
    tool_schema_sha256: str
    model_policy_sha256: str
    runtime_sha256: str
    retrieval_profile_sha256: str
    objective: str
    evidence_shas: tuple[str, ...]
    alternatives: tuple[str, ...]
    rationale: str
    outcome_sha256: str | None = None
    diagnosis_status: str = "unknown"
    unavailable_artifact_reasons: tuple[str, ...] = ()

    def __post_init__(self):
        _require_text_fields(self, (
            "run_id", "task_id", "attempt_id", "actor_assignment_id", "operation_id",
            "objective", "rationale", "diagnosis_status",
        ))
        _require_git_or_sha(self.baseline_git_sha, "baseline Git SHA")
        for field in (
            "before_snapshot_sha256", "after_snapshot_sha256", "scope_sha256",
            "authority_sha256", "workflow_sha256", "tool_schema_sha256",
            "model_policy_sha256", "runtime_sha256", "retrieval_profile_sha256",
        ):
            _require_sha(getattr(self, field), field)
        for field in ("patch_sha256", "resulting_git_sha", "outcome_sha256"):
            value = getattr(self, field)
            if value is not None:
                _require_git_or_sha(value, field)
        for field in ("requirement_shas", "criterion_shas", "supplied_packet_shas", "evidence_shas"):
            values = tuple(getattr(self, field))
            for value in values:
                _require_sha(value, field)
            object.__setattr__(self, field, values)
        for field in ("parent_change_ids", "alternatives", "unavailable_artifact_reasons"):
            values = tuple(getattr(self, field))
            if any(not isinstance(value, str) or not value.strip() for value in values):
                raise ValidationError(f"Runtime change {field} must contain non-empty text.")
            object.__setattr__(self, field, values)

    def to_mapping(self) -> dict[str, Any]:
        return {
            "schema": "spec-relay-runtime-change-v1",
            "run_id": self.run_id, "task_id": self.task_id, "attempt_id": self.attempt_id,
            "actor_assignment_id": self.actor_assignment_id, "operation_id": self.operation_id,
            "parent_change_ids": list(self.parent_change_ids), "baseline_git_sha": self.baseline_git_sha,
            "before_snapshot_sha256": self.before_snapshot_sha256,
            "after_snapshot_sha256": self.after_snapshot_sha256, "patch_sha256": self.patch_sha256,
            "resulting_git_sha": self.resulting_git_sha, "requirement_shas": list(self.requirement_shas),
            "criterion_shas": list(self.criterion_shas), "scope_sha256": self.scope_sha256,
            "authority_sha256": self.authority_sha256, "supplied_packet_shas": list(self.supplied_packet_shas),
            "workflow_sha256": self.workflow_sha256, "tool_schema_sha256": self.tool_schema_sha256,
            "model_policy_sha256": self.model_policy_sha256, "runtime_sha256": self.runtime_sha256,
            "retrieval_profile_sha256": self.retrieval_profile_sha256, "objective": self.objective,
            "evidence_shas": list(self.evidence_shas), "alternatives": list(self.alternatives),
            "rationale": self.rationale, "outcome_sha256": self.outcome_sha256,
            "diagnosis_status": self.diagnosis_status,
            "unavailable_artifact_reasons": list(self.unavailable_artifact_reasons),
        }


@dataclass(frozen=True)
class ReversionRequestV1:
    """Exact preconditions for a new inverse source change."""

    stream: str
    change_event_sha256: str
    expected_current_sha256: str
    failed_snapshot_sha256: str
    failed_snapshot: ArtifactReference
    inverse_patch: ArtifactReference
    actor_assignment_id: str
    effective_scope_sha256: str
    rationale: str
    affected_requirement_shas: tuple[str, ...]

    def __post_init__(self):
        _require_text_fields(self, ("stream", "actor_assignment_id", "rationale"))
        for field in ("change_event_sha256", "expected_current_sha256", "failed_snapshot_sha256", "effective_scope_sha256"):
            _require_sha(getattr(self, field), field)
        if (not isinstance(self.failed_snapshot, ArtifactReference)
                or self.failed_snapshot.digest != self.failed_snapshot_sha256):
            raise ValidationError("A reversion must preserve the exact failed snapshot artifact.")
        if not isinstance(self.inverse_patch, ArtifactReference):
            raise ValidationError("A reversion needs the exact immutable inverse patch artifact.")
        values = tuple(self.affected_requirement_shas)
        for value in values:
            _require_sha(value, "affected requirement SHA")
        object.__setattr__(self, "affected_requirement_shas", values)

    @property
    def request_sha256(self) -> str:
        return sha256_bytes(canonical_json({
            "stream": self.stream, "change_event_sha256": self.change_event_sha256,
            "expected_current_sha256": self.expected_current_sha256,
            "failed_snapshot_sha256": self.failed_snapshot_sha256,
            "failed_snapshot": _artifact_mapping(self.failed_snapshot),
            "inverse_patch": _artifact_mapping(self.inverse_patch),
            "actor_assignment_id": self.actor_assignment_id,
            "effective_scope_sha256": self.effective_scope_sha256,
            "rationale": self.rationale,
            "affected_requirement_shas": list(self.affected_requirement_shas),
        }))


class ReversionLease(Protocol):
    request_sha256: str
    lease_id: str
    def valid(self) -> bool: ...
    def __enter__(self): ...
    def __exit__(self, exc_type, exc, tb): ...


class ReversionAdmissionProvider(Protocol):
    """Composed host provider for ownership, scope, lease, and shared approval."""

    def admit_reversion(self, request: ReversionRequestV1) -> ReversionLease: ...


class ReversionWorkspace(Protocol):
    """Host workspace that checks and applies one isolated source inverse."""

    def current_snapshot_sha256(self) -> str: ...
    def actor_owns_change(self, actor_assignment_id: str, change_event_sha256: str) -> bool: ...
    def scope_allows(self, scope_sha256: str, inverse_patch: ArtifactReference) -> bool: ...
    def has_conflicting_lease(self) -> bool: ...
    def apply_inverse(self, inverse_patch: bytes) -> str: ...


class RuntimeHistory:
    """CAS publisher and exact reader for one isolated runtime stream."""

    def __init__(self, store: BundleStore, stream: str):
        if not isinstance(store, BundleStore):
            raise ValidationError("Runtime history requires the isolated BundleStore.")
        if not isinstance(stream, str) or not stream.strip():
            raise ValidationError("Runtime history needs a stable stream ID.")
        self.store = store
        self.stream = stream

    def initialize(
        self, *, expected_revision: int, idempotency_key: str,
        baseline_sha256: str, approved_bundle_sha256: str,
        starting_tree_sha256: str, payload: Mapping[str, Any] | None = None,
    ) -> int:
        """Append the starting state that links baseline, bundle, and actual tree."""
        for value, label in (
            (baseline_sha256, "baseline SHA"), (approved_bundle_sha256, "approved bundle SHA"),
            (starting_tree_sha256, "starting tree SHA"),
        ):
            _require_sha(value, label)
        body = dict(payload or {})
        _require_json_mapping(body)
        body.update({
            "baseline_sha256": baseline_sha256,
            "approved_bundle_sha256": approved_bundle_sha256,
            "starting_tree_sha256": starting_tree_sha256,
        })
        return self.append("runtime_initialized", body, expected_revision=expected_revision, idempotency_key=idempotency_key)

    def append(
        self, event_type: str, payload: Mapping[str, Any], *,
        expected_revision: int, idempotency_key: str,
    ) -> int:
        """Append one immutable event with atomic expected-revision checks."""
        if event_type not in _HISTORY_EVENT_TYPES:
            raise ValidationError("Runtime history does not support this event type.")
        _require_json_mapping(payload)
        if type(expected_revision) is not int or expected_revision < 0:
            raise ValidationError("Runtime history writes need a non-negative expected revision.")
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise ValidationError("Runtime history writes need a stable idempotency key.")
        return self.store.append_event(
            self.stream, expected_revision, event_type, dict(payload),
            idempotency_key=idempotency_key,
        )

    def append_change(self, change: RuntimeChangeV1, *, expected_revision: int, idempotency_key: str) -> int:
        """Append a source change with its exact requirements, inputs, and evidence."""
        if not isinstance(change, RuntimeChangeV1):
            raise ValidationError("Runtime changes need the complete typed provenance record.")
        return self.append("runtime_change_observed", change.to_mapping(),
                           expected_revision=expected_revision, idempotency_key=idempotency_key)

    def traverse(
        self, *, target_revision: int | None = None, target_sha256: str | None = None,
        max_records: int = 4096, max_pages: int = 256,
        max_bytes: int = 64 * 1024 * 1024,
    ) -> HistoryTraversal:
        """Read from genesis in bounded pages and verify exact stored-head parity."""
        _validate_traversal_request(target_revision, target_sha256, max_records, max_pages, max_bytes)
        cursor = EventCursor(self.stream, 0, None)
        events: list[BundleEvent] = []
        target = None
        pages = 0
        encoded_bytes = 0
        reached_end = False
        while not reached_end:
            if pages >= max_pages:
                raise ValidationError("Runtime history exceeds the admitted page traversal bound.")
            page = self.store.read_event_page(
                cursor, limit=MAX_EVENT_PAGE_ROWS, max_bytes=MAX_EVENT_PAGE_BYTES,
            )
            pages += 1
            for event in page.events:
                encoded_bytes += _event_encoded_length(event)
                if encoded_bytes > max_bytes or len(events) >= max_records:
                    raise ValidationError("Runtime history exceeds the admitted record or byte traversal bound.")
                events.append(event)
                if _is_target(event, target_revision, target_sha256):
                    target = event
            cursor = page.next_cursor
            reached_end = not page.has_more
        head = self.store.read_head(self.stream)
        if head is None:
            if events:
                raise DigestMismatchError("Runtime history pages returned events without a stored head.")
        elif not events or (events[-1].revision, events[-1].event_sha256) != (head.revision, head.digest):
            raise DigestMismatchError("Runtime history pages do not match the verified stored head.")
        if target_revision is not None and target is None:
            raise ValidationError("The requested runtime history revision is unavailable.")
        if target_sha256 is not None and target is None:
            raise ValidationError("The requested runtime history event SHA is unavailable.")
        return HistoryTraversal(tuple(events), target, head, True, True, pages, encoded_bytes)


def apply_authorized_reversion(
    history: RuntimeHistory,
    request: ReversionRequestV1,
    admission_provider: ReversionAdmissionProvider,
    workspace: ReversionWorkspace,
    artifact_reader: Any,
    budget: Any,
    *,
    operation_id: str,
    expected_revision: int,
    idempotency_key: str,
) -> str:
    """Apply an admitted inverse as a new change and retain its exact history."""
    if not isinstance(history, RuntimeHistory) or request.stream != history.stream:
        raise ValidationError("A reversion must target the exact runtime history stream.")
    if not all(callable(getattr(workspace, name, None)) for name in (
        "current_snapshot_sha256", "actor_owns_change", "scope_allows", "has_conflicting_lease", "apply_inverse",
    )):
        raise ValidationError("A reversion requires a complete host workspace adapter.")
    if not callable(getattr(admission_provider, "admit_reversion", None)):
        raise ValidationError("A reversion requires host orchestrator admission.")
    if not callable(getattr(artifact_reader, "read_profile_artifact", None)):
        raise ValidationError("A reversion patch requires leased profile artifact access.")
    prior = _find_idempotent_reversion(history, idempotency_key, request)
    if prior is not None:
        return prior
    _validate_reversion_preconditions(request, workspace)
    lease = admission_provider.admit_reversion(request)
    _validate_reversion_lease(lease, request)
    proposal_payload = {
        "schema": "spec-relay-reversion-proposal-v1",
        "request_sha256": request.request_sha256,
        "reverses_event_sha256": request.change_event_sha256,
        "expected_current_sha256": request.expected_current_sha256,
        "failed_snapshot_sha256": request.failed_snapshot_sha256,
        "failed_snapshot": _artifact_mapping(request.failed_snapshot),
        "inverse_patch": _artifact_mapping(request.inverse_patch),
        "actor_assignment_id": request.actor_assignment_id,
        "effective_scope_sha256": request.effective_scope_sha256,
        "affected_requirement_shas": list(request.affected_requirement_shas),
        "rationale": request.rationale,
        "authority_lease_id": lease.lease_id,
    }
    history.append(
        "reversion_proposed", proposal_payload, expected_revision=expected_revision,
        idempotency_key=f"{idempotency_key}:proposal",
    )
    with lease:
        try:
            _require_live_reversion_lease(lease, request)
            failed_snapshot = artifact_reader.read_profile_artifact(
                request.failed_snapshot, budget, operation_id=f"{operation_id}:failed-snapshot-read",
            )
            if (sha256_bytes(failed_snapshot) != request.failed_snapshot.digest
                    or len(failed_snapshot) != request.failed_snapshot.byte_length):
                raise DigestMismatchError("The failed snapshot bytes do not match their immutable reference.")
            patch = artifact_reader.read_profile_artifact(
                request.inverse_patch, budget, operation_id=f"{operation_id}:patch-read",
            )
            if sha256_bytes(patch) != request.inverse_patch.digest or len(patch) != request.inverse_patch.byte_length:
                raise DigestMismatchError("The inverse patch bytes do not match their immutable reference.")
            before = workspace.current_snapshot_sha256()
            if before != request.expected_current_sha256:
                raise ConcurrentWriteError("The current source snapshot changed before reversion.")
            after = workspace.apply_inverse(patch)
            _require_sha(after, "reverted source snapshot SHA")
            _require_live_reversion_lease(lease, request)
            if workspace.current_snapshot_sha256() != after:
                raise ConcurrentWriteError("The source snapshot changed during reversion.")
        except BaseException as exc:
            try:
                current_after_failure = workspace.current_snapshot_sha256()
                _require_sha(current_after_failure, "post-failure source snapshot SHA")
                candidate_preserved = current_after_failure == request.expected_current_sha256
            except BaseException:
                current_after_failure = None
                candidate_preserved = False
            history.append(
                "runtime_outcome", {
                    "schema": "spec-relay-reversion-outcome-v1", "status": "failed",
                    "request_sha256": request.request_sha256,
                    "failure_type": type(exc).__name__,
                    "current_source_snapshot_sha256": current_after_failure,
                    "candidate_preserved": candidate_preserved,
                }, expected_revision=expected_revision + 1,
                idempotency_key=f"{idempotency_key}:failed",
            )
            raise
        payload = {
            "schema": "spec-relay-reversion-v1",
            "reverses_event_sha256": request.change_event_sha256,
            "before_snapshot_sha256": before,
            "after_snapshot_sha256": after,
            "inverse_patch": _artifact_mapping(request.inverse_patch),
            "actor_assignment_id": request.actor_assignment_id,
            "effective_scope_sha256": request.effective_scope_sha256,
            "affected_requirement_shas": list(request.affected_requirement_shas),
            "rationale": request.rationale,
            "authority_request_sha256": request.request_sha256,
            "evidence_invalidated": True,
            "external_effects_applied": False,
        }
        history.append("reversion_applied", payload, expected_revision=expected_revision + 1, idempotency_key=idempotency_key)
        return after


def _find_idempotent_reversion(history, idempotency_key, request):
    for event in history.store.events(history.stream):
        if event["idempotency_key"] != idempotency_key:
            continue
        payload = event["payload"]
        if (event["event_type"] != "reversion_applied"
                or payload.get("authority_request_sha256") != request.request_sha256):
            raise ConcurrentWriteError("The reversion idempotency key names a different operation.")
        return payload["after_snapshot_sha256"]
    return None


def _validate_reversion_preconditions(request, workspace):
    if workspace.current_snapshot_sha256() != request.expected_current_sha256:
        raise ConcurrentWriteError("The current source snapshot does not match the requested reversion head.")
    if workspace.actor_owns_change(request.actor_assignment_id, request.change_event_sha256) is not True:
        raise ValidationError("The actor does not own the isolated source change.")
    if workspace.scope_allows(request.effective_scope_sha256, request.inverse_patch) is not True:
        raise ValidationError("The inverse patch exceeds the effective source scope.")
    if workspace.has_conflicting_lease() is not False:
        raise ConcurrentWriteError("A conflicting source lease blocks reversion.")


def _validate_reversion_lease(lease, request):
    if (not callable(getattr(lease, "valid", None)) or not callable(getattr(lease, "__enter__", None))
            or not callable(getattr(lease, "__exit__", None)) or lease.request_sha256 != request.request_sha256
            or not isinstance(getattr(lease, "lease_id", None), str) or not lease.lease_id.strip()
            or lease.valid() is not True):
        raise ValidationError("The host did not admit this exact reversion request under a live lease.")


def _require_live_reversion_lease(lease, request):
    if lease.request_sha256 != request.request_sha256 or lease.valid() is not True:
        raise ConcurrentWriteError("The host reversion lease is no longer valid.")


def _validate_traversal_request(revision, digest, max_records, max_pages, max_bytes):
    if (revision is None) == (digest is None):
        raise ValidationError("Exact history traversal needs one target revision or event SHA.")
    if revision is not None and (type(revision) is not int or revision < 1):
        raise ValidationError("Runtime history revisions start at one.")
    if digest is not None:
        _require_sha(digest, "target event SHA")
    if any(type(value) is not int or value < 1 for value in (max_records, max_pages, max_bytes)):
        raise ValidationError("Runtime history traversal bounds must be positive integers.")


def _is_target(event, revision, digest):
    return (revision is not None and event.revision == revision) or (digest is not None and event.event_sha256 == digest)


def _event_encoded_length(event):
    body = {
        "stream": event.stream, "revision": event.revision, "event_type": event.event_type,
        "payload": event.payload, "idempotency_key": event.idempotency_key,
        "created_at": event.created_at, "event_sha256": event.event_sha256,
        "parent_sha256": event.parent_sha256,
    }
    return len(canonical_json(body))


def _require_text_fields(value, fields):
    for field in fields:
        if not isinstance(getattr(value, field), str) or not getattr(value, field).strip():
            raise ValidationError(f"Runtime history field {field} must contain non-empty text.")


def _require_sha(value, label):
    if not _is_sha(value):
        raise ValidationError(f"{label} must be a lowercase SHA-256 digest.")


def _require_git_or_sha(value, label):
    if not isinstance(value, str) or len(value) not in {40, _SHA_LENGTH} or any(char not in "0123456789abcdef" for char in value):
        raise ValidationError(f"{label} must be a full Git object ID or SHA-256 digest.")


def _is_sha(value):
    return isinstance(value, str) and len(value) == _SHA_LENGTH and all(char in "0123456789abcdef" for char in value)


def _require_json_mapping(value):
    if not isinstance(value, Mapping):
        raise ValidationError("Runtime history payloads must be JSON objects.")
    canonical_json(dict(value))


def _artifact_mapping(reference):
    return {"digest": reference.digest, "media_type": reference.media_type, "byte_length": reference.byte_length}
