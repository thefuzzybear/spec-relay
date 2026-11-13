"""Durable checkpointed capture for one logical workspace edit."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Callable, Mapping, Protocol

from .errors import ConcurrentWriteError, ValidationError
from .identity import canonical_json, sha256_bytes, sha256_json


class CaptureState(StrEnum):
    BEGUN = "begun"
    CALLBACK_RUNNING = "callback_running"
    OUTCOME_OBSERVED = "outcome_observed"
    COMMITTED = "committed"
    INCOMPLETE = "incomplete"
    UNKNOWN_AFTER_RESTART = "unknown_after_restart"
    RECONCILED = "reconciled"


class WorkspaceCaptureAdapter(Protocol):
    """Host adapter for durable workspace snapshots and exclusive edit leases."""

    def snapshot(self) -> bytes: ...


@dataclass(frozen=True)
class CaptureJournal:
    idempotency_key: str
    request_sha256: str
    state: CaptureState
    before_artifact_sha256: str
    packet_artifact_sha256: str
    after_artifact_sha256: str | None
    expected_parent_sha256: str | None
    outcome: Mapping[str, Any]


@dataclass(frozen=True)
class Reconciliation:
    status: str
    observed_artifact_sha256: str


def capture_logical_edit(
    store, adapter: WorkspaceCaptureAdapter, *, actor: Mapping[str, Any], packet: Any,
    edit: Callable[[], Any], idempotency_key: str, expected_parent_sha256: str | None,
) -> CaptureJournal:
    """Journal before/callback/after; unknown or failed outcomes never complete."""
    request = _capture_request(actor, packet, idempotency_key, expected_parent_sha256)
    prior = store.capture_operation(idempotency_key)
    if prior is not None:
        return _retry_capture(prior, request)
    before = _snapshot(adapter)
    before_sha = store.put_artifact(before, "application/octet-stream")
    packet_sha = store.put_artifact(packet, "application/vnd.spec-relay.packet+json")
    store.begin_capture(idempotency_key, request, before_sha, packet_sha, expected_parent_sha256)
    store.set_capture_state(idempotency_key, CaptureState.CALLBACK_RUNNING.value, None, {})
    try:
        result = edit()
    except BaseException as exc:
        if not isinstance(exc, (KeyboardInterrupt, SystemExit)):
            after_sha = _record_observed_after(store, adapter, idempotency_key)
            store.set_capture_state(
                idempotency_key, CaptureState.INCOMPLETE.value, after_sha,
                {"exception_type": type(exc).__name__, "message": str(exc)},
            )
        raise
    after_sha = _record_observed_after(store, adapter, idempotency_key)
    store.set_capture_state(idempotency_key, CaptureState.OUTCOME_OBSERVED.value, after_sha, {"result_sha256": sha256_json(_safe_result(result))})
    try:
        _check_workspace_parent(store, expected_parent_sha256)
        store.commit_capture(idempotency_key, after_sha, {"result_sha256": sha256_json(_safe_result(result))})
    except ConcurrentWriteError:
        store.set_capture_state(idempotency_key, CaptureState.INCOMPLETE.value, after_sha, {"reason": "head_mismatch"})
        raise
    return store.capture_operation(idempotency_key)


def reconcile_capture(store, adapter: WorkspaceCaptureAdapter, *, actor: Mapping[str, Any], idempotency_key: str) -> Reconciliation:
    """Record current observed bytes after restart without replaying an unknown edit."""
    journal = store.capture_operation(idempotency_key)
    if journal is None:
        raise ValidationError("The capture operation does not exist.")
    observed_sha = _record_observed_after(store, adapter, idempotency_key)
    if journal.state == CaptureState.CALLBACK_RUNNING:
        store.set_capture_state(idempotency_key, CaptureState.UNKNOWN_AFTER_RESTART.value, observed_sha, {"reconciled_by": _actor_identity(actor)})
        store.release_capture_lease(idempotency_key)
        return Reconciliation("unknown_after_restart", observed_sha)
    if journal.state in (CaptureState.INCOMPLETE, CaptureState.OUTCOME_OBSERVED):
        store.set_capture_state(idempotency_key, CaptureState.RECONCILED.value, observed_sha, {"reconciled_by": _actor_identity(actor), "status": "observed_gap"})
        store.release_capture_lease(idempotency_key)
        return Reconciliation("observed_gap", observed_sha)
    if journal.after_artifact_sha256:
        return Reconciliation("already_recorded", journal.after_artifact_sha256)
    raise ValidationError("Capture state cannot be reconciled safely.")


def _capture_request(actor, packet, key, parent):
    if not isinstance(key, str) or not key.strip():
        raise ValidationError("Capture idempotency key must be non-empty text.")
    if not isinstance(actor, Mapping) or not actor:
        raise ValidationError("Capture needs an admitted host actor context.")
    if parent is not None and not _is_digest(parent):
        raise ValidationError("Capture parent must be a full SHA-256 digest or null.")
    packet_sha = sha256_bytes(canonical_json(packet)) if not isinstance(packet, bytes) else sha256_bytes(packet)
    return {"key": key, "actor": dict(actor), "packet_sha256": packet_sha, "parent_sha256": parent}


def _retry_capture(prior, request):
    if prior.request_sha256 != sha256_json(request):
        raise ConcurrentWriteError("The capture key already names a different request.")
    if prior.state == CaptureState.COMMITTED:
        return prior
    raise ConcurrentWriteError("The capture outcome is incomplete and requires reconciliation.")


def _snapshot(adapter):
    try:
        value = adapter.snapshot()
    except Exception as exc:
        raise ValidationError("The host capture adapter could not snapshot the workspace.") from exc
    if not isinstance(value, bytes):
        raise ValidationError("Workspace snapshots must return immutable bytes.")
    return value


def _record_observed_after(store, adapter, key):
    return store.put_artifact(_snapshot(adapter), "application/octet-stream")


def _check_workspace_parent(store, expected):
    current = store.read_head("workspace")
    current_sha = current.digest if current else None
    if current_sha != expected:
        raise ConcurrentWriteError("The workspace head changed during capture.")


def _safe_result(result):
    try:
        canonical_json(result)
        return result
    except ValidationError:
        return {"result_type": type(result).__name__}


def _actor_identity(actor):
    return sha256_json(dict(actor))


def _is_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)
