"""Durable checkpointed capture for one logical workspace edit."""

from dataclasses import dataclass
from enum import StrEnum
import json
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
    def admitted_actor(self) -> Mapping[str, Any]: ...
    def acquire_edit_lease(self, operation_id: str) -> str: ...
    def edit_lease_valid(self, lease_id: str) -> bool: ...
    def release_edit_lease(self, lease_id: str) -> None: ...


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
    actor: Mapping[str, Any]
    host_lease_id: str
    committed_event_sha256: str | None


@dataclass(frozen=True)
class Reconciliation:
    status: str
    observed_artifact_sha256: str


def capture_logical_edit(
    store, adapter: WorkspaceCaptureAdapter, *, packet: Any,
    edit: Callable[[], Any], idempotency_key: str, expected_parent_sha256: str | None,
) -> CaptureJournal:
    """Journal before/callback/after; unknown or failed outcomes never complete."""
    request = _capture_request(_admitted_actor(adapter), packet, idempotency_key, expected_parent_sha256)
    prior = store.capture_operation(idempotency_key)
    if prior is not None:
        return _retry_capture(prior, request)
    host_lease = _acquire_host_lease(adapter, idempotency_key)
    try:
        before = _snapshot(adapter)
        before_sha = store.put_artifact(before, "application/octet-stream")
        packet_sha = store.put_artifact(packet, "application/vnd.spec-relay.packet+json")
        store.begin_capture(
            idempotency_key, request, before_sha, packet_sha,
            expected_parent_sha256, host_lease, request["actor"],
        )
        if not _host_lease_valid(adapter, host_lease):
            store.set_capture_state(idempotency_key, CaptureState.INCOMPLETE.value, before_sha, {"reason": "host_lease_lost_before_callback"})
            raise ConcurrentWriteError("The host workspace lease was lost before the edit began.")
        store.set_capture_state(idempotency_key, CaptureState.CALLBACK_RUNNING.value, None, {})
    except BaseException:
        _release_host_lease(adapter, host_lease)
        raise
    try:
        result = edit()
    except BaseException as exc:
        if not isinstance(exc, (KeyboardInterrupt, SystemExit)):
            after_sha = _record_observed_after(store, adapter, idempotency_key)
            store.set_capture_state(
                idempotency_key, CaptureState.INCOMPLETE.value, after_sha,
                {"outcome": "callback_exception", "exception_type": type(exc).__name__[:64]},
            )
            store.release_capture_lease(idempotency_key)
            _release_host_lease(adapter, host_lease)
        raise
    after_sha = _record_observed_after(store, adapter, idempotency_key)
    store.set_capture_state(idempotency_key, CaptureState.OUTCOME_OBSERVED.value, after_sha, {"result_sha256": sha256_json(_safe_result(result))})
    try:
        if not _host_lease_valid(adapter, host_lease):
            store.set_capture_state(idempotency_key, CaptureState.INCOMPLETE.value, after_sha, {"reason": "host_lease_lost_after_callback"})
            store.release_capture_lease(idempotency_key)
            raise ConcurrentWriteError("The host workspace lease was lost during the edit.")
        _check_workspace_parent(store, expected_parent_sha256)
        store.commit_capture(idempotency_key, after_sha, {"result_sha256": sha256_json(_safe_result(result))})
    except ConcurrentWriteError:
        if store.capture_operation(idempotency_key).state == CaptureState.OUTCOME_OBSERVED:
            store.set_capture_state(idempotency_key, CaptureState.INCOMPLETE.value, after_sha, {"reason": "head_mismatch"})
        store.release_capture_lease(idempotency_key)
        _release_host_lease(adapter, host_lease)
        raise
    _release_host_lease(adapter, host_lease)
    return store.capture_operation(idempotency_key)


def reconcile_capture(store, adapter: WorkspaceCaptureAdapter, *, idempotency_key: str) -> Reconciliation:
    """Record current observed bytes after restart without replaying an unknown edit."""
    journal = store.capture_operation(idempotency_key)
    if journal is None:
        raise ValidationError("The capture operation does not exist.")
    actor = _admitted_actor(adapter)
    observed_sha = _record_observed_after(store, adapter, idempotency_key)
    if journal.state in (CaptureState.BEGUN, CaptureState.CALLBACK_RUNNING):
        store.set_capture_state(idempotency_key, CaptureState.UNKNOWN_AFTER_RESTART.value, observed_sha, {"reconciled_by": _actor_identity(actor)})
        store.release_capture_lease(idempotency_key)
        _release_host_lease(adapter, journal.host_lease_id)
        return Reconciliation("unknown_after_restart", observed_sha)
    if journal.state in (CaptureState.INCOMPLETE, CaptureState.OUTCOME_OBSERVED):
        store.set_capture_state(idempotency_key, CaptureState.RECONCILED.value, observed_sha, {"reconciled_by": _actor_identity(actor), "status": "observed_gap"})
        store.release_capture_lease(idempotency_key)
        _release_host_lease(adapter, journal.host_lease_id)
        return Reconciliation("observed_gap", observed_sha)
    if journal.after_artifact_sha256:
        return Reconciliation("already_recorded", journal.after_artifact_sha256)
    raise ValidationError("Capture state cannot be reconciled safely.")


def _capture_request(actor, packet, key, parent):
    if not isinstance(key, str) or not key.strip():
        raise ValidationError("Capture idempotency key must be non-empty text.")
    if not isinstance(actor, Mapping) or not actor:
        raise ValidationError("Capture needs an admitted host actor context.")
    actor_json = canonical_json(actor)
    actor = json.loads(actor_json)
    if not all(isinstance(actor.get(field), str) and actor[field].strip() for field in ("principal_id", "issuer")):
        raise ValidationError("Capture actor provenance needs principal and issuer identifiers.")
    if parent is not None and not _is_digest(parent):
        raise ValidationError("Capture parent must be a full SHA-256 digest or null.")
    packet_sha = sha256_bytes(canonical_json(packet)) if not isinstance(packet, bytes) else sha256_bytes(packet)
    return {"key": key, "actor": actor, "packet_sha256": packet_sha, "parent_sha256": parent}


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


def _acquire_host_lease(adapter, operation_id):
    acquire = getattr(adapter, "acquire_edit_lease", None)
    valid = getattr(adapter, "edit_lease_valid", None)
    release = getattr(adapter, "release_edit_lease", None)
    if not callable(acquire) or not callable(valid) or not callable(release):
        raise ValidationError("Capture requires a host adapter with an exclusive edit lease.")
    try:
        lease = acquire(operation_id)
    except Exception as exc:
        raise ConcurrentWriteError("The host workspace lease could not be acquired.") from exc
    if not isinstance(lease, str) or not lease.strip():
        raise ConcurrentWriteError("The host workspace lease is invalid.")
    return lease


def _admitted_actor(adapter):
    try:
        actor = adapter.admitted_actor()
    except Exception as exc:
        raise ValidationError("Capture requires an admitted host actor context.") from exc
    if not isinstance(actor, Mapping) or not actor:
        raise ValidationError("Capture requires an admitted host actor context.")
    return actor


def _host_lease_valid(adapter, lease_id):
    try:
        return adapter.edit_lease_valid(lease_id) is True
    except Exception:
        return False


def _release_host_lease(adapter, lease_id):
    try:
        adapter.release_edit_lease(lease_id)
    except Exception:
        # The durable journal remains incomplete if the host cannot release.
        return False
    return True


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
