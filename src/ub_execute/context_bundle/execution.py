"""Bounded, replay-aware worker execution for the context profile."""

from __future__ import annotations

from dataclasses import dataclass
import math
from time import monotonic as _monotonic
from typing import Callable, Protocol

from .errors import ConcurrentWriteError, ValidationError
from .history import RuntimeHistory
from .identity import canonical_json, context_identity_sha256, json_value, sha256_bytes


_RETRY_DELAYS = (2, 10)
_TERMINAL_STATUSES = frozenset({"passed", "failed", "cancelled", "deadline_exceeded"})


class CancellationRequested(Exception):
    """The host cancelled this worker operation."""


class PermanentWorkerFailure(Exception):
    """Acceptance, configuration, or policy failures are not transient."""


class TransientWorkerFailure(Exception):
    """An explicitly classified retryable command failure."""

    def __init__(self, message: str, *, side_effect_state: str = "none"):
        super().__init__(message)
        self.side_effect_state = side_effect_state


class WorkerExecutionLease(Protocol):
    request_sha256: str
    lease_id: str
    def valid(self) -> bool: ...
    def __enter__(self): ...
    def __exit__(self, exc_type, exc, tb): ...


class WorkerAdmissionProvider(Protocol):
    def admit_worker(self, operation_id: str, operation_sha256: str) -> WorkerExecutionLease: ...


@dataclass(frozen=True)
class WorkerAttemptOutcomeV1:
    attempt: int
    status: str
    error_type: str | None
    retry_delay_seconds: int | None
    value: object = None


@dataclass(frozen=True)
class WorkerResultV1:
    operation_id: str
    status: str
    value: object
    attempts: int
    outcomes: tuple[WorkerAttemptOutcomeV1, ...]
    event_head_sha256: str | None


def run_bounded_worker(
    operation_id: str,
    worker: Callable[[str, int], object],
    *,
    preflight: Callable[[], object],
    sleep: Callable[[float], object],
    cancelled: Callable[[], bool],
    history: RuntimeHistory,
    operation_sha256: str,
    admission: WorkerAdmissionProvider,
    deadline_seconds: float | None = None,
    monotonic: Callable[[], float] = _monotonic,
) -> WorkerResultV1:
    """Acquire the host's exclusive operation lease before executing work."""
    _validate_worker_request(operation_id, worker, preflight, sleep, cancelled,
                             history, operation_sha256, deadline_seconds)
    if not callable(getattr(admission, "admit_worker", None)):
        raise ValidationError("Worker execution requires current host admission and an exclusive operation lease.")
    lease = admission.admit_worker(operation_id, operation_sha256)
    expected = _worker_lease_request_sha(operation_id, operation_sha256)
    if (lease.request_sha256 != expected or not _text(lease.lease_id) or not lease.valid()):
        raise ValidationError("Worker lease does not bind the exact operation and current source inputs.")
    with lease:
        if not lease.valid():
            raise ValidationError("Worker lease expired before execution.")
        return _run_worker_loop(
            operation_id, worker, preflight=preflight, sleep=sleep, cancelled=cancelled,
            history=history, operation_sha256=operation_sha256, lease=lease,
            deadline_seconds=deadline_seconds, monotonic=monotonic,
        )


def _run_worker_loop(
    operation_id: str,
    worker: Callable[[str, int], object],
    *,
    preflight: Callable[[], object],
    sleep: Callable[[float], object],
    cancelled: Callable[[], bool],
    history: RuntimeHistory,
    operation_sha256: str,
    lease: WorkerExecutionLease,
    deadline_seconds: float | None = None,
    monotonic: Callable[[], float] = _monotonic,
) -> WorkerResultV1:
    """Run once, with at most two classified retries and durable exact outcomes.

    The worker receives the same stable operation ID on every execution. The
    caller must make that command idempotent or report uncertain side effects,
    which this function will never retry.
    """
    _validate_worker_request(operation_id, worker, preflight, sleep, cancelled,
                             history, operation_sha256, deadline_seconds)
    started = monotonic()
    events = _worker_events(history, operation_id, operation_sha256)
    if any(event.event_type == "worker_execution_cancelled" for event in events):
        raise CancellationRequested("Worker operation was cancelled before its next execution.")
    outcomes_by_attempt, started_attempts = _replay_attempts(events)
    if started_attempts - set(outcomes_by_attempt):
        raise ValidationError("Worker state is uncertain after an incomplete execution; reconcile before retry.")
    prior_success = next((outcome for outcome in outcomes_by_attempt.values()
                          if outcome["status"] == "passed"), None)
    if prior_success is not None:
        return _worker_result(operation_id, events, history, prior_success.get("value"))
    prior_permanent = next((outcome for outcome in outcomes_by_attempt.values()
                            if not outcome["retryable"]), None)
    if prior_permanent is not None:
        return _worker_result(operation_id, events, history, None)
    next_attempt = max(outcomes_by_attempt, default=0) + 1
    while next_attempt <= len(_RETRY_DELAYS) + 1:
        if not lease.valid():
            raise ValidationError("Worker lease expired before an execution attempt.")
        _check_before_attempt(cancelled, started, deadline_seconds, monotonic)
        preflight_result = preflight()
        if preflight_result is False:
            raise ValidationError("Worker preflight rejected the current operation inputs.")
        _check_before_attempt(cancelled, started, deadline_seconds, monotonic)
        if not lease.valid():
            raise ValidationError("Worker lease expired after preflight and before execution.")
        _append_worker_event(
            history, "worker_execution_started", operation_id, operation_sha256,
            next_attempt, {"status": "started"},
        )
        try:
            value = worker(operation_id, next_attempt)
            _check_before_attempt(cancelled, started, deadline_seconds, monotonic)
            if not lease.valid():
                raise ValidationError("Worker lease expired before the result could be accepted.")
            encoded_value = json_value(value)
            _append_worker_event(
                history, "worker_execution_outcome", operation_id, operation_sha256,
                next_attempt, {"status": "passed", "retryable": False,
                               "value": encoded_value, "result_sha256": sha256_bytes(canonical_json(encoded_value))},
            )
            return _worker_result(operation_id, _worker_events(history, operation_id, operation_sha256),
                                  history, encoded_value)
        except TransientWorkerFailure as exc:
            retry_delay = (_RETRY_DELAYS[next_attempt - 1]
                           if (exc.side_effect_state in {"none", "confirmed_absent", "reconciled"}
                               and next_attempt <= len(_RETRY_DELAYS)) else None)
            _record_transient_failure(history, operation_id, operation_sha256,
                                      next_attempt, exc, retry_delay)
            if exc.side_effect_state not in {"none", "confirmed_absent", "reconciled"}:
                raise ValidationError("Worker retry is denied while side effects are uncertain.") from exc
            if next_attempt > len(_RETRY_DELAYS):
                return _worker_result(operation_id, _worker_events(history, operation_id, operation_sha256),
                                      history, None)
            delay = retry_delay
            if cancelled():
                _record_worker_cancellation(history, operation_id, operation_sha256, next_attempt, "cancelled_before_delay")
                raise CancellationRequested("Worker retry was cancelled before its delay.")
            _check_retry_admission(cancelled, started, deadline_seconds, delay, monotonic)
            sleep(delay)
            if cancelled():
                _record_worker_cancellation(history, operation_id, operation_sha256,
                                             next_attempt, "cancelled_during_delay")
                raise CancellationRequested("Worker retry delay was cancelled.")
        except PermanentWorkerFailure as exc:
            _append_worker_event(
                history, "worker_execution_outcome", operation_id, operation_sha256,
                next_attempt, {"status": "failed", "retryable": False,
                               "error_type": type(exc).__name__},
            )
            raise
        except CancellationRequested:
            _append_worker_event(
                history, "worker_execution_outcome", operation_id, operation_sha256,
                next_attempt, {"status": "cancelled", "retryable": False},
            )
            raise
        except Exception as exc:
            _append_worker_event(
                history, "worker_execution_outcome", operation_id, operation_sha256,
                next_attempt, {"status": "failed", "retryable": False,
                               "error_type": type(exc).__name__},
            )
            raise PermanentWorkerFailure("Worker failed without an approved transient classification.") from exc
        next_attempt += 1
    return _worker_result(operation_id, _worker_events(history, operation_id, operation_sha256), history, None)


def _validate_worker_request(operation_id, worker, preflight, sleep, cancelled,
                             history, operation_sha256, deadline_seconds):
    if (not isinstance(operation_id, str) or not operation_id.strip()
            or not callable(worker) or not callable(preflight) or not callable(sleep)
            or not callable(cancelled) or not isinstance(history, RuntimeHistory)
            or not _digest(operation_sha256)):
        raise ValidationError("Bounded worker requires exact operation identity and host lifecycle callbacks.")
    if deadline_seconds is not None and (
            type(deadline_seconds) not in (int, float) or not math.isfinite(deadline_seconds)
            or deadline_seconds <= 0):
        raise ValidationError("Worker deadline must be a positive finite duration.")


def _worker_lease_request_sha(operation_id, operation_sha256):
    return context_identity_sha256("review_content", {
        "operation_id": operation_id, "operation_sha256": operation_sha256,
    })


def _worker_events(history, operation_id, operation_sha256):
    matching = []
    head = history.store.read_head(history.stream)
    if head is None:
        return matching
    for event in history.traverse(target_revision=head.revision).events:
        payload = event.payload
        if not isinstance(payload, dict) or payload.get("schema") != "worker-execution-v1":
            continue
        if payload.get("operation_id") == operation_id:
            if payload.get("operation_sha256") != operation_sha256:
                raise ConcurrentWriteError("Worker operation ID was reused for changed inputs.")
            matching.append(event)
    return matching


def _replay_attempts(events):
    outcomes, starts = {}, set()
    for event in events:
        payload = event.payload
        attempt = payload.get("attempt")
        if type(attempt) is not int or attempt < 1:
            raise ValidationError("Worker history contains an invalid attempt index.")
        if event.event_type == "worker_execution_started":
            if attempt in starts:
                raise ValidationError("Worker history repeats an attempt start.")
            starts.add(attempt)
        elif event.event_type == "worker_execution_outcome":
            if attempt not in starts or attempt in outcomes:
                raise ValidationError("Worker outcome does not close one exact started attempt.")
            outcomes[attempt] = payload
    return outcomes, starts


def _record_transient_failure(history, operation_id, operation_sha256, attempt, exc, retry_delay):
    retryable = (exc.side_effect_state in {"none", "confirmed_absent", "reconciled"}
                 and retry_delay is not None)
    _append_worker_event(
        history, "worker_execution_outcome", operation_id, operation_sha256,
        attempt, {"status": "failed", "retryable": retryable,
                  "error_type": type(exc).__name__, "side_effect_state": exc.side_effect_state,
                  "retry_delay_seconds": retry_delay},
    )


def _append_worker_event(history, event_type, operation_id, operation_sha256, attempt, detail, key_suffix=None):
    head = history.store.read_head(history.stream)
    revision = 0 if head is None else head.revision
    body = {"schema": "worker-execution-v1", "operation_id": operation_id,
            "operation_sha256": operation_sha256, "attempt": attempt, **detail}
    phase = "start" if event_type.endswith("started") else (
        "cancelled" if event_type.endswith("cancelled") else "outcome"
    )
    key = f"worker:{operation_id}:{attempt}:{phase}"
    if key_suffix:
        key += f":{key_suffix}"
    history.append(event_type, body, expected_revision=revision, idempotency_key=key)


def _record_worker_cancellation(history, operation_id, operation_sha256, attempt, reason):
    _append_worker_event(
        history, "worker_execution_cancelled", operation_id, operation_sha256,
        attempt, {"status": "cancelled", "reason": reason},
    )


def _check_before_attempt(cancelled, started, deadline, monotonic):
    if cancelled():
        raise CancellationRequested("Worker operation was cancelled before execution.")
    if deadline is not None and monotonic() - started >= deadline:
        raise ValidationError("Worker cumulative deadline is exhausted.")


def _check_retry_admission(cancelled, started, deadline, delay, monotonic):
    if cancelled():
        raise CancellationRequested("Worker retry was cancelled before its delay.")
    if deadline is not None and monotonic() - started + delay >= deadline:
        raise ValidationError("Worker retry delay does not fit the cumulative deadline.")


def _worker_result(operation_id, events, history, value):
    outcomes = []
    for event in events:
        payload = event.payload
        if event.event_type == "worker_execution_outcome":
            delay = payload.get("retry_delay_seconds")
            outcomes.append(WorkerAttemptOutcomeV1(
                payload["attempt"], payload["status"], payload.get("error_type"), delay,
                payload.get("value"),
            ))
    head = history.store.read_head(history.stream)
    successful = any(item.status == "passed" for item in outcomes)
    return WorkerResultV1(operation_id, "passed" if successful else "failed", value,
                          len(outcomes), tuple(outcomes), None if head is None else head.digest)


def _digest(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _text(value):
    return isinstance(value, str) and bool(value.strip())
