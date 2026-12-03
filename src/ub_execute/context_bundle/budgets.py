"""Append-only P3 cycle and concurrency budgets for context-profile execution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .errors import ConcurrentWriteError, ValidationError
from .identity import context_identity_sha256
from .history import RuntimeHistory
from .storage import BundleStore


_RESOURCE_CEILINGS = {
    "implementation": "implementation_slots",
    "reviewer": "reviewer_slots",
    "mutation": "mutation_slots",
    "embedding": "embedding_workers",
}


@dataclass(frozen=True)
class ExecutionPolicyV1:
    policy_sha256: str
    task_attempt_ceiling: int
    initial_cycles: int
    recovery_cycles: int
    implementation_slots: int
    reviewer_slots: int
    mutation_slots: int
    embedding_workers: int
    transient_retries: int = 2
    retry_delays_seconds: tuple[int, ...] = (2, 10)
    hard_memory_bytes: int | None = None
    hard_storage_bytes: int | None = None
    hard_spend_microusd: int | None = None

    def __post_init__(self):
        if not _digest(self.policy_sha256):
            raise ValidationError("Execution policy needs its exact full SHA-256 identity.")
        bounded = (
            self.task_attempt_ceiling, self.initial_cycles, self.recovery_cycles,
            self.implementation_slots, self.reviewer_slots, self.mutation_slots,
            self.embedding_workers, self.transient_retries,
        )
        if any(type(value) is not int or value < 0 for value in bounded):
            raise ValidationError("Execution limits must be finite non-negative integers.")
        if self.initial_cycles != 3 or self.recovery_cycles != 2:
            raise ValidationError("The approved cycle policy is three initial plus two recovery cycles.")
        if self.transient_retries != 2 or tuple(self.retry_delays_seconds) != (2, 10):
            raise ValidationError("The approved transient retry policy is two retries after two and ten seconds.")
        if (self.task_attempt_ceiling < self.initial_cycles
                or self.implementation_slots > 2 or self.reviewer_slots > 5
                or self.mutation_slots > 2 or self.embedding_workers > 1):
            raise ValidationError("Execution limits cannot exceed the frozen task and concurrency ceilings.")
        for field in ("hard_memory_bytes", "hard_storage_bytes", "hard_spend_microusd"):
            value = getattr(self, field)
            if value is not None:
                raise ValidationError("This host cannot claim a hard ceiling for an unmeasured resource meter.")

    @property
    def max_cycles_per_logical_task(self):
        return min(self.initial_cycles + self.recovery_cycles, self.task_attempt_ceiling)


@dataclass(frozen=True)
class ReservationV1:
    category: str
    reservation_id: str
    owner: str
    event_revision: int


@dataclass(frozen=True)
class BudgetStateV1:
    active_reservations: dict[str, int]
    cycles_by_logical_task: dict[str, int]
    recovery_cycles_by_logical_task: dict[str, int]
    revision: int
    head_sha256: str | None


@dataclass(frozen=True)
class RecoveryCycleAdmission:
    logical_task_id: str
    diagnosis_sha256: str
    independent_diagnosis_ref: str
    independent_reviewer_id: str
    candidate_author_id: str
    authority_ref: str
    authorized_recovery_cycles: int = 2

    def __post_init__(self):
        if (not _text(self.logical_task_id) or not _digest(self.diagnosis_sha256)
                or not _text(self.independent_diagnosis_ref)
                or not _text(self.independent_reviewer_id) or not _text(self.candidate_author_id)
                or not _text(self.authority_ref)):
            raise ValidationError("Recovery authorization must bind diagnosis, reviewer, author, and authority.")
        if self.independent_reviewer_id == self.candidate_author_id:
            raise ValidationError("A recovery cycle needs an independent reviewer distinct from the candidate author.")
        if (type(self.authorized_recovery_cycles) is not int
                or not 1 <= self.authorized_recovery_cycles <= 2):
            raise ValidationError("Recovery authorization must cover one or two approved recovery cycles.")

    @property
    def request_sha256(self):
        return context_identity_sha256("review_content", {
            "logical_task_id": self.logical_task_id,
            "diagnosis_sha256": self.diagnosis_sha256,
            "independent_diagnosis_ref": self.independent_diagnosis_ref,
            "independent_reviewer_id": self.independent_reviewer_id,
            "candidate_author_id": self.candidate_author_id,
            "authority_ref": self.authority_ref,
            "authorized_recovery_cycles": self.authorized_recovery_cycles,
        })


class RecoveryCycleLease(Protocol):
    request_sha256: str
    principal_id: str
    issuer: str
    def valid(self) -> bool: ...
    def __enter__(self): ...
    def __exit__(self, exc_type, exc, tb): ...


class RecoveryCycleAuthority(Protocol):
    def admit_recovery_cycle(self, request: RecoveryCycleAdmission) -> RecoveryCycleLease: ...


class ExecutionBudgetLedger:
    """CAS-backed budget state. Reservations and consumed cycles never reset."""

    def __init__(self, store: BundleStore, stream: str, policy: ExecutionPolicyV1,
                 recovery_authority: RecoveryCycleAuthority | None = None):
        if not isinstance(store, BundleStore) or not _text(stream) or not isinstance(policy, ExecutionPolicyV1):
            raise ValidationError("Execution budgets need an isolated store, stream, and frozen policy.")
        self.history = RuntimeHistory(store, stream)
        self.policy = policy
        self.recovery_authority = recovery_authority

    def state(self) -> BudgetStateV1:
        events, traversal = _read_all_events(self.history)
        active = {key: 0 for key in _RESOURCE_CEILINGS}
        reservations = {}
        cycles = {}
        recovery_cycles = {}
        for event in events:
            body = event.payload
            if not isinstance(body, dict) or body.get("schema") != "execution-budget-event-v1":
                continue
            if body.get("policy_sha256") != self.policy.policy_sha256:
                raise ValidationError("Budget history belongs to another execution policy.")
            kind = body.get("kind")
            if kind == "reservation":
                reservations[body["reservation_id"]] = body
            elif kind == "release":
                reservations.pop(body["reservation_id"], None)
            elif kind == "candidate_cycle":
                _validate_cycle_event(body, recovery=False)
                logical = body["logical_task_id"]
                cycles[logical] = cycles.get(logical, 0) + 1
            elif kind == "recovery_cycle":
                _validate_cycle_event(body, recovery=True)
                logical = body["logical_task_id"]
                expected_ordinal = recovery_cycles.get(logical, 0) + 1
                if (body.get("recovery_cycle_ordinal") != expected_ordinal
                        or body.get("recovery_cycle_ordinal") > body.get("authorized_recovery_cycles", 0)):
                    raise ValidationError("Stored recovery cycle exceeds its exact authorized sequence.")
                cycles[logical] = cycles.get(logical, 0) + 1
                recovery_cycles[logical] = expected_ordinal
            else:
                raise ValidationError("Execution budget history contains an unknown event.")
        for reservation in reservations.values():
            active[reservation["category"]] += 1
        head = None if traversal is None else traversal.head
        return BudgetStateV1(active, cycles, recovery_cycles,
                             0 if head is None else head.revision,
                             None if head is None else head.digest)

    def reserve(self, category: str, reservation_id: str, *, owner: str) -> ReservationV1:
        if category not in _RESOURCE_CEILINGS or not _text(reservation_id) or not _text(owner):
            raise ValidationError("Resource reservations need a supported category and stable identities.")
        state = self.state()
        existing = self._event_by_key(f"reserve:{reservation_id}")
        if existing is not None:
            body = existing.payload
            if (body.get("category"), body.get("owner")) != (category, owner):
                raise ConcurrentWriteError("Reservation idempotency key was reused for changed inputs.")
            if reservation_id not in self._active_reservations():
                raise ConcurrentWriteError("A released reservation identity cannot be reused.")
            return ReservationV1(category, reservation_id, owner, existing.revision)
        capacity = getattr(self.policy, _RESOURCE_CEILINGS[category])
        if state.active_reservations[category] >= capacity:
            raise ConcurrentWriteError(f"Execution budget capacity is exhausted for {category}.")
        payload = self._event_body("reservation", category=category,
                                   reservation_id=reservation_id, owner=owner)
        revision = self._append(payload, state.revision, f"reserve:{reservation_id}")
        return ReservationV1(category, reservation_id, owner, revision)

    def release(self, reservation_id: str, idempotency_key: str) -> bool:
        if not _text(reservation_id) or not _text(idempotency_key):
            raise ValidationError("Resource release needs stable reservation and operation identities.")
        state = self.state()
        prior = self._event_by_key(idempotency_key)
        if prior is not None:
            if (prior.event_type != "execution_budget_changed"
                    or prior.payload.get("kind") != "release"
                    or prior.payload.get("reservation_id") != reservation_id):
                raise ConcurrentWriteError("Release idempotency key was reused for another operation.")
            return True
        active = self._active_reservations()
        reservation = active.get(reservation_id)
        if reservation is None:
            return False
        payload = self._event_body("release", category=reservation["category"],
                                   reservation_id=reservation_id, owner=reservation["owner"])
        self._append(payload, state.revision, idempotency_key)
        return True

    def consume_candidate_cycle(self, *, logical_task_id: str, cycle_id: str,
                                candidate_sha256: str, diagnosis_sha256: str | None) -> int:
        if (not _text(logical_task_id) or not _text(cycle_id) or not _digest(candidate_sha256)
                or diagnosis_sha256 is not None and not _digest(diagnosis_sha256)):
            raise ValidationError("Candidate cycle must bind logical task, candidate SHA, and optional diagnosis.")
        state = self.state()
        existing = self._event_by_key(f"cycle:{logical_task_id}:{cycle_id}")
        if existing is not None:
            expected = self._event_body("candidate_cycle", logical_task_id=logical_task_id,
                                        cycle_id=cycle_id, candidate_sha256=candidate_sha256,
                                        diagnosis_sha256=diagnosis_sha256)
            if existing.payload != expected:
                raise ConcurrentWriteError("Cycle identity was reused for changed candidate inputs.")
            return existing.revision
        used = state.cycles_by_logical_task.get(logical_task_id, 0)
        if used >= min(self.policy.initial_cycles, self.policy.task_attempt_ceiling):
            raise ConcurrentWriteError("Initial candidate cycle ceiling is exhausted; recovery admission is required.")
        payload = self._event_body("candidate_cycle", logical_task_id=logical_task_id,
                                   cycle_id=cycle_id, candidate_sha256=candidate_sha256,
                                   diagnosis_sha256=diagnosis_sha256)
        return self._append(payload, state.revision, f"cycle:{logical_task_id}:{cycle_id}")

    def consume_recovery_cycle(self, admission: RecoveryCycleAdmission, *,
                               candidate_sha256: str, idempotency_key: str) -> int:
        if (not isinstance(admission, RecoveryCycleAdmission) or not _digest(candidate_sha256)
                or not _text(idempotency_key)):
            raise ValidationError("Recovery cycle must bind an exact reviewed authorization and candidate.")
        if self.recovery_authority is None:
            raise ValidationError("Recovery cycle requires current independent host admission.")
        state = self.state()
        existing = self._event_by_key(idempotency_key)
        ordinal = (existing.payload.get("recovery_cycle_ordinal") if existing is not None
                   and isinstance(existing.payload, dict)
                   else state.recovery_cycles_by_logical_task.get(admission.logical_task_id, 0) + 1)
        expected_payload = self._event_body(
            "recovery_cycle", logical_task_id=admission.logical_task_id,
            diagnosis_sha256=admission.diagnosis_sha256,
            independent_diagnosis_ref=admission.independent_diagnosis_ref,
            independent_reviewer_id=admission.independent_reviewer_id,
            candidate_author_id=admission.candidate_author_id,
            authorization_request_sha256=admission.request_sha256,
            recovery_cycle_ordinal=ordinal,
            authorized_recovery_cycles=admission.authorized_recovery_cycles,
            candidate_sha256=candidate_sha256,
        )
        if existing is not None:
            if existing.event_type != "execution_budget_changed" or existing.payload != expected_payload:
                raise ConcurrentWriteError("Recovery cycle idempotency key was reused for changed inputs.")
            return existing.revision
        self._validate_recovery_capacity(state, admission.logical_task_id)
        lease = self.recovery_authority.admit_recovery_cycle(admission)
        if (lease.request_sha256 != admission.request_sha256 or not _text(lease.principal_id)
                or not _text(lease.issuer) or not lease.valid()):
            raise ValidationError("Recovery admission does not authorize the exact current diagnosis.")
        with lease:
            if not lease.valid():
                raise ValidationError("Recovery authorization expired before its budget transition.")
            current = self.state()
            self._validate_recovery_capacity(current, admission.logical_task_id)
            if current.recovery_cycles_by_logical_task.get(admission.logical_task_id, 0) + 1 != ordinal:
                raise ConcurrentWriteError("The recovery cycle sequence changed during admission.")
            if not lease.valid():
                raise ValidationError("Recovery authorization expired before its budget transition.")
            return self._append(expected_payload, current.revision, idempotency_key)

    def _validate_recovery_capacity(self, state, logical_task_id):
        recovery_used = state.recovery_cycles_by_logical_task.get(logical_task_id, 0)
        all_used = state.cycles_by_logical_task.get(logical_task_id, 0)
        if (recovery_used >= self.policy.recovery_cycles
                or all_used >= self.policy.max_cycles_per_logical_task):
            raise ConcurrentWriteError("Logical task recovery cycle or existing attempt ceiling is exhausted.")

    def _active_reservations(self):
        active = {}
        events, _ = _read_all_events(self.history)
        for event in events:
            body = event.payload
            if not isinstance(body, dict) or body.get("schema") != "execution-budget-event-v1":
                continue
            if body.get("kind") == "reservation":
                active[body["reservation_id"]] = body
            elif body.get("kind") == "release":
                active.pop(body["reservation_id"], None)
        return active

    def _event_by_key(self, key):
        events, _ = _read_all_events(self.history)
        return next((event for event in events
                     if event.idempotency_key == key), None)

    def _event_body(self, kind, **fields):
        return {"schema": "execution-budget-event-v1", "kind": kind,
                "policy_sha256": self.policy.policy_sha256, **fields}

    def _append(self, payload, revision, key):
        return self.history.append("execution_budget_changed", payload,
                                   expected_revision=revision, idempotency_key=key)


def _validate_cycle_event(body, *, recovery):
    if not _text(body.get("logical_task_id")) or not _digest(body.get("candidate_sha256")):
        raise ValidationError("Stored cycle event lacks an exact task or candidate identity.")
    if recovery and (not _digest(body.get("diagnosis_sha256"))
                     or not _digest(body.get("authorization_request_sha256"))
                     or type(body.get("recovery_cycle_ordinal")) is not int
                     or type(body.get("authorized_recovery_cycles")) is not int):
        raise ValidationError("Stored recovery event lacks diagnosis and authorization lineage.")


def _read_all_events(history):
    head = history.store.read_head(history.stream)
    if head is None:
        return (), None
    traversal = history.traverse(target_revision=head.revision)
    return traversal.events, traversal


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _digest(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)
