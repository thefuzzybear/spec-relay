"""SHA-linked execution task maps and guarded technical amendments."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Mapping, Protocol, Sequence

from .errors import ConcurrentWriteError, ValidationError
from .identity import context_identity_sha256
from .planning import PlanningSnapshot
from .storage import BundleStore


_MATERIAL_OPERATIONS = frozenset({
    "shared_contract", "public_interface", "persistent_schema", "new_dependency",
    "permission_change", "external_effect", "unknown_impact",
})
_ROUTINE_OPERATIONS = frozenset({"add_test", "add_fixture", "add_documentation", "private_wiring"})
_TASK_STATES = frozenset({"pending", "active", "complete", "blocked", "superseded"})


@dataclass(frozen=True)
class TaskMapTaskV1:
    task_id: str
    lineage_id: str
    owner: str
    requirement_ids: tuple[str, ...]
    criterion_ids: tuple[str, ...]
    depends_on: tuple[str, ...]
    paths: tuple[str, ...]
    checks: tuple[str, ...]
    operation_types: tuple[str, ...] = ()
    state: str = "pending"
    attempts_consumed: int = 0

    def __post_init__(self):
        for field in ("task_id", "lineage_id", "owner"):
            if not _text(getattr(self, field)):
                raise ValidationError("Task map entries need stable task, lineage, and owner identities.")
        if self.state not in _TASK_STATES or type(self.attempts_consumed) is not int or self.attempts_consumed < 0:
            raise ValidationError("Task map entries need a supported lifecycle state and preserved attempt count.")
        for field in ("requirement_ids", "criterion_ids", "depends_on", "paths", "checks", "operation_types"):
            values = tuple(getattr(self, field))
            if any(not _text(value) for value in values) or len(values) != len(set(values)):
                raise ValidationError(f"Task map {field} must be unique stable values.")
            object.__setattr__(self, field, values)
        if any(not _safe_relative_path(path) for path in self.paths):
            raise ValidationError("Task map task paths must be safe relative paths.")

    def to_mapping(self):
        return {
            "task_id": self.task_id, "lineage_id": self.lineage_id, "owner": self.owner,
            "requirement_ids": list(self.requirement_ids), "criterion_ids": list(self.criterion_ids),
            "depends_on": list(self.depends_on), "paths": list(self.paths), "checks": list(self.checks),
            "operation_types": list(self.operation_types),
            "state": self.state, "attempts_consumed": self.attempts_consumed,
        }


@dataclass(frozen=True)
class TaskMapRevisionV1:
    revision: int
    source_plan_sha256: str
    parent_sha256: str | None
    map_sha256: str
    implementation_area_paths: tuple[str, ...]
    required_requirement_ids: tuple[str, ...]
    required_criterion_ids: tuple[str, ...]
    tasks: tuple[TaskMapTaskV1, ...]
    retired_task_ids: tuple[str, ...] = ()

    def __post_init__(self):
        if (type(self.revision) is not int or self.revision < 0
                or not _digest(self.source_plan_sha256)
                or self.parent_sha256 is not None and not _digest(self.parent_sha256)):
            raise ValidationError("Task map revision must bind the exact source plan and parent.")
        tasks = tuple(sorted(self.tasks, key=lambda item: item.task_id))
        if len({task.task_id for task in tasks}) != len(tasks):
            raise ValidationError("Task maps cannot reuse task identities within a revision.")
        paths = tuple(sorted(set(self.implementation_area_paths)))
        required_reqs = tuple(sorted(set(self.required_requirement_ids)) )
        required_criteria = tuple(sorted(set(self.required_criterion_ids)))
        retired = tuple(sorted(set(self.retired_task_ids)))
        if set(retired) & {task.task_id for task in tasks}:
            raise ValidationError("Retired task identities cannot become active again.")
        if not all(_safe_relative_path(path) for path in paths):
            raise ValidationError("Task map implementation area needs safe relative paths.")
        _validate_task_graph(tasks, required_reqs, required_criteria)
        expected = _task_map_digest(
            self.revision, self.source_plan_sha256, self.parent_sha256,
            paths, required_reqs, required_criteria, tasks, retired,
        )
        if self.map_sha256 != expected:
            raise ValidationError("Task map SHA does not match its immutable content.")
        object.__setattr__(self, "implementation_area_paths", paths)
        object.__setattr__(self, "required_requirement_ids", required_reqs)
        object.__setattr__(self, "required_criterion_ids", required_criteria)
        object.__setattr__(self, "tasks", tasks)
        object.__setattr__(self, "retired_task_ids", retired)

    @classmethod
    def from_snapshot(cls, snapshot: PlanningSnapshot, *, implementation_area_paths: Sequence[str]):
        if not isinstance(snapshot, PlanningSnapshot):
            raise ValidationError("Initial task map requires the exact compiled planning snapshot.")
        tasks = []
        for record in snapshot.records:
            if record.kind != "task":
                continue
            body = record.body
            tasks.append(TaskMapTaskV1(
                record.id, record.id, str(body.get("accountable_owner", "unknown")),
                tuple(_ids(body.get("requirement_ids", ()))),
                tuple(_ids(body.get("criterion_ids", ()))),
                tuple(_ids(body.get("depends_on", ()))),
                tuple(_paths(body.get("change_paths", ()))),
                tuple(_literal_strings(body.get("checks", ()))),
            ))
        return _make_task_map(
            0, snapshot.review_content_sha256, None, implementation_area_paths,
            tuple(record.id for record in snapshot.records if record.kind == "requirement"
                  and record.id in snapshot.manifest.required_ids),
            tuple(record.id for record in snapshot.records if record.kind == "acceptance_criterion"
                  and record.id in snapshot.manifest.required_ids),
            tuple(tasks), (),
        )

    @property
    def criterion_owners(self) -> Mapping[str, tuple[str, ...]]:
        owners = {}
        for task in self.tasks:
            for criterion_id in task.criterion_ids:
                owners.setdefault(criterion_id, []).append(task.task_id)
        return {key: tuple(sorted(value)) for key, value in sorted(owners.items())}

    def propose(self, amendment: "TaskMapAmendmentV1", *, active_leases: Sequence[str] = ()) -> "TaskMapRevisionV1":
        """Build a candidate map. Publication still requires host authorization."""
        if not isinstance(amendment, TaskMapAmendmentV1):
            raise ValidationError("Task map proposal requires a typed amendment.")
        if (amendment.expected_revision != self.revision
                or amendment.expected_sha256 != self.map_sha256):
            raise ConcurrentWriteError("Task map amendment must bind the current map revision.")
        _validate_amendment_policy(self, amendment)
        changed_ids = ({amendment.task_id} | {task.task_id for task in amendment.updated_tasks}
                       | {task.task_id for task in amendment.new_tasks})
        if changed_ids & set(active_leases) or any(
            _path_conflicts(path, lease_path)
            for path in amendment.added_paths for lease_path in active_leases
        ):
            raise ConcurrentWriteError("Task map amendment conflicts with an active lease.")
        current = {task.task_id: task for task in self.tasks}
        for task in amendment.updated_tasks:
            prior = current.get(task.task_id)
            if prior is None or prior.state != "pending":
                raise ConcurrentWriteError("Only pending tasks can change without a coordinated handoff.")
            if (task.lineage_id != prior.lineage_id
                    or task.requirement_ids != prior.requirement_ids
                    or task.attempts_consumed != prior.attempts_consumed):
                raise ValidationError("Task updates must preserve identity, requirement meaning, and consumed attempts.")
            if not (set(task.paths) - set(prior.paths)).issubset(amendment.added_paths):
                raise ValidationError("Task update paths must appear in the audited amendment footprint.")
            current[task.task_id] = task
        target = current.get(amendment.task_id)
        if target is None or target.state != "pending":
            raise ConcurrentWriteError("Only a pending task can receive an implementation amendment.")
        current[amendment.task_id] = replace(
            target, paths=tuple(sorted(set(target.paths) | set(amendment.added_paths))),
            operation_types=tuple(sorted(set(target.operation_types) | set(amendment.operation_types))),
        )
        for task in amendment.new_tasks:
            if task.task_id in current or task.task_id in self.retired_task_ids:
                raise ValidationError("Task map amendment cannot reuse an existing or retired task ID.")
            if task.state != "pending" or task.attempts_consumed != 0:
                raise ValidationError("New prerequisite tasks start pending without reset or invented attempts.")
            if not set(task.paths).issubset(amendment.added_paths):
                raise ValidationError("New task paths must appear in the audited amendment footprint.")
            current[task.task_id] = task
        for new_task in amendment.new_tasks:
            if not new_task.lineage_id or new_task.lineage_id not in {
                task.lineage_id for task in self.tasks
            }:
                raise ValidationError("A prerequisite task must retain explicit logical task lineage.")
        tasks = tuple(current.values())
        _validate_task_graph(tasks, self.required_requirement_ids, self.required_criterion_ids)
        return _make_task_map(
            self.revision + 1, self.source_plan_sha256, self.map_sha256,
            self.implementation_area_paths, self.required_requirement_ids,
            self.required_criterion_ids, tasks, self.retired_task_ids,
        )


@dataclass(frozen=True)
class TaskMapAmendmentV1:
    expected_revision: int
    expected_sha256: str
    proposer_id: str
    task_id: str
    requirement_ids: tuple[str, ...]
    criterion_ids: tuple[str, ...]
    reason: str
    necessity_evidence: tuple[str, ...]
    added_paths: tuple[str, ...]
    operation_types: tuple[str, ...]
    updated_tasks: tuple[TaskMapTaskV1, ...] = ()
    new_tasks: tuple[TaskMapTaskV1, ...] = ()
    independent_review_ref: str | None = None
    independent_reviewer_id: str | None = None
    security_review_ref: str | None = None
    data_review_ref: str | None = None

    @classmethod
    def create(cls, *, expected_revision, expected_sha256, proposer_id, task_id, requirement_ids,
               criterion_ids, reason, necessity_evidence, added_paths, operation_types,
               updated_tasks=(), new_tasks=(), independent_review_ref=None, independent_reviewer_id=None,
               security_review_ref=None, data_review_ref=None):
        values = cls(expected_revision, expected_sha256, proposer_id, task_id, tuple(requirement_ids),
                     tuple(criterion_ids), reason, tuple(necessity_evidence), tuple(added_paths),
                     tuple(operation_types), tuple(updated_tasks), tuple(new_tasks),
                     independent_review_ref, independent_reviewer_id, security_review_ref, data_review_ref)
        _validate_amendment_shape(values)
        return values

    @property
    def material(self):
        return bool(set(self.operation_types) & _MATERIAL_OPERATIONS)

    @property
    def amendment_sha256(self):
        return context_identity_sha256("review_content", {
            "expected_revision": self.expected_revision, "expected_sha256": self.expected_sha256,
            "proposer_id": self.proposer_id, "requirement_ids": list(self.requirement_ids),
            "task_id": self.task_id,
            "criterion_ids": list(self.criterion_ids), "reason": self.reason,
            "necessity_evidence": list(self.necessity_evidence), "added_paths": list(self.added_paths),
            "operation_types": list(self.operation_types),
            "updated_tasks": [item.to_mapping() for item in self.updated_tasks],
            "new_tasks": [item.to_mapping() for item in self.new_tasks],
            "independent_review_ref": self.independent_review_ref,
            "independent_reviewer_id": self.independent_reviewer_id,
            "security_review_ref": self.security_review_ref,
            "data_review_ref": self.data_review_ref,
        })


class TaskMapLease(Protocol):
    request_sha256: str
    principal_id: str
    issuer: str
    def valid(self) -> bool: ...
    def __enter__(self): ...
    def __exit__(self, exc_type, exc, tb): ...


class TaskMapAuthority(Protocol):
    def admit_task_map_amendment(self, amendment: TaskMapAmendmentV1,
                                 candidate: TaskMapRevisionV1,
                                 operation_id: str) -> TaskMapLease: ...


def publish_task_map_amendment(current: TaskMapRevisionV1, amendment: TaskMapAmendmentV1,
                               candidate: TaskMapRevisionV1, *, store: BundleStore,
                               stream: str, expected_event_revision: int,
                               authority: TaskMapAuthority, idempotency_key: str,
                               active_leases: Sequence[str] = ()) -> int:
    """Publish only after exact current authorization and atomic event CAS."""
    if (not isinstance(store, BundleStore) or not _text(stream) or not _text(idempotency_key)
            or candidate.parent_sha256 != current.map_sha256
            or candidate.revision != current.revision + 1):
        raise ValidationError("Task map publication must bind one exact successor candidate.")
    if authority is None:
        raise ValidationError("Task map publication requires current host admission.")
    expected_candidate = current.propose(amendment, active_leases=active_leases)
    if candidate != expected_candidate:
        raise ValidationError("Task map publication candidate does not match the exact validated amendment.")
    lease = authority.admit_task_map_amendment(amendment, candidate, idempotency_key)
    if (lease.request_sha256 != amendment.amendment_sha256
            or lease.principal_id != amendment.proposer_id
            or not _text(lease.issuer) or not lease.valid()):
        raise ValidationError("Task map authority does not bind the exact amendment.")
    with lease:
        if not lease.valid():
            raise ValidationError("Task map authorization expired before publication.")
        from .history import RuntimeHistory
        history = RuntimeHistory(store, stream)
        return history.append(
            "task_map_amended",
            {"schema": "task-map-amendment-v1", "prior_map_sha256": current.map_sha256,
             "candidate_map_sha256": candidate.map_sha256,
             "amendment_sha256": amendment.amendment_sha256,
             "principal_id": lease.principal_id, "issuer": lease.issuer,
             "amendment": _amendment_body(amendment),
             "candidate": _task_map_body(candidate)},
            expected_revision=expected_event_revision, idempotency_key=idempotency_key,
        )


def replay_task_map(initial: TaskMapRevisionV1, *, store: BundleStore, stream: str):
    """Rebuild a map from SHA-linked history in a host-protected store.

    This validates the recorded transition chain. The host must separately
    authenticate the store and the authority for each recorded amendment.
    """
    from .history import RuntimeHistory

    if not isinstance(initial, TaskMapRevisionV1) or not isinstance(store, BundleStore) or not _text(stream):
        raise ValidationError("Task map replay needs an initial map and exact history stream.")
    if initial.revision != 0 or initial.parent_sha256 is not None:
        raise ValidationError("Task map replay needs the original map revision.")
    head = store.read_head(stream)
    if head is None:
        from .storage import EventCursor
        page = store.read_event_page(EventCursor(stream, 0, None), limit=1)
        if page.events or store.read_head(stream) is not None:
            raise ConcurrentWriteError("Task map history changed during replay.")
        return initial, None
    traversal = RuntimeHistory(store, stream).traverse(target_sha256=head.digest)
    if traversal.head != head:
        raise ConcurrentWriteError("Task map history changed during replay.")
    current = initial
    fields = {"schema", "prior_map_sha256", "candidate_map_sha256", "amendment_sha256",
              "principal_id", "issuer", "amendment", "candidate"}
    for event in traversal.events:
        if event.event_type != "task_map_amended":
            raise ValidationError("Task map history contains an unsupported event.")
        body = event.payload
        if (not isinstance(body, dict) or set(body) != fields or body.get("schema") != "task-map-amendment-v1"
                or body.get("prior_map_sha256") != current.map_sha256 or not _text(body.get("issuer"))):
            raise ValidationError("Task map history does not bind the current map.")
        amendment = _amendment_from_body(body.get("amendment"))
        if (body.get("principal_id") != amendment.proposer_id
                or body.get("amendment_sha256") != amendment.amendment_sha256):
            raise ValidationError("Task map history does not bind the recorded amendment.")
        candidate = current.propose(amendment)
        if (body.get("candidate_map_sha256") != candidate.map_sha256
                or body.get("candidate") != _task_map_body(candidate)):
            raise ValidationError("Task map history does not bind the exact successor map.")
        current = candidate
    return current, traversal.head


def replay_authenticated_task_map(initial: TaskMapRevisionV1, *, verifier, stream: str):
    """Verify each map event against its current host authority receipt.

    The host must also fence the returned head before using the result.
    """
    from .authority import AuthorityVerifier, authority_operation_sha256
    from .errors import AuthorityError
    from .history import RuntimeHistory
    from .public_planning import _target

    if not isinstance(verifier, AuthorityVerifier):
        raise AuthorityError("Task map replay needs the host authority verifier.")
    store = verifier._store
    current, head = replay_task_map(initial, store=store, stream=stream)
    if head is None:
        return current, None
    traversal = RuntimeHistory(store, stream).traverse(target_sha256=head.digest)
    transitions = store.bounded_authority_transitions(stream, max_rows=4096, max_bytes=64 * 1024 * 1024)
    by_event = {item["event_sha256"]: item for item in transitions}
    if (traversal.head != head or len(transitions) != len(traversal.events)
            or len(by_event) != len(traversal.events)):
        raise AuthorityError("Every task map event needs one exact host transition.")
    for event in traversal.events:
        if event.event_type != "task_map_amended":
            raise AuthorityError("Task map history contains an unsupported event.")
        saved = by_event.get(event.event_sha256)
        if (saved is None or saved["event_revision"] != event.revision
                or saved["idempotency_key"] != event.idempotency_key):
            raise AuthorityError("Task map history differs from its host transitions.")
        target = _target(saved["target"])
        payload = event.payload
        amendment = _amendment_from_body(payload["amendment"])
        if amendment.material or amendment.updated_tasks or amendment.new_tasks:
            raise AuthorityError("Task map changes beyond routine scope need verified review authority.")
        if (target.action != "context_task_map_amend" or target.workflow_stream != stream
                or target.target_record_ref.kind != "task"
                or target.target_record_ref.id != payload["amendment"]["task_id"]
                or target.scope != ("context:task-map:" + payload["candidate_map_sha256"],)
                or target.expected_parent_revision != event.revision - 1
                or target.expected_state_head_sha256 != event.parent_sha256
                or saved["receipt"].get("operation_sha256")
                    != authority_operation_sha256(target, event.event_type, payload)):
            raise AuthorityError("The task map transition does not bind the exact event.")
        admitted = verifier.verify(saved["receipt"], target, idempotency_key=event.idempotency_key)
        if ((admitted.principal_id, admitted.issuer) != (payload["principal_id"], payload["issuer"])
                or (saved["principal_id"], saved["issuer"]) != (admitted.principal_id, admitted.issuer)):
            raise AuthorityError("The task map transition names another host principal.")
    if store.read_head(stream) != head:
        raise ConcurrentWriteError("Task map history changed during authenticated replay.")
    return current, head


def publish_authenticated_task_map_amendment(initial, amendment, *, verifier, stream, target, receipt,
                                              idempotency_key, active_leases, precommit_check):
    """Commit a host-authorized amendment without changing the legacy publisher.

    The host must fence active task leases, the map head, and every historical
    receipt against revocation through commit. ``precommit_check`` must check
    those host-owned fences. This function is not an MCP endpoint.
    """
    from .authority import AuthorityTarget, AuthorityVerifier, authority_operation_sha256
    from .errors import AuthorityError
    from .history import RuntimeHistory
    from .identity import json_value

    if (not isinstance(verifier, AuthorityVerifier) or not isinstance(target, AuthorityTarget)
            or not isinstance(amendment, TaskMapAmendmentV1) or not _text(idempotency_key) or not _text(stream)
            or target.workflow_stream != stream
            or not isinstance(active_leases, (tuple, list)) or not callable(precommit_check)):
        raise AuthorityError("Task map publication needs exact host authority and current task fences.")
    current, head = replay_authenticated_task_map(initial, verifier=verifier, stream=stream)
    transitions = verifier._store.bounded_authority_transitions(stream, max_rows=4096, max_bytes=64 * 1024 * 1024)
    prior = next((row for row in transitions if row["idempotency_key"] == idempotency_key), None)
    if prior is not None:
        if (head is None or prior["target"] != target.to_claim()
                or prior["receipt"] != json_value(receipt) or precommit_check() is not True):
            raise AuthorityError("The task map retry differs from the current authenticated amendment.")
        traversal = RuntimeHistory(verifier._store, stream).traverse(target_sha256=prior["event_sha256"])
        event = traversal.target
        if (traversal.head != head or event.event_type != "task_map_amended"
                or event.payload.get("amendment") != _amendment_body(amendment)):
            raise AuthorityError("The task map retry differs from its saved amendment.")
        saved_candidate = initial
        for saved in traversal.events:
            saved_candidate = saved_candidate.propose(_amendment_from_body(saved.payload["amendment"]))
            if saved.event_sha256 == event.event_sha256:
                break
        if saved_candidate.map_sha256 != event.payload.get("candidate_map_sha256"):
            raise AuthorityError("The task map retry differs from its saved candidate.")
        result = verifier.commit_transition(receipt, target, idempotency_key=idempotency_key,
            event_type="task_map_amended", payload=event.payload, precommit_check=precommit_check)
        return saved_candidate, result
    if amendment.material or amendment.updated_tasks or amendment.new_tasks:
        raise AuthorityError("Task map changes beyond routine scope need verified review authority.")
    candidate = current.propose(amendment, active_leases=active_leases)
    if (target.action != "context_task_map_amend" or target.target_record_ref.kind != "task"
            or target.target_record_ref.id != amendment.task_id
            or target.scope != ("context:task-map:" + candidate.map_sha256,)
            or target.expected_parent_revision != (0 if head is None else head.revision)
            or target.expected_state_head_sha256 != (None if head is None else head.digest)):
        raise AuthorityError("Task map authority does not bind the exact current amendment.")
    principal = verifier.verify(receipt, target, idempotency_key=idempotency_key)
    if principal.principal_id != amendment.proposer_id:
        raise AuthorityError("The task map proposer differs from the host principal.")
    payload = {"schema": "task-map-amendment-v1", "prior_map_sha256": current.map_sha256,
               "candidate_map_sha256": candidate.map_sha256, "amendment_sha256": amendment.amendment_sha256,
               "principal_id": principal.principal_id, "issuer": principal.issuer,
               "amendment": _amendment_body(amendment), "candidate": _task_map_body(candidate)}
    if (not isinstance(receipt, dict) or receipt.get("operation_sha256")
            != authority_operation_sha256(target, "task_map_amended", payload)):
        raise AuthorityError("The host receipt does not bind the exact task map event.")
    result = verifier.commit_transition(receipt, target, idempotency_key=idempotency_key,
        event_type="task_map_amended", payload=payload, precommit_check=precommit_check)
    return candidate, result


def _amendment_from_body(body):
    fields = {"expected_revision", "expected_sha256", "proposer_id", "task_id", "requirement_ids",
              "criterion_ids", "reason", "necessity_evidence", "added_paths", "operation_types",
              "updated_tasks", "new_tasks", "independent_review_ref", "independent_reviewer_id",
              "security_review_ref", "data_review_ref", "amendment_sha256"}
    if not isinstance(body, dict) or set(body) != fields:
        raise ValidationError("Task map history needs the exact amendment fields.")
    try:
        values = {key: value for key, value in body.items() if key != "amendment_sha256"}
        for field in ("updated_tasks", "new_tasks"):
            if not isinstance(values[field], list):
                raise ValidationError("Task map history needs exact task entries.")
            values[field] = tuple(TaskMapTaskV1(**item) for item in values[field])
        amendment = TaskMapAmendmentV1.create(**values)
    except (TypeError, KeyError, ValueError) as exc:
        raise ValidationError("Task map history contains an invalid amendment.") from exc
    if _amendment_body(amendment) != body:
        raise ValidationError("Task map history amendment does not match its identity.")
    return amendment


def _validate_amendment_shape(value):
    if (type(value.expected_revision) is not int or value.expected_revision < 0
            or not _digest(value.expected_sha256) or not _text(value.proposer_id) or not _text(value.task_id)
            or not _text(value.reason) or not value.necessity_evidence):
        raise ValidationError("Task map amendment needs an exact parent, proposer, reason, and necessity evidence.")
    if not value.requirement_ids or not value.criterion_ids:
        raise ValidationError("Task map amendment must link existing requirements and acceptance criteria.")
    if len(set(value.requirement_ids)) != len(value.requirement_ids) or len(set(value.criterion_ids)) != len(value.criterion_ids):
        raise ValidationError("Task map amendment links must be unique.")
    if any(not _text(item) for item in (*value.requirement_ids, *value.criterion_ids,
                                        *value.necessity_evidence, *value.operation_types)):
        raise ValidationError("Task map amendment links and evidence must use non-empty identities.")
    if not value.operation_types or not set(value.operation_types).issubset(_MATERIAL_OPERATIONS | _ROUTINE_OPERATIONS):
        raise ValidationError("Task map amendment operation types must use the closed approved set.")
    if any(not _safe_relative_path(path) for path in value.added_paths):
        raise ValidationError("Task map amendment paths must be safe relative paths.")


def _validate_amendment_policy(current, amendment):
    _validate_amendment_shape(amendment)
    if amendment.material:
        if (not _text(amendment.independent_review_ref)
                or not _text(amendment.independent_reviewer_id)
                or amendment.independent_reviewer_id == amendment.proposer_id):
            raise ValidationError("Material task map changes require an independent review.")
        if "permission_change" in amendment.operation_types and not _text(amendment.security_review_ref):
            raise ValidationError("Permission changes require an independent security review.")
        if "persistent_schema" in amendment.operation_types and not _text(amendment.data_review_ref):
            raise ValidationError("Persistent schema changes require an independent data review.")
    if (not set(amendment.requirement_ids).issubset(current.required_requirement_ids)
            or not set(amendment.criterion_ids).issubset(current.required_criterion_ids)):
        raise ValidationError("Task map amendment must link existing required obligations.")
    if not amendment.added_paths:
        return
    if not set(amendment.operation_types).issubset(_ROUTINE_OPERATIONS | _MATERIAL_OPERATIONS):
        raise ValidationError("Task map amendment operation type is not permitted.")
    for path in amendment.added_paths:
        if not any(path == root or path.startswith(root.rstrip("/") + "/")
                   for root in current.implementation_area_paths):
            raise ValidationError("Task map amendment path is outside the declared implementation area.")


def _validate_task_graph(tasks, required_requirements, required_criteria):
    by_id = {task.task_id: task for task in tasks}
    if any(dependency not in by_id for task in tasks for dependency in task.depends_on):
        raise ValidationError("Task map contains a dependency on an unknown task.")
    visiting, visited = set(), set()

    def visit(task_id):
        if task_id in visiting:
            raise ValidationError("Task map dependency graph contains a cycle.")
        if task_id in visited:
            return
        visiting.add(task_id)
        for dependency in by_id[task_id].depends_on:
            visit(dependency)
        visiting.remove(task_id)
        visited.add(task_id)

    for task_id in sorted(by_id):
        visit(task_id)
    requirements = [item for task in tasks for item in task.requirement_ids]
    criteria = [item for task in tasks for item in task.criterion_ids]
    if set(requirements) != set(required_requirements) or len(requirements) != len(set(requirements)):
        raise ValidationError("Task map must preserve complete requirement ownership coverage.")
    if set(criteria) != set(required_criteria) or len(criteria) != len(set(criteria)):
        raise ValidationError("Task map cannot remove acceptance coverage.")


def _make_task_map(revision, source_sha, parent_sha, paths, requirements, criteria, tasks, retired):
    tasks = tuple(sorted(tasks, key=lambda item: item.task_id))
    paths, requirements, criteria, retired = (tuple(sorted(set(values))) for values in
                                               (paths, requirements, criteria, retired))
    digest = _task_map_digest(revision, source_sha, parent_sha, paths, requirements, criteria, tasks, retired)
    return TaskMapRevisionV1(revision, source_sha, parent_sha, digest, paths,
                             requirements, criteria, tasks, retired)


def _task_map_digest(revision, source_sha, parent_sha, paths, requirements, criteria, tasks, retired):
    return context_identity_sha256("review_content", {
        "revision": revision, "source_plan_sha256": source_sha, "parent_sha256": parent_sha,
        "implementation_area_paths": list(paths), "required_requirement_ids": list(requirements),
        "required_criterion_ids": list(criteria), "tasks": [task.to_mapping() for task in tasks],
        "retired_task_ids": list(retired),
    })


def _task_map_body(value):
    return {
        "revision": value.revision, "source_plan_sha256": value.source_plan_sha256,
        "parent_sha256": value.parent_sha256, "map_sha256": value.map_sha256,
        "implementation_area_paths": list(value.implementation_area_paths),
        "required_requirement_ids": list(value.required_requirement_ids),
        "required_criterion_ids": list(value.required_criterion_ids),
        "tasks": [task.to_mapping() for task in value.tasks],
        "retired_task_ids": list(value.retired_task_ids),
    }


def _amendment_body(value):
    return {
        "expected_revision": value.expected_revision, "expected_sha256": value.expected_sha256,
        "proposer_id": value.proposer_id, "task_id": value.task_id,
        "requirement_ids": list(value.requirement_ids), "criterion_ids": list(value.criterion_ids),
        "reason": value.reason, "necessity_evidence": list(value.necessity_evidence),
        "added_paths": list(value.added_paths), "operation_types": list(value.operation_types),
        "updated_tasks": [item.to_mapping() for item in value.updated_tasks],
        "new_tasks": [item.to_mapping() for item in value.new_tasks],
        "independent_review_ref": value.independent_review_ref,
        "independent_reviewer_id": value.independent_reviewer_id,
        "security_review_ref": value.security_review_ref,
        "data_review_ref": value.data_review_ref,
        "amendment_sha256": value.amendment_sha256,
    }


def _ids(value):
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if isinstance(value, (tuple, list)):
        result = []
        for item in value:
            identifier = item.get("id") if isinstance(item, Mapping) else item
            if isinstance(identifier, str) and identifier.strip():
                result.append(identifier)
        return tuple(result)
    return ()


def _paths(value):
    return _literal_strings(value)


def _literal_strings(value):
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if isinstance(value, (tuple, list)):
        return tuple(item for item in value if isinstance(item, str) and item.strip())
    return ()


def _safe_relative_path(value):
    return (isinstance(value, str) and bool(value) and not value.startswith("/")
            and "\\" not in value and "\x00" not in value
            and all(component not in {"", ".", ".."} for component in value.split("/")))


def _path_conflicts(first, second):
    return first == second or first.startswith(second.rstrip("/") + "/") or second.startswith(first.rstrip("/") + "/")


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _digest(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)
