"""Authenticated task state for context-profile runs.

This module owns context-profile task events. It does not call the legacy task
workflow and it does not provide a worker, reviewer, or host admission adapter.
"""

from __future__ import annotations

import re
from contextlib import contextmanager

from .authority import authority_operation_sha256
from .errors import AuthorityError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes
from .public_frozen import read_published_envelope
from .public_planning import _closed, _target
from .history import RuntimeHistory


_ID = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")


def _context_store(runtime):
    if getattr(runtime, "context_authority_provider", None) is None:
        raise AuthorityError("Context task state needs a trusted host authority provider.")
    runtime._context_planning_store()
    verifier = runtime._context_authority_verifier
    if verifier is None:
        raise AuthorityError("Context task state needs a composed host authority verifier.")
    return verifier


def _run_history(runtime, run_id):
    stream = "context-run:" + run_id
    remote = getattr(runtime, "context_host_event_ipc", None)
    if remote is not None:
        events, head = remote.history(run_id)
        if not events or events[0].event_type != "runtime_initialized":
            raise ValidationError("The context run has no verified genesis event.")
        return stream, list(events), head
    verifier = _context_store(runtime)
    history = RuntimeHistory(verifier._store, stream)
    traversal = history.traverse(max_records=4096, max_pages=256, max_bytes=64 * 1024 * 1024)
    events, head = list(traversal.events), traversal.head
    if not events or events[0].event_type != "runtime_initialized" or head is None:
        raise ValidationError("The context run has no verified genesis event.")
    transitions = verifier._store.bounded_authority_transitions(
        stream, max_rows=4096, max_bytes=64 * 1024 * 1024,
    )
    by_event = {row["event_sha256"]: row for row in transitions}
    if len(by_event) != len(events):
        raise AuthorityError("Every context-run history event needs one authenticated host transition.")
    for event in events:
        transition = by_event.get(event.event_sha256)
        if (transition is None or transition["event_revision"] != event.revision
                or transition["stream"] != stream):
            raise AuthorityError("Context-run history differs from its authenticated transitions.")
        target = _target(transition["target"])
        receipt = transition["receipt"]
        if (target.workflow_stream != stream
                or receipt.get("operation_sha256")
                != authority_operation_sha256(target, event.event_type, event.payload)):
            raise AuthorityError("A context-run event does not match its signed authority transition.")
        verifier.verify(receipt, target, idempotency_key=transition["idempotency_key"])
    return stream, events, head


def task_state(runtime, request):
    request = json_value(request)
    _closed(request, {"run_id", "task_id", "target", "operation_id", "receipt"})
    _require_id(request["run_id"], "run ID")
    _require_id(request["task_id"], "task ID")
    stream, events, head = _run_history(runtime, request["run_id"])
    rows = [event for event in events if event.payload.get("task_id") == request["task_id"]
            and event.event_type in {"context_task_claimed", "context_task_submitted", "context_task_accepted"}]
    state = {"run_id": request["run_id"], "task_id": request["task_id"],
             "event_revision": head.revision, "event_head_sha256": head.digest,
             "task_events": [{"type": e.event_type, "revision": e.revision,
                              "event_sha256": e.event_sha256, "payload": e.payload} for e in rows]}
    digest = sha256_bytes(canonical_json(state))
    target = _target(request["target"])
    if (target.action != "context_task_state_read" or target.workflow_stream != stream
            or target.scope not in {("context:task-state:" + request["task_id"] + ":" + digest,),
                                    ("context:run-task:" + request["run_id"] + ":" + request["task_id"] + ":state",)}
            or target.expected_parent_revision != head.revision
            or target.expected_state_head_sha256 != head.digest):
        raise AuthorityError("The host receipt does not bind the exact current task state.")
    receipt = request["receipt"]
    if (not isinstance(receipt, dict) or receipt.get("operation_sha256")
            != authority_operation_sha256(target, "context_task_state_read", state)):
        raise AuthorityError("The host receipt does not bind the exact task state request.")
    _context_store(runtime).verify(receipt, target, idempotency_key=request["operation_id"])
    return state


def claim(runtime, request):
    request = json_value(request)
    _closed(request, {"run_id", "task_id", "agent_assignment_id", "envelope_read", "target", "operation_id", "receipt"})
    for field in ("run_id", "task_id", "agent_assignment_id", "operation_id"):
        _require_id(request[field], field.replace("_", " "))
    stream, events, head = _run_history(runtime, request["run_id"])
    replay = _replay_by_operation(runtime, request, events, stream,
                                  "context_task_claimed", "context_task_claim")
    if replay is not None:
        return _claim_response(request, replay)
    genesis = events[0].payload
    envelope = read_published_envelope(runtime, request["envelope_read"])
    identity = envelope["identity"]
    if (genesis.get("run_id") != request["run_id"]
            or genesis.get("approved_bundle_sha256") != identity.get("review_content_sha256")
            or genesis.get("frozen_bundle_sha256") != identity.get("derived_envelope_sha256")):
        raise AuthorityError("The task claim does not match the run's frozen plan.")
    plan = runtime._context_planning_snapshot(identity["stream"])
    revision_sha256 = identity["freeze_event_sha256"]
    if plan.review_content_sha256 != identity["review_content_sha256"]:
        raise AuthorityError("The current frozen plan differs from the run's exact plan.")
    from .context import _referenced_ids, build_task_briefing
    packet = build_task_briefing(plan, request["task_id"], revision_sha256=revision_sha256)
    if not packet.required_complete or packet.coverage_gaps:
        raise AuthorityError("The task packet is incomplete and cannot be claimed.")
    required_refs = tuple(ref for ref in packet.record_refs if ref.id in set(packet.required_record_ids))
    required_source_refs = tuple(ref for ref in required_refs if ref.kind == "source")
    required_source_ids = {ref.id for ref in required_source_refs}
    for ref in required_refs:
        record = next((item for item in plan.records if item.id == ref.id), None)
        if record is None or record.reference() != ref:
            raise AuthorityError("A required task record differs from the frozen plan.")
        required_source_ids.update(_referenced_ids(record.body.get("source_refs", ())))
    if not required_source_ids.issubset({ref.id for ref in packet.record_refs if ref.kind == "source"}):
        raise AuthorityError("A required task source is absent from the exact task packet.")
    required_source_refs = tuple(ref for ref in packet.record_refs
                                 if ref.kind == "source" and ref.id in required_source_ids)
    host = getattr(runtime, "context_task_lifecycle_host", None)
    admit = getattr(host, "admit_task_claim", None)
    if not callable(admit):
        raise AuthorityError("Task claim needs a trusted host lease for task map, budget, scope, dependencies, and assignment.")
    lease = admit(run_id=request["run_id"], task_id=request["task_id"],
                  agent_assignment_id=request["agent_assignment_id"], plan=plan,
                  packet=packet, run_head=head, genesis=genesis,
                  required_source_refs=required_source_refs, operation_id=request["operation_id"])
    with _entered_lease(lease):
        bindings = _claim_bindings(lease, request, packet, revision_sha256, required_source_refs)
        prior = [event for event in events if event.payload.get("task_id") == request["task_id"]
                 and event.event_type in {"context_task_claimed", "context_task_submitted", "context_task_accepted"}]
        task_record = next(record for record in plan.records if record.id == request["task_id"])
        payload = {"schema": "context-task-claim-v1", "run_id": request["run_id"],
                   "task_id": request["task_id"], "agent_assignment_id": request["agent_assignment_id"],
                   "plan_stream": identity["stream"], "plan_revision_sha256": revision_sha256,
                   "review_content_sha256": identity["review_content_sha256"],
                   "frozen_bundle_sha256": identity["derived_envelope_sha256"],
                   "graph_binding_sha256": plan.foundation.strict_graph_sha256,
                   "task_packet_sha256": packet.packet_sha256,
                   "record_refs": [ref.to_mapping() for ref in packet.record_refs],
                   "required_record_ids": list(packet.required_record_ids),
                   "required_source_refs": [ref.to_mapping() for ref in required_source_refs],
                   "admission": bindings}
        target = _target(request["target"])
        scope = "context:task-claim:" + sha256_bytes(canonical_json(payload))
        if prior:
            raise AuthorityError("The task is already claimed or has a terminal lifecycle event.")
        if (target.action != "context_task_claim" or target.workflow_stream != stream
                or target.target_record_ref != task_record.reference()
                or target.graph_binding_sha256 != plan.foundation.strict_graph_sha256
                or target.scope not in {(scope,),
                    ("context:run-task:" + request["run_id"] + ":" + request["task_id"] + ":claim",)}
                or target.source_record_refs != required_source_refs
                or target.expected_parent_revision != head.revision
                or target.expected_state_head_sha256 != head.digest):
            raise AuthorityError("The host receipt does not bind the exact task claim and current run head.")
        if (not isinstance(request["receipt"], dict) or request["receipt"].get("operation_sha256")
                != authority_operation_sha256(target, "context_task_claimed", payload)):
            raise AuthorityError("The host receipt does not bind the exact task claim.")
        result = _event_committer(runtime).commit_transition(
            request["receipt"], target, idempotency_key=request["operation_id"],
            event_type="context_task_claimed", payload=payload,
            precommit_check=lambda: lease.current() is True and _live_run_head(runtime, stream) == head)
        _finish_lease_successor(lease, result)
        if lease.current() is not True:
            raise AuthorityError("The task claim lease changed before commit completed.")
    return _claim_response(request, result)


def _claim_response(request, result):
    return {"run_id": request["run_id"], "task_id": request["task_id"],
            "event_sha256": result.event.event_sha256, "event_revision": result.event.revision,
            "replayed": result.replayed, "dispatch_ready": not result.replayed,
            "blockers": ["fresh_dispatch_admission_required"] if result.replayed else []}


def submit(runtime, request):
    request = json_value(request)
    _closed(request, {"run_id", "task_id", "candidate_sha256", "operation_id", "target", "receipt"})
    _validate_task_request(request, ("run_id", "task_id", "operation_id"))
    _require_sha(request["candidate_sha256"], "candidate SHA-256")
    stream, events, head = _run_history(runtime, request["run_id"])
    replay = _replay_by_operation(runtime, request, events, stream,
                                  "context_task_submitted", "context_task_submit")
    if replay is not None:
        return {"run_id": request["run_id"], "task_id": request["task_id"],
                "event_sha256": replay.event.event_sha256, "event_revision": replay.event.revision,
                "replayed": True, "status": "submitted"}
    prior = _task_events(events, request["task_id"])
    if not prior or prior[-1].event_type != "context_task_claimed":
        raise AuthorityError("Task submission needs one current authenticated claim.")
    claim_event = prior[-1]
    host = getattr(runtime, "context_task_lifecycle_host", None)
    admit = getattr(host, "admit_task_submission", None)
    if not callable(admit):
        raise AuthorityError("Task submission needs a trusted host candidate, current check, and TDD evidence lease.")
    lease = admit(run_id=request["run_id"], task_id=request["task_id"],
                  candidate_sha256=request["candidate_sha256"], claim_event=claim_event,
                  run_head=head)
    with _entered_lease(lease):
        bindings = _submission_bindings(lease, request, claim_event)
        payload = {"schema": "context-task-submission-v1", **bindings}
        target = _target(request["target"])
        _validate_transition_target(target, stream, head, "context_task_submit",
                                    "context_task_submitted", payload, request["receipt"],
                                    claim_event.payload)
        result = _commit_under_lease(runtime, lease, request, target, stream, head,
                                     "context_task_submitted", payload)
    return {"run_id": request["run_id"], "task_id": request["task_id"],
            "event_sha256": result.event.event_sha256, "event_revision": result.event.revision,
            "replayed": result.replayed, "status": "submitted"}


def accept(runtime, request):
    request = json_value(request)
    _closed(request, {"run_id", "task_id", "candidate_sha256", "operation_id", "target", "receipt"})
    _validate_task_request(request, ("run_id", "task_id", "operation_id"))
    _require_sha(request["candidate_sha256"], "candidate SHA-256")
    stream, events, head = _run_history(runtime, request["run_id"])
    replay = _replay_by_operation(runtime, request, events, stream,
                                  "context_task_accepted", "context_task_accept")
    if replay is not None:
        return {"run_id": request["run_id"], "task_id": request["task_id"],
                "event_sha256": replay.event.event_sha256, "event_revision": replay.event.revision,
                "replayed": True, "status": "accepted"}
    prior = _task_events(events, request["task_id"])
    if not prior or prior[-1].event_type != "context_task_submitted":
        raise AuthorityError("Task acceptance needs one current authenticated submission.")
    submission_event = prior[-1]
    if submission_event.payload.get("candidate_sha256") != request["candidate_sha256"]:
        raise AuthorityError("Task acceptance candidate differs from the authenticated submission.")
    host = getattr(runtime, "context_task_lifecycle_host", None)
    admit = getattr(host, "admit_task_acceptance", None)
    if not callable(admit):
        raise AuthorityError("Task acceptance needs current host check evidence and a verified five-review panel.")
    lease = admit(run_id=request["run_id"], task_id=request["task_id"],
                  candidate_sha256=request["candidate_sha256"],
                  submission_event=submission_event, run_head=head)
    with _entered_lease(lease):
        bindings = _acceptance_bindings(lease, request, submission_event)
        payload = {"schema": "context-task-acceptance-v1", **bindings}
        target = _target(request["target"])
        claim_event = next((event for event in prior if event.event_type == "context_task_claimed"), None)
        if claim_event is None:
            raise AuthorityError("Task acceptance needs the original authenticated claim.")
        _validate_transition_target(target, stream, head, "context_task_accept",
                                    "context_task_accepted", payload, request["receipt"],
                                    claim_event.payload)
        result = _commit_under_lease(runtime, lease, request, target, stream, head,
                                     "context_task_accepted", payload)
    return {"run_id": request["run_id"], "task_id": request["task_id"],
            "event_sha256": result.event.event_sha256, "event_revision": result.event.revision,
            "replayed": result.replayed, "status": "accepted"}


def _validate_task_request(request, fields):
    for field in fields:
        _require_id(request[field], field.replace("_", " "))


def _task_events(events, task_id):
    return [event for event in events if event.payload.get("task_id") == task_id
            and event.event_type in {"context_task_claimed", "context_task_submitted", "context_task_accepted"}]


def _replay_by_operation(runtime, request, events, stream, event_type, action):
    event = next((item for item in events if item.event_type == event_type
                  and item.idempotency_key == request["operation_id"]), None)
    if event is None:
        return None
    if (event.payload.get("run_id") != request["run_id"]
            or event.payload.get("task_id") != request["task_id"]
            or ("candidate_sha256" in request
                and event.payload.get("candidate_sha256") != request["candidate_sha256"])
            or ("agent_assignment_id" in request
                and event.payload.get("agent_assignment_id") != request["agent_assignment_id"])):
        raise AuthorityError("The lifecycle idempotency key was reused for another candidate.")
    remote = getattr(runtime, "context_host_event_ipc", None)
    if remote is not None:
        return remote.replay_transition(
            request["receipt"], _target(request["target"]),
            idempotency_key=request["operation_id"], event_type=event_type, event=event,
        )
    verifier = _context_store(runtime)
    matches = verifier._store.bounded_authority_transitions(
        stream, max_rows=4096, max_bytes=64 * 1024 * 1024,
    )
    matches = [row for row in matches if row["event_sha256"] == event.event_sha256]
    if len(matches) != 1:
        raise AuthorityError("The lifecycle replay needs one exact retained host transition.")
    saved = _target(matches[0]["target"])
    requested = _target(request["target"])
    receipt = request["receipt"]
    if (saved != requested or saved.action != action
            or saved.expected_parent_revision != event.revision - 1
            or saved.expected_state_head_sha256 != event.parent_sha256
            or not isinstance(receipt, dict) or receipt.get("operation_sha256")
            != authority_operation_sha256(saved, event_type, event.payload)):
        raise AuthorityError("The lifecycle retry differs from its retained signed transition.")
    return verifier.commit_transition(request["receipt"], saved,
                                      idempotency_key=request["operation_id"],
                                      event_type=event_type, payload=event.payload)


def _validate_transition_target(target, stream, head, action, event_type, payload, receipt, claim_payload):
    task_ref = next((item for item in claim_payload["record_refs"]
                     if item.get("id") == claim_payload["task_id"]), None)
    if (target.action != action or target.workflow_stream != stream
            or task_ref is None or target.target_record_ref.to_mapping() != task_ref
            or [item.to_mapping() for item in target.source_record_refs]
               != claim_payload["required_source_refs"]
            or target.graph_binding_sha256 != claim_payload["graph_binding_sha256"]
            or target.expected_parent_revision != head.revision
            or target.expected_state_head_sha256 != head.digest
            or target.scope not in {
                ("context:task-" + event_type.removeprefix("context_task_") + ":"
                 + sha256_bytes(canonical_json(payload)),),
                ("context:run-task:" + payload["run_id"] + ":" + payload["task_id"] + ":"
                 + event_type.removeprefix("context_task_"),),
            }):
        raise AuthorityError("The host receipt does not bind the exact lifecycle event and current run head.")
    if (not isinstance(receipt, dict) or receipt.get("operation_sha256")
            != authority_operation_sha256(target, event_type, payload)):
        raise AuthorityError("The host receipt does not bind the exact lifecycle event.")


def _commit_under_lease(runtime, lease, request, target, stream, head, event_type, payload):
    if lease.current() is not True:
        raise AuthorityError("The host evidence lease is no longer current.")
    result = _event_committer(runtime).commit_transition(
        request["receipt"], target, idempotency_key=request["operation_id"],
        event_type=event_type, payload=payload,
        precommit_check=lambda: lease.current() is True and _live_run_head(runtime, stream) == head)
    _finish_lease_successor(lease, result)
    if lease.current() is not True:
        raise AuthorityError("The host evidence lease changed before commit completed.")
    return result


def _finish_lease_successor(lease, result):
    """Let a host lease verify its exact committed successor before the final check."""
    finish = getattr(lease, "finish_successor", None)
    if callable(finish) and not result.replayed:
        finish(result.event)


def _event_committer(runtime):
    return getattr(runtime, "context_host_event_ipc", None) or _context_store(runtime)


@contextmanager
def _entered_lease(lease):
    if (not callable(getattr(lease, "__enter__", None))
            or not callable(getattr(lease, "__exit__", None))):
        raise AuthorityError("The host evidence provider must return a through-commit context lease.")
    with lease:
        if (getattr(lease, "guarantee", None) != "through_commit"
                or not callable(getattr(lease, "current", None)) or lease.current() is not True):
            raise AuthorityError("The host evidence lease is not current through commit.")
        yield


def _submission_bindings(lease, request, claim_event):
    value = _lease_mapping(lease, "context-task-submission-evidence-v1")
    required = {"schema", "run_id", "task_id", "attempt_id", "agent_assignment_id",
                "plan_revision_sha256", "task_packet_sha256", "task_map_sha256",
                "budget_sha256", "task_scope_sha256", "dependency_state_sha256",
                "claim_event_sha256", "candidate_sha256", "source_snapshot_sha256",
                "required_check_ids", "checks", "tdd_evidence"}
    if set(value) != required:
        raise AuthorityError("The host submission lease lacks exact candidate, check, or TDD evidence.")
    claim = claim_event.payload
    for key, expected in {
        "schema": "context-task-submission-evidence-v1",
        "run_id": request["run_id"], "task_id": request["task_id"],
        "candidate_sha256": request["candidate_sha256"],
        "agent_assignment_id": claim["agent_assignment_id"],
        "plan_revision_sha256": claim["plan_revision_sha256"],
        "task_packet_sha256": claim["task_packet_sha256"],
        "claim_event_sha256": claim_event.event_sha256,
    }.items():
        if value[key] != expected:
            raise AuthorityError("The host submission lease differs from the exact task claim or candidate.")
    for key in ("attempt_id",):
        _require_id(value[key], key.replace("_", " "))
    for key in ("task_map_sha256", "budget_sha256", "task_scope_sha256",
                "dependency_state_sha256", "source_snapshot_sha256"):
        _require_sha(value[key], key)
    _require_sha(value["candidate_sha256"], "candidate SHA-256")
    check_ids = value["required_check_ids"]
    checks = value["checks"]
    if (not isinstance(check_ids, list) or not check_ids or len(check_ids) != len(set(check_ids))
            or not isinstance(checks, list) or len(checks) != len(check_ids)):
        raise AuthorityError("The host submission lease needs exactly the task's required current checks.")
    if check_ids != claim["admission"]["required_check_ids"]:
        raise AuthorityError("The submission check set differs from the exact task map claim.")
    checked = set()
    for check in checks:
        if (not isinstance(check, dict) or set(check) != {"check_id", "status", "candidate_sha256",
                "source_snapshot_sha256", "check_configuration_sha256", "result_sha256"}
                or check["status"] != "passed" or check["candidate_sha256"] != value["candidate_sha256"]
                or check["source_snapshot_sha256"] != value["source_snapshot_sha256"]):
            raise AuthorityError("A required check is missing, stale, or failed.")
        _require_sha(check["check_configuration_sha256"], "check configuration SHA-256")
        _require_sha(check["result_sha256"], "check result SHA-256")
        if check["check_id"] not in check_ids or check["check_id"] in checked:
            raise AuthorityError("The current check set contains an unknown or duplicate check.")
        checked.add(check["check_id"])
    _validate_tdd_evidence(value["tdd_evidence"], value["candidate_sha256"],
                           claim["agent_assignment_id"])
    if value["task_map_sha256"] != claim["admission"]["task_map_sha256"]:
        raise AuthorityError("The task map changed after claim.")
    for key in ("budget_sha256", "task_scope_sha256", "dependency_state_sha256"):
        if value[key] != claim["admission"][key]:
            raise AuthorityError("Task admission bindings changed after claim.")
    result = dict(value)
    result["check_evidence_sha256"] = sha256_bytes(canonical_json({
        "candidate_sha256": value["candidate_sha256"],
        "source_snapshot_sha256": value["source_snapshot_sha256"],
        "required_check_ids": value["required_check_ids"], "checks": value["checks"],
        "tdd_evidence": value["tdd_evidence"],
    }))
    return result


def _validate_tdd_evidence(value, candidate_sha256, candidate_author_id):
    if not isinstance(value, dict) or value.get("candidate_sha256") != candidate_sha256:
        raise AuthorityError("TDD evidence must bind the exact candidate.")
    if value.get("mode") == "cycle":
        expected = {"schema", "mode", "candidate_sha256", "test_sha256", "red_result_sha256",
                    "red_confirmation_sha256", "green_result_sha256"}
        if set(value) != expected or value.get("schema") != "context-task-tdd-cycle-v1":
            raise AuthorityError("A TDD cycle must retain exact test, red, confirmation, and green evidence.")
        for key in expected - {"schema", "mode"}:
            _require_sha(value[key], key)
    elif value.get("mode") == "exception":
        expected = {"schema", "mode", "candidate_sha256", "exception_sha256",
                    "reviewer_id", "reviewer_assignment_id", "reviewer_provenance_sha256",
                    "approval_sha256", "reason_sha256", "reviewer_authenticated", "independent"}
        if set(value) != expected or value.get("schema") != "context-task-tdd-exception-v1":
            raise AuthorityError("A TDD exception needs exact independent review and reason evidence.")
        for key in ("exception_sha256", "reviewer_provenance_sha256", "approval_sha256", "reason_sha256"):
            _require_sha(value[key], key)
        _require_id(value["reviewer_id"], "TDD exception reviewer")
        _require_id(value["reviewer_assignment_id"], "TDD exception reviewer assignment")
        if value["reviewer_assignment_id"] == candidate_author_id:
            raise AuthorityError("A candidate assignment cannot approve its own TDD exception.")
        if value["reviewer_authenticated"] is not True or value["independent"] is not True:
            raise AuthorityError("A TDD exception needs an authenticated independent reviewer.")
    else:
        raise AuthorityError("Submission needs a valid TDD cycle or approved exception.")


def _acceptance_bindings(lease, request, submission_event):
    value = _lease_mapping(lease, "context-task-acceptance-evidence-v1")
    required = {"schema", "run_id", "task_id", "candidate_sha256", "submission_event_sha256",
                "check_evidence_sha256", "review_content_sha256", "review_candidate_sha256",
                "task_map_sha256", "budget_sha256", "task_scope_sha256",
                "dependency_state_sha256", "source_snapshot_sha256", "required_check_ids",
                "task_state",
                "checkpoint", "reviewer_attestations", "findings_resolved", "resolved_finding_ids",
                "finding_resolution_sha256", "unresolved_material_findings"}
    if set(value) != required:
        raise AuthorityError("The host acceptance lease lacks exact current checks or five-review evidence.")
    if (value["schema"] != "context-task-acceptance-evidence-v1"
            or value["run_id"] != request["run_id"] or value["task_id"] != request["task_id"]
            or value["candidate_sha256"] != request["candidate_sha256"]
            or value["submission_event_sha256"] != submission_event.event_sha256
            or value["check_evidence_sha256"] != submission_event.payload.get("check_evidence_sha256")
            or value["review_candidate_sha256"] != request["candidate_sha256"]
            or value["task_state"] != "submitted"
            or any(value[key] != submission_event.payload.get(key) for key in (
                "task_map_sha256", "budget_sha256", "task_scope_sha256",
                "dependency_state_sha256", "source_snapshot_sha256", "required_check_ids"))
            or value["findings_resolved"] is not True or value["unresolved_material_findings"] != []):
        raise AuthorityError("The host acceptance evidence is stale or has unresolved material findings.")
    for key in ("candidate_sha256", "submission_event_sha256", "check_evidence_sha256",
                "review_content_sha256", "review_candidate_sha256", "finding_resolution_sha256",
                "task_map_sha256", "budget_sha256", "task_scope_sha256",
                "dependency_state_sha256", "source_snapshot_sha256"):
        _require_sha(value[key], key)
    checkpoint, attestations = value["checkpoint"], value["reviewer_attestations"]
    if not isinstance(checkpoint, dict) or not isinstance(attestations, list):
        raise AuthorityError("Acceptance needs one typed review checkpoint and five reviewer attestations.")
    checkpoint_value = _review_checkpoint(checkpoint, value["review_content_sha256"])
    if checkpoint_value.candidate_author != submission_event.payload["agent_assignment_id"]:
        raise AuthorityError("The review checkpoint candidate author differs from the submitted task owner.")
    _validate_reviewer_attestations(checkpoint_value, attestations, request["candidate_sha256"])
    finding_ids = {item.finding_id for item in checkpoint_value.findings}
    resolved_ids = value["resolved_finding_ids"]
    if (not isinstance(resolved_ids, list) or len(resolved_ids) != len(set(resolved_ids))
            or set(resolved_ids) != finding_ids):
        raise AuthorityError("The host must resolve every checkpoint finding before acceptance.")
    report_set = checkpoint_value.report_set_sha256
    return {"run_id": value["run_id"], "task_id": value["task_id"],
            "candidate_sha256": value["candidate_sha256"],
            "submission_event_sha256": value["submission_event_sha256"],
            "check_evidence_sha256": value["check_evidence_sha256"],
            "task_map_sha256": value["task_map_sha256"], "budget_sha256": value["budget_sha256"],
            "task_scope_sha256": value["task_scope_sha256"],
            "dependency_state_sha256": value["dependency_state_sha256"],
            "source_snapshot_sha256": value["source_snapshot_sha256"],
            "review_content_sha256": value["review_content_sha256"],
            "review_checkpoint_sha256": report_set,
            "reviewer_attestations": attestations,
            "findings_resolved": True, "resolved_finding_ids": resolved_ids,
            "finding_resolution_sha256": value["finding_resolution_sha256"],
            "unresolved_material_findings": []}


def _review_checkpoint(value, expected_content_sha256):
    from .reviews import PlanningFinding, ReviewAssignment, ReviewCheckpoint, ReviewReport
    try:
        assignments = tuple(ReviewAssignment(**item) for item in value["assignments"])
        reports = []
        for item in value["reports"]:
            findings = tuple(PlanningFinding(**finding) for finding in item.get("findings", ()))
            reports.append(ReviewReport(**{**item, "findings": findings}))
        reports = tuple(reports)
        checkpoint = ReviewCheckpoint(
            value["checkpoint_id"], value["kind"], value["revision"],
            value["review_content_sha256"], value["candidate_author"], assignments, reports,
        )
    except (KeyError, TypeError, ValueError, ValidationError) as exc:
        raise AuthorityError("The host review checkpoint is invalid.") from exc
    if (checkpoint.kind != "task_candidate" or not checkpoint.complete
            or checkpoint.review_content_sha256 != expected_content_sha256):
        raise AuthorityError("The five-role checkpoint is incomplete or has a stale candidate identity.")
    return checkpoint


def _validate_reviewer_attestations(checkpoint, attestations, candidate_sha256):
    expected = {item.assignment_id: item for item in checkpoint.assignments}
    reports = {item.assignment_id: item for item in checkpoint.reports}
    if len(attestations) != 5:
        raise AuthorityError("Acceptance needs five independent reviewer attestations.")
    seen = set()
    for item in attestations:
        fields = {"role", "reviewer_id", "assignment_id", "report_sha256", "candidate_sha256",
                  "provenance_sha256", "authenticated", "independent", "fresh_context"}
        if not isinstance(item, dict) or set(item) != fields:
            raise AuthorityError("A reviewer attestation is incomplete.")
        assignment = expected.get(item["assignment_id"])
        report = reports.get(item["assignment_id"])
        if (assignment is None or report is None
                or (item["role"], item["reviewer_id"]) != (assignment.role, assignment.reviewer_id)
                or item["report_sha256"] != report.report_sha256
                or item["candidate_sha256"] != candidate_sha256
                or any(item[key] is not True for key in ("authenticated", "independent", "fresh_context"))):
            raise AuthorityError("Reviewer identity or report provenance does not match the checkpoint.")
        _require_sha(item["provenance_sha256"], "reviewer provenance SHA-256")
        if item["assignment_id"] in seen:
            raise AuthorityError("A reviewer assignment cannot be counted twice.")
        seen.add(item["assignment_id"])


def _lease_mapping(lease, schema):
    value = getattr(lease, "bindings", None)
    if not isinstance(value, dict) or value.get("schema") != schema:
        raise AuthorityError("The host evidence lease does not contain the required typed bindings.")
    return value


def _require_sha(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise AuthorityError("A valid " + label + " is required.")


def _live_run_head(runtime, stream):
    remote = getattr(runtime, "context_host_event_ipc", None)
    if remote is not None:
        run_id = stream.removeprefix("context-run:")
        _events, head = remote.history(run_id)
        return head
    return _context_store(runtime)._store.read_head(stream)


def _claim_bindings(lease, request, packet, plan_revision_sha256, required_source_refs):
    if (getattr(lease, "guarantee", None) != "through_commit"
            or not callable(getattr(lease, "current", None))):
        raise AuthorityError("The host task claim lease is incomplete.")
    value = getattr(lease, "bindings", None)
    required = {
        "schema", "run_id", "task_id", "agent_assignment_id", "plan_revision_sha256",
        "task_packet_sha256", "task_map_sha256", "budget_sha256", "task_scope_sha256",
        "dependency_state_sha256", "task_state", "dependencies_satisfied",
        "budget_admitted", "scope_admitted", "assignment_admitted",
        "required_sources_delivered", "required_source_refs", "dispatch_admitted",
        "dispatch_admission_sha256", "required_check_ids",
    }
    if not isinstance(value, dict) or set(value) != required:
        raise AuthorityError("The host task claim lease lacks exact task map, budget, scope, dependency, or source evidence.")
    if (value["schema"] != "context-task-claim-admission-v1"
            or value["run_id"] != request["run_id"]
            or value["task_id"] != request["task_id"]
            or value["agent_assignment_id"] != request["agent_assignment_id"]
            or value["plan_revision_sha256"] != plan_revision_sha256
            or value["task_packet_sha256"] != packet.packet_sha256
            or value["task_state"] != "pending"
            or any(value[name] is not True for name in (
                "dependencies_satisfied", "budget_admitted", "scope_admitted",
                "assignment_admitted", "required_sources_delivered", "dispatch_admitted"))
            or value["required_source_refs"] != [ref.to_mapping() for ref in required_source_refs]):
        raise AuthorityError("The host task claim lease does not admit this exact task state.")
    for name in ("task_map_sha256", "budget_sha256", "task_scope_sha256", "dependency_state_sha256"):
        if not isinstance(value[name], str) or not re.fullmatch(r"[0-9a-f]{64}", value[name]):
            raise AuthorityError("The host task claim lease contains an invalid evidence identity.")
    _require_sha(value["dispatch_admission_sha256"], "dispatch admission SHA-256")
    if (not isinstance(value["required_check_ids"], list) or not value["required_check_ids"]
            or len(value["required_check_ids"]) != len(set(value["required_check_ids"]))
            or any(not isinstance(item, str) or not item.strip() for item in value["required_check_ids"])):
        raise AuthorityError("The task map must bind a non-empty exact set of required checks.")
    _require_sha(value["dispatch_admission_sha256"], "dispatch admission SHA-256")
    return dict(value)


def _require_id(value, label):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValidationError("A valid " + label + " is required.")
