"""Host-witnessed task page delivery and authenticated readiness."""

from typing import Mapping, Protocol
from contextlib import nullcontext

from .authority import VerifiedPrincipal, _current_admission, authority_operation_sha256
from .context import (ContextDeliveryPolicyV1, _page_refs, build_task_briefing,
                      context_readiness, continue_task_briefing)
from .errors import AuthorityError, ValidationError
from .history import RuntimeHistory
from .identity import canonical_json, json_value, sha256_bytes
from .public_planning import _closed, _target


class ContextDeliveryWitnessVerifier(Protocol):
    """Verify a host witness of actual delivery to the exact recipient.

    The trusted host must authenticate the witness and check every identity
    field against its delivery record. Caller-provided claims are insufficient.
    The result identifies the recipient authenticated by the host.
    """

    def verify_delivery(self, witness: Mapping, identity: Mapping) -> VerifiedPrincipal: ...


def _hash(value):
    return sha256_bytes(canonical_json(value))


def _base(runtime, request):
    if not isinstance(request["run_id"], str) or not request["run_id"].strip():
        raise ValidationError("Context delivery needs a run ID.")
    size = request["page_bytes"]
    if type(size) is not int or not 1024 <= size <= 65536:
        raise ValidationError("Context page size must be between 1024 and 65536 bytes.")
    state = runtime._context_planning_state(request["stream"])
    if not state["frozen"] or state["event_head_sha256"] != request["revision_sha256"]:
        raise ValidationError("Context delivery needs the exact current frozen plan event.")
    snapshot = runtime._context_planning_snapshot(request["stream"])
    policy = ContextDeliveryPolicyV1(page_bytes=size, max_pages=1024)
    packet = build_task_briefing(snapshot, request["task_id"], revision_sha256=request["revision_sha256"], policy=policy)
    if packet.packet_sha256 != request["packet_sha256"]:
        raise ValidationError("Context delivery needs the exact task packet.")
    verifier = runtime._context_planning_store()
    principal = verifier._host_verifier.verify_receipt(request["receipt"])
    if not isinstance(principal, VerifiedPrincipal):
        raise AuthorityError("Context delivery needs an authenticated host principal.")
    base = {"run_id": request["run_id"], "stream": request["stream"], "task_id": packet.task_id,
            "revision_sha256": packet.plan_sha256, "packet_sha256": packet.packet_sha256,
            "page_bytes": size, "principal_id": principal.principal_id, "issuer": principal.issuer}
    history_stream = "context-delivery:" + _hash(base)
    task = next(record for record in snapshot.records if record.id == packet.task_id)
    return verifier, principal, base, history_stream, snapshot, packet, policy, task


def _check_target(target, action, stream, task, snapshot, scope):
    if (target.action != action or target.workflow_stream != stream or target.target_record_ref != task.reference()
            or target.graph_binding_sha256 != snapshot.foundation.strict_graph_sha256 or target.scope != (scope,)):
        raise AuthorityError("Context authority target does not match the exact task and delivery.")


def _witness(runtime, witness, identity, principal, *, historical=False):
    adapter = runtime.context_delivery_verifier
    if adapter is None or not callable(getattr(adapter, "verify_delivery", None)):
        raise AuthorityError("Context delivery needs a trusted host delivery witness verifier.")
    historical_verify = getattr(adapter, "verify_historical_delivery", None)
    verify = historical_verify if historical and callable(historical_verify) else adapter.verify_delivery
    verified = verify(witness, identity)
    if not isinstance(verified, VerifiedPrincipal) or verified != principal:
        raise AuthorityError("The host delivery witness does not bind the authenticated recipient.")


def _delivery_lease(runtime, witness, identity):
    bound = isinstance(witness, dict) and type(witness.get("version")) is int and witness["version"] == 2
    admit = getattr(runtime.context_delivery_verifier, "delivery_verification_lease", None)
    if bound and not callable(admit):
        raise AuthorityError("Thread-bound delivery needs a host recipient lease.")
    return admit(witness, identity) if bound else nullcontext(None)


def _check_delivery_lease(runtime, lease, identity, witness):
    if lease is not None:
        runtime.context_delivery_verifier.check_delivery_verification_lease(
            lease, _hash(identity), witness["thread_id"])


def deliver(runtime, request):
    _closed(request, {"run_id", "stream", "task_id", "revision_sha256", "packet_sha256", "page_bytes",
                      "page_index", "target", "operation_id", "receipt", "witness"})
    verifier, principal, base, stream, snapshot, packet, policy, task = _base(runtime, request)
    page = continue_task_briefing(snapshot, packet.task_id, revision_sha256=packet.plan_sha256,
                                  packet_sha256=packet.packet_sha256, page_index=request["page_index"], policy=policy)
    identity = {**base, "page_index": page.index, "page_sha256": page.content_sha256}
    witness = json_value(request["witness"])
    with _delivery_lease(runtime, witness, identity) as lease:
        return _commit_delivery(runtime, request, verifier, principal, stream, snapshot, packet, task, page,
                                identity, witness, lease)


def _commit_delivery(runtime, request, verifier, principal, stream, snapshot, packet, task, page, identity, witness, lease):
    _witness(runtime, witness, identity, principal)
    target = _target(request["target"])
    _check_target(target, "context_delivery", stream, task, snapshot, "context:delivery:" + _hash(identity))
    provider = verifier._host_verifier
    if not all(callable(getattr(provider, name, None)) for name in (
            "acquire_operation_lease", "check_operation_lease", "release_operation_lease", "recover_operation_lease")):
        raise AuthorityError("Context delivery needs a host operation lease provider.")
    payload = {"schema": "task-context-supplied-v1", "task_id": packet.task_id,
               "plan_revision": packet.plan_revision, "plan_sha256": packet.plan_sha256,
               "packet_sha256": packet.packet_sha256, "page_index": page.index,
               "page_sha256": page.content_sha256, "record_refs": [ref.to_mapping() for ref in _page_refs(page)],
               "delivery_identity": identity, "witness": witness}
    if request["receipt"].get("operation_sha256") != authority_operation_sha256(target, "context_packet_supplied", payload):
        raise AuthorityError("The host receipt does not bind the exact delivery witness.")

    def current_witness():
        _check_delivery_lease(runtime, lease, identity, payload["witness"])
        _witness(runtime, payload["witness"], identity, principal)
        _check_delivery_lease(runtime, lease, identity, payload["witness"])
        return True

    result = verifier.commit_transition(request["receipt"], target, idempotency_key=request["operation_id"],
                                        event_type="context_packet_supplied", payload=payload,
                                        precommit_check=current_witness)
    if lease is not None and result.replayed:
        current_witness()
    if result.grant.principal_id != principal.principal_id:
        raise AuthorityError("The host delivery principal changed during admission.")
    return {"history_stream": stream, "event_sha256": result.event.event_sha256,
            "revision": result.head.revision, "page_index": page.index, "replayed": result.replayed}


def readiness(runtime, request):
    _closed(request, {"run_id", "stream", "task_id", "revision_sha256", "packet_sha256", "page_bytes",
                      "target", "operation_id", "receipt"})
    verifier, principal, base, stream, snapshot, packet, policy, task = _base(runtime, request)
    target = _target(request["target"])
    _check_target(target, "context_readiness", stream, task, snapshot, "context:readiness:" + _hash(base))
    head = verifier._store.read_head(stream)
    if target.expected_parent_revision != (0 if head is None else head.revision) or target.expected_state_head_sha256 != (None if head is None else head.event_sha256):
        raise AuthorityError("Context readiness needs the current delivery history head.")
    if request["receipt"].get("operation_sha256") != authority_operation_sha256(target, "context_readiness", base):
        raise AuthorityError("The host receipt does not bind the exact readiness request.")
    evidence = verifier.verify(request["receipt"], target, idempotency_key=request["operation_id"])
    if (evidence.principal_id, evidence.issuer) != (principal.principal_id, principal.issuer):
        raise AuthorityError("The readiness principal changed during admission.")
    history = RuntimeHistory(verifier._store, stream)
    events = () if head is None else history.traverse(target_revision=head.revision).events
    transitions = verifier._store.bounded_authority_transitions(stream, max_rows=1024, max_bytes=64 * 1024 * 1024)
    if len(events) != len(transitions):
        raise AuthorityError("Context history contains an unauthenticated event.")
    for event, transition in zip(events, transitions):
        payload = json_value(event.payload)
        identity = payload.get("delivery_identity", {})
        expected = {**base, "page_index": payload.get("page_index"), "page_sha256": payload.get("page_sha256")}
        saved_target = _target(transition["target"])
        _check_target(saved_target, "context_delivery", stream, task, snapshot, "context:delivery:" + _hash(expected))
        if (event.event_type != "context_packet_supplied"
                or payload.get("schema") != "task-context-supplied-v1"
                or payload.get("task_id") != packet.task_id
                or payload.get("plan_revision") != packet.plan_revision
                or payload.get("plan_sha256") != packet.plan_sha256
                or payload.get("packet_sha256") != packet.packet_sha256
                or identity != expected or transition["event_sha256"] != event.event_sha256
                or (transition["principal_id"], transition["issuer"]) != (principal.principal_id, principal.issuer)
                or transition["receipt"].get("operation_sha256") != authority_operation_sha256(saved_target, "context_packet_supplied", payload)
                or verifier._store.authority_receipt_revoked(transition["receipt_id"])):
            raise AuthorityError("Context delivery history does not match its authenticated witness.")
        admitted = _current_admission(verifier._host_verifier, transition["receipt"],
                                      {**saved_target.to_claim(), "operation_sha256": transition["receipt"]["operation_sha256"]},
                                      "read", transition["idempotency_key"])
        if (admitted.principal_id, admitted.issuer) != (principal.principal_id, principal.issuer):
            raise AuthorityError("The delivery receipt names another recipient.")
        _witness(runtime, payload.get("witness"), expected, principal, historical=True)
    result = context_readiness(packet, history=history)
    return {"ready": result.ready, "blockers": list(result.blockers),
            "delivered_page_indexes": list(result.delivered_page_indexes),
            "required_page_indexes": list(result.required_page_indexes), "history_stream": stream}
