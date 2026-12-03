"""Host-witnessed delivery of required source artifacts for one task."""

from collections.abc import Mapping

from .authority import _current_admission, authority_operation_sha256
from .contracts import ArtifactReference
from .errors import AuthorityError, ValidationError
from .history import RuntimeHistory
from .identity import json_value, sha256_bytes
from .public_delivery import (_base, _check_delivery_lease, _check_target, _delivery_lease, _hash,
                              _witness, readiness as page_readiness)
from .public_planning import _closed, _target
from .storage import ProfileArtifactBudgetV1


def _source_records(snapshot, packet):
    required = set(packet.required_record_ids)
    return {record.id: record for record in snapshot.records if record.id in required and record.kind == "source"}


def _artifact(record, budget):
    raw = record.body.get("raw_artifact_ref")
    if not isinstance(raw, Mapping) or set(raw) != {"digest", "media_type", "byte_length"}:
        raise ValidationError("Required source needs an exact raw artifact reference.")
    reference = ArtifactReference(**json_value(raw))
    if reference.byte_length > min(budget.byte_ceiling, 65536):
        raise ValidationError("Required source exceeds the bounded read limit.")
    return reference, json_value(raw)


def _budget(runtime):
    budget = getattr(runtime, "context_source_artifact_budget", None)
    policy = getattr(runtime, "context_planning_authority_policy", None)
    if not isinstance(budget, ProfileArtifactBudgetV1) or policy is None or budget.policy_sha256 != policy:
        raise AuthorityError("Source delivery needs current planning authority and an exact host artifact budget.")
    return budget


def deliver(runtime, request):
    request = json_value(request)
    common = {"run_id", "stream", "task_id", "revision_sha256", "packet_sha256", "page_bytes"}
    _closed(request, common | {"source_id", "target", "operation_id", "receipt", "witness"})
    budget = _budget(runtime)
    verifier, principal, base, _, snapshot, packet, _, task = _base(runtime, request)
    source = _source_records(snapshot, packet).get(request["source_id"])
    if source is None:
        raise ValidationError("Source delivery needs a required source for this exact task.")
    _, artifact = _artifact(source, budget)
    identity = {**base, "source_ref": source.reference().to_mapping(), "artifact_ref": artifact}
    stream = "context-source-delivery:" + _hash(base)
    target = _target(request["target"])
    _check_target(target, "context_source_delivery", stream, task, snapshot, "context:source-delivery:" + _hash(identity))
    if target.policy_sha256 != runtime.context_planning_authority_policy:
        raise AuthorityError("Source delivery needs the current planning authority policy.")
    with _delivery_lease(runtime, request["witness"], identity) as lease:
        return _commit_source_delivery(runtime, request, verifier, principal, identity, stream, source,
                                       target, lease)


def _commit_source_delivery(runtime, request, verifier, principal, identity, stream, source, target, lease):
    _witness(runtime, request["witness"], identity, principal)
    payload = {"schema": "task-source-supplied-v1", "identity": identity, "witness": request["witness"]}
    if request["receipt"].get("operation_sha256") != authority_operation_sha256(target, "context_source_supplied", payload):
        raise AuthorityError("The host receipt does not bind the exact source delivery.")

    def current_witness():
        _check_delivery_lease(runtime, lease, identity, payload["witness"])
        _witness(runtime, payload["witness"], identity, principal)
        _check_delivery_lease(runtime, lease, identity, payload["witness"])
        return True

    result = verifier.commit_transition(request["receipt"], target, idempotency_key=request["operation_id"],
        event_type="context_source_supplied", payload=payload, precommit_check=current_witness)
    if lease is not None and result.replayed:
        current_witness()
    if result.grant.principal_id != principal.principal_id:
        raise AuthorityError("The source delivery principal changed during admission.")
    return {"history_stream": stream, "event_sha256": result.event.event_sha256,
            "revision": result.head.revision, "source_id": source.id, "replayed": result.replayed}


def readiness(runtime, request):
    request = json_value(request)
    _closed(request, {"page", "source"})
    common = {"run_id", "stream", "task_id", "revision_sha256", "packet_sha256", "page_bytes"}
    source_request = request["source"]
    _closed(source_request, common | {"target", "operation_id", "receipt"})
    budget = _budget(runtime)
    page = page_readiness(runtime, request["page"])
    verifier, principal, base, _, snapshot, packet, _, task = _base(runtime, source_request)
    _, page_principal, page_base, _, _, _, _, _ = _base(runtime, request["page"])
    if page_principal != principal or page_base != base:
        raise AuthorityError("Page and source readiness must target the same authenticated recipient and task.")
    stream = "context-source-delivery:" + _hash(base)
    target = _target(source_request["target"])
    _check_target(target, "context_source_readiness", stream, task, snapshot, "context:source-readiness:" + _hash(base))
    if target.policy_sha256 != runtime.context_planning_authority_policy:
        raise AuthorityError("Source readiness needs the current planning authority policy.")
    head = verifier._store.read_head(stream)
    if (target.expected_parent_revision, target.expected_state_head_sha256) != (
            0 if head is None else head.revision, None if head is None else head.event_sha256):
        raise AuthorityError("Source readiness needs the current delivery history head.")
    if source_request["receipt"].get("operation_sha256") != authority_operation_sha256(target, "context_source_readiness", base):
        raise AuthorityError("The host receipt does not bind the exact source readiness request.")
    verifier.verify(source_request["receipt"], target, idempotency_key=source_request["operation_id"])
    sources = _source_records(snapshot, packet)
    artifacts = {key: _artifact(record, budget)[1] for key, record in sources.items()}
    events = () if head is None else RuntimeHistory(verifier._store, stream).traverse(target_revision=head.revision).events
    transitions = verifier._store.bounded_authority_transitions(stream, max_rows=1024, max_bytes=64 * 1024 * 1024)
    if len(events) != len(transitions):
        raise AuthorityError("Source delivery history contains an unauthenticated event.")
    delivered = set()
    for event, transition in zip(events, transitions):
        payload = json_value(event.payload)
        identity = payload.get("identity", {})
        source_id = identity.get("source_ref", {}).get("id") if isinstance(identity, dict) else None
        source = sources.get(source_id)
        if source is None:
            raise AuthorityError("Source delivery history contains an unexpected source.")
        expected = {**base, "source_ref": source.reference().to_mapping(), "artifact_ref": artifacts[source_id]}
        saved_target = _target(transition["target"])
        _check_target(saved_target, "context_source_delivery", stream, task, snapshot,
                      "context:source-delivery:" + _hash(expected))
        if (event.event_type != "context_source_supplied" or payload.get("schema") != "task-source-supplied-v1"
                or identity != expected or transition["event_sha256"] != event.event_sha256
                or (transition["principal_id"], transition["issuer"]) != (principal.principal_id, principal.issuer)
                or transition["receipt"].get("operation_sha256") != authority_operation_sha256(saved_target, event.event_type, payload)
                or verifier._store.authority_receipt_revoked(transition["receipt_id"])):
            raise AuthorityError("Source delivery history does not match its authenticated witness.")
        admitted = _current_admission(verifier._host_verifier, transition["receipt"],
            {**saved_target.to_claim(), "operation_sha256": transition["receipt"]["operation_sha256"]},
            "read", transition["idempotency_key"])
        if (admitted.principal_id, admitted.issuer) != (principal.principal_id, principal.issuer):
            raise AuthorityError("Source delivery history names another recipient.")
        _witness(runtime, payload.get("witness"), expected, principal, historical=True)
        delivered.add(source_id)
    for source_id, raw in artifacts.items():
        reference = ArtifactReference(**raw)
        content = verifier.read_profile_artifact(reference, budget,
            operation_id=source_request["operation_id"] + ":source:" + sha256_bytes(source_id.encode("utf-8")))
        if sha256_bytes(content) != reference.digest or len(content) != reference.byte_length:
            raise AuthorityError("Required source differs from its frozen artifact.")
        try:
            content.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValidationError("Required source must contain UTF-8 text.") from exc
    if verifier._store.read_head(stream) != head:
        raise AuthorityError("Source delivery history changed during readiness.")
    for transition in transitions:
        if verifier._store.authority_receipt_revoked(transition["receipt_id"]):
            raise AuthorityError("A source delivery receipt was revoked during readiness.")
        saved_target = _target(transition["target"])
        admitted = _current_admission(verifier._host_verifier, transition["receipt"],
            {**saved_target.to_claim(), "operation_sha256": transition["receipt"]["operation_sha256"]},
            "read", transition["idempotency_key"])
        if (admitted.principal_id, admitted.issuer) != (principal.principal_id, principal.issuer):
            raise AuthorityError("Source delivery admission changed during readiness.")
    page = page_readiness(runtime, request["page"])
    verifier.verify(source_request["receipt"], target, idempotency_key=source_request["operation_id"])
    after = runtime._context_planning_snapshot(source_request["stream"])
    if after.review_content_sha256 != snapshot.review_content_sha256:
        raise AuthorityError("The planning authority changed during source readiness.")
    missing = sorted(set(sources) - delivered)
    blockers = list(page["blockers"]) + ["source_delivery:" + item for item in missing]
    return {"ready": not blockers, "scope": "task_context_delivery", "run_lifecycle_verified": False,
            "blockers": sorted(set(blockers)),
            "required_source_ids": sorted(sources), "delivered_source_ids": sorted(delivered),
            "page_readiness": page, "source_history_stream": stream}
