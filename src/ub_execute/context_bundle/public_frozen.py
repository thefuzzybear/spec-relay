"""Read a derived identity for an authenticated frozen planning bundle."""

from uuid import uuid4
from dataclasses import replace

from .authority import SourceApprovalDependency, _current_admission, authority_operation_sha256
from .errors import AuthorityError
from .identity import canonical_json, frozen_bundle_sha256, json_value, sha256_bytes
from .public_planning import _closed, _target
from .storage import ProfileArtifactBudgetV1


def _check_freeze_admission(verifier, transition, target):
    if verifier._store.authority_receipt_revoked(transition["receipt_id"]):
        raise AuthorityError("The freeze approval was revoked.")
    admitted = _current_admission(verifier._host_verifier, transition["receipt"],
        {**target.to_claim(), "operation_sha256": transition["receipt"]["operation_sha256"]},
        "read", transition["idempotency_key"])
    if (admitted.principal_id, admitted.issuer) != (transition["principal_id"], transition["issuer"]):
        raise AuthorityError("The freeze approval principal changed.")


def read_frozen_identity(runtime, request):
    request = json_value(request)
    _closed(request, {"stream", "revision_sha256", "target", "operation_id", "receipt"})
    policy = getattr(runtime, "context_planning_authority_policy", None)
    if policy is None:
        raise AuthorityError("Bundle identity needs current host planning authority.")
    state = runtime._context_planning_state(request["stream"])
    if not state["frozen"] or state["event_head_sha256"] != request["revision_sha256"]:
        raise AuthorityError("Bundle identity needs the exact current frozen plan.")
    snapshot = runtime._context_planning_snapshot(request["stream"])
    verifier = runtime._context_planning_store()
    events = verifier._store.events(request["stream"], after_revision=state["event_revision"] - 1)
    transitions = verifier._store.bounded_authority_transitions(request["stream"], max_rows=1024,
                                                               max_bytes=64 * 1024 * 1024)
    if len(events) != 1 or events[0]["event_sha256"] != request["revision_sha256"]:
        raise AuthorityError("The exact retained freeze event is unavailable.")
    event = events[0]
    matches = [item for item in transitions if item["event_sha256"] == event["event_sha256"]]
    if event["event_type"] != "planning_freeze" or len(matches) != 1:
        raise AuthorityError("The freeze needs one retained authenticated transition.")
    transition = matches[0]
    freeze_target = _target(transition["target"])
    payload = event["payload"]
    approval = payload.get("approval_content_sha256") if isinstance(payload, dict) else None
    if (freeze_target.action != "planning_freeze" or freeze_target.workflow_stream != request["stream"]
            or freeze_target.policy_sha256 != policy
            or freeze_target.report_set_sha256 != state["report_set_sha256"]
            or freeze_target.target_record_ref.content_sha256 != snapshot.review_content_sha256
            or transition["receipt"].get("operation_sha256") != authority_operation_sha256(freeze_target, "planning_freeze", payload)):
        raise AuthorityError("The freeze no longer matches its authenticated approval.")
    _check_freeze_admission(verifier, transition, freeze_target)
    envelope = frozen_bundle_sha256(snapshot.review_content_sha256, state["report_set_sha256"], approval,
                                    freeze_target.policy_sha256,
                                    metadata={"freeze_event_sha256": event["event_sha256"]})
    identity = {"stream": request["stream"], "freeze_event_sha256": event["event_sha256"],
                "planning_revision": snapshot.revision, "review_content_sha256": snapshot.review_content_sha256,
                "report_set_sha256": state["report_set_sha256"], "approval_content_sha256": approval,
                "policy_sha256": freeze_target.policy_sha256, "derived_envelope_sha256": envelope}
    target = _target(request["target"])
    scope = "context:frozen-bundle:" + sha256_bytes(canonical_json(identity))
    if (target.action != "context_frozen_bundle_read" or target.workflow_stream != request["stream"]
            or target.target_record_ref != freeze_target.target_record_ref or target.scope != (scope,)
            or target.policy_sha256 != freeze_target.policy_sha256
            or target.graph_binding_sha256 != snapshot.foundation.strict_graph_sha256
            or target.expected_parent_revision != state["event_revision"]
            or target.expected_state_head_sha256 != state["event_head_sha256"]):
        raise AuthorityError("Host receipt target does not bind the exact frozen bundle.")
    receipt = request["receipt"]
    if (not isinstance(receipt, dict) or receipt.get("operation_sha256")
            != authority_operation_sha256(target, "context_frozen_bundle_read", identity)):
        raise AuthorityError("Host receipt does not bind the exact bundle identity.")
    verifier.verify(receipt, target, idempotency_key=request["operation_id"])
    if runtime._context_planning_state(request["stream"]) != state:
        raise AuthorityError("The frozen plan changed during identity verification.")
    after = runtime._context_planning_snapshot(request["stream"])
    if after.review_content_sha256 != snapshot.review_content_sha256:
        raise AuthorityError("The planning authority changed during identity verification.")
    _check_freeze_admission(verifier, transition, freeze_target)
    verifier.verify(receipt, target, idempotency_key=request["operation_id"])
    return {**identity, "envelope_status": "derived_not_published"}


def publish_frozen_envelope(runtime, request):
    """Retain exact envelope bytes and an authenticated publication event."""
    request = json_value(request)
    _closed(request, {"identity_read", "target", "operation_id", "receipt"})
    identity = read_frozen_identity(runtime, request["identity_read"])
    identity.pop("envelope_status")
    budget = getattr(runtime, "context_bundle_artifact_budget", None)
    if (not isinstance(budget, ProfileArtifactBudgetV1)
            or budget.policy_sha256 != identity["policy_sha256"]):
        raise AuthorityError("Envelope publication needs a host artifact budget for the current policy.")
    content = canonical_json({"schema": "frozen-envelope-v1", "identity": identity})
    content_sha = sha256_bytes(content)
    target = _target(request["target"])
    read_target = _target(request["identity_read"]["target"])
    stream = "context-frozen-envelope:" + identity["derived_envelope_sha256"]
    expected_target = replace(read_target, action="context_frozen_bundle_publish", workflow_stream=stream,
                              scope=("context:frozen-publish:" + content_sha,),
                              expected_parent_revision=0, expected_state_head_sha256=None)
    if target != expected_target:
        raise AuthorityError("Publication target does not bind the exact frozen bundle.")
    verifier = runtime._context_planning_store()
    transitions = verifier._store.bounded_authority_transitions(identity["stream"], max_rows=1024,
                                                               max_bytes=64 * 1024 * 1024)
    matches = [item for item in transitions if item["event_sha256"] == identity["freeze_event_sha256"]]
    if len(matches) != 1 or not isinstance(matches[0].get("operation_intent"), dict):
        raise AuthorityError("Publication needs the retained freeze dependencies.")
    freeze = matches[0]
    freeze_target = _target(freeze["target"])
    if (read_target.target_record_ref != freeze_target.target_record_ref
            or read_target.source_record_refs != freeze_target.source_record_refs
            or read_target.graph_binding_sha256 != freeze_target.graph_binding_sha256
            or read_target.report_set_sha256 != freeze_target.report_set_sha256
            or read_target.policy_sha256 != freeze_target.policy_sha256):
        raise AuthorityError("Publication authority differs from the frozen plan.")
    inventory = freeze["operation_intent"].get("source_dependencies")
    if not isinstance(inventory, list):
        raise AuthorityError("Publication needs the exact freeze source inventory.")
    host_dependencies = getattr(verifier._host_verifier, "planning_freeze_dependencies", None)
    if not callable(host_dependencies):
        raise AuthorityError("Publication needs the host freeze dependency record.")
    host_inventory = host_dependencies(freeze["idempotency_key"], freeze["receipt_id"])
    if (not isinstance(host_inventory, dict) or host_inventory.get("dependencies") != inventory
            or host_inventory.get("dependency_set_sha256") != freeze["operation_intent"].get("dependency_set_sha256")):
        raise AuthorityError("Publication source inventory differs from the host freeze.")
    parsed_inventory = [SourceApprovalDependency.from_mapping(item) for item in inventory]
    if ({item.source_ref for item in parsed_inventory} != set(read_target.source_record_refs)
            or len(parsed_inventory) != len(read_target.source_record_refs)):
        raise AuthorityError("Publication source inventory does not match the frozen plan.")
    receipts = [freeze["receipt"]]
    for source in parsed_inventory:
        source_rows = verifier._store.bounded_authority_transitions(source.event_stream, max_rows=1024,
                                                                    max_bytes=64 * 1024 * 1024)
        source_matches = [row for row in source_rows if row["event_sha256"] == source.event_sha256
                          and row["receipt_id"] == source.receipt_id
                          and row["event_revision"] == source.event_revision]
        if len(source_matches) != 1:
            raise AuthorityError("Publication needs every retained source approval.")
        receipts.append(source_matches[0]["receipt"])
    receipts.sort(key=lambda item: item["receipt_id"])
    reference = verifier.write_profile_artifact(content, "application/json", budget,
                                                 operation_id="frozen-write:" + uuid4().hex)
    artifact = {"digest": reference.digest, "media_type": reference.media_type, "byte_length": reference.byte_length}
    payload = {"schema": "frozen-envelope-publication-v1", "identity": identity, "artifact": artifact}
    receipt = request["receipt"]
    if (not isinstance(receipt, dict) or receipt.get("operation_sha256")
            != authority_operation_sha256(target, "frozen_envelope_published", payload)):
        raise AuthorityError("Host receipt does not bind the exact envelope publication.")

    def check_current():
        current = read_frozen_identity(runtime, request["identity_read"])
        current.pop("envelope_status")
        if current != identity:
            raise AuthorityError("Frozen bundle identity changed during publication.")
        return True

    result = verifier.commit_transition(receipt, target, idempotency_key=request["operation_id"],
        event_type="frozen_envelope_published", payload=payload, precommit_check=check_current,
        operation_receipts=receipts)
    return {"identity": identity, "artifact": artifact, "publication_stream": stream,
            "event_sha256": result.event.event_sha256, "replayed": result.replayed}


def read_published_envelope(runtime, request):
    """Read a retained envelope only while its publication remains authorized."""
    from .contracts import ArtifactReference

    request = json_value(request)
    _closed(request, {"identity_read", "target", "operation_id", "receipt"})
    identity = read_frozen_identity(runtime, request["identity_read"])
    identity.pop("envelope_status")
    budget = getattr(runtime, "context_bundle_artifact_budget", None)
    if not isinstance(budget, ProfileArtifactBudgetV1) or budget.policy_sha256 != identity["policy_sha256"]:
        raise AuthorityError("Envelope read needs a host artifact budget for the current policy.")
    raw = canonical_json({"schema": "frozen-envelope-v1", "identity": identity})
    reference = ArtifactReference(sha256_bytes(raw), "application/json", len(raw))
    artifact = {"digest": reference.digest, "media_type": reference.media_type, "byte_length": reference.byte_length}
    payload = {"schema": "frozen-envelope-publication-v1", "identity": identity, "artifact": artifact}
    stream = "context-frozen-envelope:" + identity["derived_envelope_sha256"]
    verifier = runtime._context_planning_store()
    events = verifier._store.events(stream)
    transitions = verifier._store.bounded_authority_transitions(stream, max_rows=1, max_bytes=1024 * 1024)
    if len(events) != 1 or len(transitions) != 1:
        raise AuthorityError("Envelope needs one authenticated publication event.")
    event, transition = events[0], transitions[0]
    saved_target = _target(transition["target"])
    source_target = _target(request["identity_read"]["target"])
    if (event["event_type"] != "frozen_envelope_published" or event["payload"] != payload
            or event["event_sha256"] != transition["event_sha256"]
            or saved_target.action != "context_frozen_bundle_publish" or saved_target.workflow_stream != stream
            or saved_target.target_record_ref != source_target.target_record_ref
            or saved_target.source_record_refs != source_target.source_record_refs
            or saved_target.graph_binding_sha256 != source_target.graph_binding_sha256
            or saved_target.report_set_sha256 != identity["report_set_sha256"]
            or saved_target.policy_sha256 != identity["policy_sha256"]
            or saved_target.scope != ("context:frozen-publish:" + reference.digest,)
            or transition["receipt"].get("operation_sha256") != authority_operation_sha256(saved_target, event["event_type"], payload)):
        raise AuthorityError("Envelope publication does not match its signed authority.")

    def check_publication():
        _check_freeze_admission(verifier, transition, saved_target)
        if verifier._store.read_head(stream).event_sha256 != event["event_sha256"]:
            raise AuthorityError("Envelope publication changed during the read.")

    target = _target(request["target"])
    if (target.action != "context_frozen_bundle_get" or target.workflow_stream != stream
            or target.scope != ("context:frozen-get:" + reference.digest,)
            or target.target_record_ref != saved_target.target_record_ref
            or target.source_record_refs != saved_target.source_record_refs
            or target.graph_binding_sha256 != saved_target.graph_binding_sha256
            or target.policy_sha256 != saved_target.policy_sha256
            or target.report_set_sha256 != saved_target.report_set_sha256
            or target.expected_parent_revision != event["revision"]
            or target.expected_state_head_sha256 != event["event_sha256"]):
        raise AuthorityError("Envelope read target does not bind the exact publication.")
    read_identity = {"identity": identity, "artifact": artifact, "publication_event_sha256": event["event_sha256"]}
    receipt = request["receipt"]
    if (not isinstance(receipt, dict) or receipt.get("operation_sha256")
            != authority_operation_sha256(target, "context_frozen_bundle_get", read_identity)):
        raise AuthorityError("Host receipt does not bind the exact envelope read.")
    verifier.verify(receipt, target, idempotency_key=request["operation_id"])
    check_publication()
    content = verifier.read_profile_artifact(reference, budget, operation_id="frozen-read:" + uuid4().hex)
    if content != raw:
        raise AuthorityError("Retained envelope bytes do not match the frozen identity.")
    if read_frozen_identity(runtime, request["identity_read"]) != {**identity, "envelope_status": "derived_not_published"}:
        raise AuthorityError("Frozen bundle identity changed during the read.")
    check_publication()
    verifier.verify(receipt, target, idempotency_key=request["operation_id"])
    return {**read_identity, "envelope": json_value({"schema": "frozen-envelope-v1", "identity": identity})}
