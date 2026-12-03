"""Read a derived identity for an authenticated frozen planning bundle."""

from .authority import _current_admission, authority_operation_sha256
from .errors import AuthorityError
from .identity import canonical_json, frozen_bundle_sha256, json_value, sha256_bytes
from .public_planning import _closed, _target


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
