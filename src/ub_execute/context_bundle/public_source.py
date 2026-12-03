"""Read exact source bytes from a frozen plan under host authorization."""

from collections.abc import Mapping
import uuid

from .authority import authority_operation_sha256
from .contracts import ArtifactReference
from .errors import AuthorityError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes
from .public_planning import _closed, _target
from .storage import ProfileArtifactBudgetV1


def read_source(runtime, request):
    request = json_value(request)
    fields = {"stream", "source_id", "revision_sha256", "target", "operation_id", "receipt"}
    _closed(request, fields)
    budget = getattr(runtime, "context_source_artifact_budget", None)
    if not isinstance(budget, ProfileArtifactBudgetV1):
        raise AuthorityError("Source reads need a configured host artifact budget.")
    if getattr(runtime, "context_planning_authority_policy", None) is None:
        raise AuthorityError("Source reads need current host planning authority.")
    if budget.policy_sha256 != runtime.context_planning_authority_policy:
        raise AuthorityError("Source artifact budget must use the planning authority policy.")
    state = runtime._context_planning_state(request["stream"])
    if not state["frozen"] or state["event_head_sha256"] != request["revision_sha256"]:
        raise AuthorityError("Source reads need the exact current frozen plan.")
    snapshot = runtime._context_planning_snapshot(request["stream"])
    source = next((record for record in snapshot.records
                   if record.id == request["source_id"] and record.kind == "source"), None)
    if source is None:
        raise ValidationError("Source reads need a source record in the frozen plan.")
    raw = source.body.get("raw_artifact_ref")
    if not isinstance(raw, Mapping) or set(raw) != {"digest", "media_type", "byte_length"}:
        raise ValidationError("Source reads need an exact raw artifact reference.")
    reference = ArtifactReference(**json_value(raw))
    if reference.byte_length > min(budget.byte_ceiling, 65536):
        raise ValidationError("Source artifact exceeds the bounded read limit.")
    identity = {"stream": request["stream"], "source_ref": source.reference().to_mapping(),
                "revision_sha256": request["revision_sha256"], "artifact_ref": json_value(raw)}
    target = _target(request["target"])
    scope = "context:source:" + sha256_bytes(canonical_json(identity))
    if (target.action != "context_source_read" or target.workflow_stream != request["stream"]
            or target.target_record_ref != source.reference() or target.scope != (scope,)
            or target.policy_sha256 != runtime.context_planning_authority_policy
            or target.graph_binding_sha256 != snapshot.foundation.strict_graph_sha256
            or target.expected_parent_revision != state["event_revision"]
            or target.expected_state_head_sha256 != state["event_head_sha256"]):
        raise AuthorityError("Host receipt target does not bind the exact frozen source.")
    receipt = request["receipt"]
    if (not isinstance(receipt, Mapping) or receipt.get("operation_sha256")
            != authority_operation_sha256(target, "context_source_read", identity)):
        raise AuthorityError("Host receipt does not bind the exact source request.")
    verifier = runtime._context_planning_store()
    admitted = verifier.verify(receipt, target, idempotency_key=request["operation_id"])
    content = verifier.read_profile_artifact(
        reference, budget, operation_id=request["operation_id"] + ":artifact:" + uuid.uuid4().hex)
    try:
        decoded = content.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValidationError("Source artifact must contain UTF-8 text.") from exc
    if sha256_bytes(content) != reference.digest or len(content) != reference.byte_length:
        raise AuthorityError("Source artifact differs from its frozen identity.")
    after_admission = verifier.verify(receipt, target, idempotency_key=request["operation_id"])
    if (admitted.principal_id, admitted.issuer) != (after_admission.principal_id, after_admission.issuer):
        raise AuthorityError("The source read principal changed during admission.")
    if runtime._context_planning_state(request["stream"]) != state:
        raise AuthorityError("The frozen plan changed during the source read.")
    after = runtime._context_planning_snapshot(request["stream"])
    if (after.review_content_sha256 != snapshot.review_content_sha256
            or after.foundation.strict_graph_sha256 != snapshot.foundation.strict_graph_sha256):
        raise AuthorityError("The planning authority changed during the source read.")
    return {**identity, "content": decoded}
