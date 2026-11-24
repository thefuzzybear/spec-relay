"""Closed JSON adapters for authenticated planning transitions."""

from .authority import AuthorityTarget, SourceApprovalDependency
from .errors import ValidationError
from .identity import ClassificationContext, RawSourceIdentity, RecordRef, json_value
from .planning import (
    PlanningEventStore, _checkpoint_from_mapping, _checkpoint_mapping, _planning_event_payload,
    _report_from_mapping, _report_mapping, _conflict_from_mapping, _conflict_mapping,
    _disposition_from_mapping, _disposition_mapping, _reopening_from_mapping, _reopening_mapping,
    commit_planning_freeze,
    prepare_freeze_approval, reconstruct_planning_snapshot,
)


def _closed(value, fields):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ValidationError("Planning request must use the exact required fields.")
    return value


def _target(value):
    fields = {"action", "workflow_stream", "target_record_ref", "source_record_refs",
              "independent_intent_review_ref", "classification_target_sha256",
              "graph_binding_sha256", "prior_manifest_sha256", "report_set_sha256",
              "policy_sha256", "scope", "expected_parent_revision", "expected_state_head_sha256",
              "delegation_id", "delegation_version", "classification_context"}
    value = _closed(value, fields)
    context = _closed(value["classification_context"], {
        "raw_source_artifacts", "target_snapshot_sha256", "check_catalog_sha256",
        "proposed_changes", "preparatory_parent_revision", "preparatory_state_head_sha256",
    })
    if not isinstance(context["raw_source_artifacts"], list) or not isinstance(value["source_record_refs"], list) or not isinstance(value["scope"], list):
        raise ValidationError("Planning target arrays must use JSON arrays.")
    raw = []
    for item in context["raw_source_artifacts"]:
        _closed(item, {"source_ref", "raw_sha256", "media_type", "byte_length"})
        raw.append(RawSourceIdentity(RecordRef.from_value(item["source_ref"]), item["raw_sha256"],
                                     item["media_type"], item["byte_length"]))
    classification = ClassificationContext(tuple(raw), context["target_snapshot_sha256"],
        context["check_catalog_sha256"], context["proposed_changes"],
        context["preparatory_parent_revision"], context["preparatory_state_head_sha256"])
    target = AuthorityTarget(**{**value, "classification_context": classification})
    if target.to_claim() != value:
        raise ValidationError("Planning target must use the exact typed fields.")
    return target


def _transition_result(result):
    return {"stream": result.head.stream, "revision": result.head.revision,
            "event_sha256": result.event.event_sha256, "replayed": result.replayed}


def transition(verifier, validation_inputs, kind, request):
    common = {"target", "operation_id", "receipt"}
    field = {"revision": "snapshot", "checkpoint": "checkpoint", "report": "report",
             "conflict": "conflict", "disposition": "disposition", "reopening": "reopening"}[kind]
    _closed(request, common | {field})
    target = _target(request["target"])
    provider = verifier._host_verifier
    if not all(callable(getattr(provider, name, None)) for name in (
        "acquire_operation_lease", "check_operation_lease", "release_operation_lease", "recover_operation_lease",
    )):
        raise ValidationError("Planning writes need a host operation lease provider.")
    planning = PlanningEventStore(verifier, target.workflow_stream)
    if kind == "revision":
        snapshot = reconstruct_planning_snapshot(request[field], **validation_inputs)
        if _planning_event_payload(snapshot) != request[field]:
            raise ValidationError("Planning snapshot must use the exact typed fields.")
    else:
        snapshot = reconstruct_planning_snapshot(planning.source_snapshot_payload(require_frozen=False), **validation_inputs)
    arguments = {"expected_revision": target.expected_parent_revision,
                 "idempotency_key": request["operation_id"], "receipt": request["receipt"], "target": target}
    if kind == "revision":
        result = planning.append(snapshot, **arguments)
    elif kind == "checkpoint":
        checkpoint = _checkpoint_from_mapping(request[field])
        if _checkpoint_mapping(checkpoint) != json_value(request[field]):
            raise ValidationError("Checkpoint must use the exact typed fields.")
        result = planning.start_checkpoint(snapshot, checkpoint, **arguments)
    elif kind == "report":
        report = _report_from_mapping(request[field])
        if _report_mapping(report) != json_value(request[field]):
            raise ValidationError("Report must use the exact typed fields.")
        result = planning.record_report(snapshot, report, **arguments)
    else:
        parser, encoder = {
            "conflict": (_conflict_from_mapping, _conflict_mapping),
            "disposition": (_disposition_from_mapping, _disposition_mapping),
            "reopening": (_reopening_from_mapping, _reopening_mapping),
        }[kind]
        value = parser(request[field])
        if encoder(value) != json_value(request[field]):
            raise ValidationError("Finding operation must use the exact typed fields.")
        if kind == "conflict":
            result = planning.record_conflict(snapshot, value, **arguments)
        elif kind == "disposition":
            finding = next((item.finding for item in planning.state().findings
                            if item.finding.finding_id == value.finding_id), None)
            if finding is None:
                raise ValidationError("Disposition must bind a retained finding.")
            result = planning.record_disposition(snapshot, finding, value, **arguments)
        else:
            result = planning.record_reopening(snapshot, value, **arguments)
    return _transition_result(result)


def freeze(verifier, validation_inputs, request):
    _closed(request, {"target", "operation_id", "source_inventory", "validator_version"})
    target = _target(request["target"])
    if not isinstance(request["source_inventory"], list):
        raise ValidationError("Freeze source inventory must use a JSON array.")
    inventory = tuple(SourceApprovalDependency.from_mapping(item) for item in request["source_inventory"])
    planning = PlanningEventStore(verifier, target.workflow_stream)
    snapshot = reconstruct_planning_snapshot(planning.source_snapshot_payload(require_frozen=False), **validation_inputs)
    state = planning.state()
    recovering = state.frozen
    if recovering:
        final_event = verifier._store.events(target.workflow_stream)[-1]
        if final_event.get("idempotency_key") != request["operation_id"]:
            raise ValidationError("Frozen planning stream belongs to another operation.")
        state = planning.state_before_freeze()
    validated, prepared, payload = prepare_freeze_approval(
        snapshot, authority_verifier=verifier, target=target, operation_id=request["operation_id"],
        planning_state=state, source_inventory=inventory, policy_sha256=target.policy_sha256,
        catalog_sha256=snapshot.foundation.check_catalog_sha256,
        target_inputs_sha256=snapshot.foundation.target_snapshot_sha256,
        derivation_policy_sha256=snapshot.manifest.p0_policy_sha256,
        validator_version=request["validator_version"],
    )
    if recovering:
        receipt = verifier.issue_planning_freeze_receipt(
            validated, target, prepared, operation_id=request["operation_id"],
            event_type="planning_freeze", payload=payload, state_writes=(),
        )
        result = verifier.recover_planning_freeze(
            receipt, target, idempotency_key=request["operation_id"], event_type="planning_freeze",
            payload=payload, validated_freeze=validated,
        )
        if result["status"] != "committed":
            raise ValidationError("Frozen planning transition recovery did not find its commit.")
        return {"stream": result["head"].stream, "revision": result["head"].revision,
                "event_sha256": result["event"].event_sha256, "replayed": True}
    return _transition_result(commit_planning_freeze(
        authority_verifier=verifier, target=target, operation_id=request["operation_id"],
        validated=validated, prepared_approval=prepared, payload=payload,
    ))


def recover(verifier, request):
    _closed(request, {"target", "operation_id", "receipt", "event_type", "payload"})
    target = _target(request["target"])
    if target.action != "planning_update" or request["event_type"] not in PlanningEventStore.EVENT_TYPES:
        raise ValidationError("Recovery needs a supported planning update.")
    return verifier.recover_operation_transition(
        request["receipt"], target, idempotency_key=request["operation_id"],
        event_type=request["event_type"], payload=request["payload"],
    )
