"""Source-bound planning state, readiness, and freeze composition for P1."""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from .authority import ValidatedPlanningFreeze, _seal_validated_planning_freeze
from .contracts import (
    ParentApplicabilityEntryV1, ParentApplicabilityV1, ProfileFoundationValidationV1,
    ResolvedObligationManifestV2, resolve_obligation_manifest_v2,
    validate_profile_foundation_v1,
)
from .errors import ValidationError
from .identity import (
    CanonicalRecord, GraphEdge, RecordRef, canonical_json, context_identity_sha256,
    freeze_json, json_value, review_content_sha256,
)
from .reviews import (
    REVIEW_ROLES as _REVIEW_ROLES, FindingDisposition, FindingLifecycleState,
    FindingReopening, PlanningFinding, ReviewAssignment, ReviewCheckpoint,
    ReviewConflict, ReviewReport, apply_disposition,
)


PARENT_APPLICABILITY_RULE = MappingProxyType({
    "rule_id": "p1-parent-applicability-v1",
    "algorithm_version": "1",
    "selected_behavior": "each criterion inherits from exactly one requirement; each scenario inherits from exactly one criterion; each journey inherits from exactly one requirement; false dominates and unknown blocks",
    "unknown_policy": "block",
})
PARENT_APPLICABILITY_RULE_SHA256 = context_identity_sha256(
    "parent_applicability_rule", PARENT_APPLICABILITY_RULE,
)
READINESS_DIMENSIONS = (
    "structural_validity", "source_authority", "context_sufficiency",
    "review_coverage", "environment_readiness", "execution_evidence",
)


@dataclass(frozen=True)
class ReadinessDimension:
    name: str
    ready: bool
    blockers: tuple[str, ...] = ()

    def __post_init__(self):
        if self.name not in READINESS_DIMENSIONS or type(self.ready) is not bool:
            raise ValidationError("Readiness dimensions need a known name and boolean state.")
        blockers = tuple(sorted(set(self.blockers)))
        if any(not isinstance(item, str) or not item.strip() for item in blockers):
            raise ValidationError("Readiness blockers need non-empty text.")
        if self.ready and blockers:
            raise ValidationError("A ready dimension cannot contain blockers.")
        object.__setattr__(self, "blockers", blockers)


@dataclass(frozen=True)
class PlanningReadiness:
    dimensions: Mapping[str, ReadinessDimension]

    def __post_init__(self):
        values = dict(self.dimensions)
        if set(values) != set(READINESS_DIMENSIONS) or any(
            not isinstance(value, ReadinessDimension) or value.name != key
            for key, value in values.items()
        ):
            raise ValidationError("Planning readiness must report each separate dimension.")
        object.__setattr__(self, "dimensions", MappingProxyType(values))

    @property
    def ready(self) -> bool:
        return all(item.ready for item in self.dimensions.values())

    @property
    def blockers(self) -> tuple[str, ...]:
        return tuple(sorted(
            f"{name}:{blocker}"
            for name, dimension in self.dimensions.items()
            for blocker in dimension.blockers
        ))


@dataclass(frozen=True)
class PlanningSnapshot:
    revision: int
    records: tuple[CanonicalRecord, ...]
    legacy_edges: tuple[GraphEdge, ...]
    semantic_edges: tuple[GraphEdge, ...]
    target_inputs: Mapping[str, Any]
    foundation: ProfileFoundationValidationV1
    inherited_applicability: ParentApplicabilityV1
    manifest: ResolvedObligationManifestV2
    review_content_sha256: str
    markdown: Mapping[str, str]

    def __post_init__(self):
        records, edges, target_inputs, markdown = _validate_planning_snapshot(self)
        object.__setattr__(self, "records", records)
        object.__setattr__(self, "legacy_edges", edges[0])
        object.__setattr__(self, "semantic_edges", edges[1])
        object.__setattr__(self, "target_inputs", target_inputs)
        object.__setattr__(self, "markdown", MappingProxyType(markdown))


def _validate_planning_snapshot(snapshot):
    _validate_snapshot_revision(snapshot.revision)
    _validate_snapshot_foundation_bindings(snapshot)
    records = tuple(snapshot.records)
    _validate_snapshot_record_bindings(snapshot, records)
    _validate_snapshot_applicability_binding(snapshot)
    target_inputs = freeze_json(snapshot.target_inputs)
    body = _review_content_body(
        records, tuple(snapshot.legacy_edges), tuple(snapshot.semantic_edges), target_inputs,
        snapshot.foundation, snapshot.inherited_applicability, snapshot.manifest,
    )
    if review_content_sha256(body) != snapshot.review_content_sha256:
        raise ValidationError("Planning review identity does not match the snapshot content.")
    markdown = dict(snapshot.markdown)
    if markdown != dict(render_markdown(records)):
        raise ValidationError("Planning Markdown views must derive from canonical records.")
    return records, (tuple(snapshot.legacy_edges), tuple(snapshot.semantic_edges)), target_inputs, markdown


def _validate_snapshot_revision(revision):
    if type(revision) is not int or revision < 0:
        raise ValidationError("A planning revision must be a non-negative integer.")


def _validate_snapshot_foundation_bindings(snapshot):
    if snapshot.manifest.foundation_sha256 != snapshot.foundation.foundation_sha256:
        raise ValidationError("The planning manifest must bind the exact validated foundation.")


def _validate_snapshot_record_bindings(snapshot, records):
    expected_refs = tuple(item.reference() for item in sorted(records, key=lambda item: item.id))
    if expected_refs != snapshot.foundation.record_refs:
        raise ValidationError("The planning snapshot must retain every exact foundation record.")


def _validate_snapshot_applicability_binding(snapshot):
    if snapshot.inherited_applicability.foundation_sha256 != snapshot.foundation.foundation_sha256:
        raise ValidationError("The inherited-applicability result must bind this foundation.")
    if snapshot.manifest.parent_applicability_sha256 != snapshot.inherited_applicability.digest:
        raise ValidationError("The resolved manifest must bind the P1 applicability result.")


_PLANNING_STATE_SEAL = object()


@dataclass(frozen=True)
class PlanningState:
    stream: str
    event_revision: int
    event_head_sha256: str | None
    planning_revision: int | None
    review_content_sha256: str | None
    checkpoint: ReviewCheckpoint | None
    findings: tuple[FindingLifecycleState, ...]
    conflicts: tuple[ReviewConflict, ...]
    event_set_sha256: str
    frozen: bool
    _seal: tuple[object, str]

    def __post_init__(self):
        _validate_planning_state_seal(self)
        _validate_planning_state_values(self.event_revision, self.planning_revision,
                                        self.review_content_sha256, self.frozen)
        object.__setattr__(self, "findings", tuple(self.findings))
        object.__setattr__(self, "conflicts", tuple(self.conflicts))

    @property
    def report_set_sha256(self):
        return None if self.checkpoint is None else self.checkpoint.report_set_sha256

    @property
    def unresolved_material_findings(self):
        return tuple(item.finding.finding_id for item in self.findings
                     if item.finding.severity in {"blocker", "major"}
                     and item.state not in {"resolved", "superseded"})


def _validate_planning_state_seal(state):
    if (not isinstance(state._seal, tuple) or len(state._seal) != 2
            or state._seal[0] is not _PLANNING_STATE_SEAL
            or state._seal[1] != _planning_state_sha256(state)):
        raise ValidationError("Planning state must come from verified durable replay.")


def _validate_planning_state_values(event_revision, planning_revision, content_sha, frozen):
    _validate_planning_event_revision(event_revision)
    _validate_planning_source_revision(planning_revision)
    _validate_planning_content_digest(content_sha)
    _validate_planning_frozen_flag(frozen)


def _validate_planning_event_revision(event_revision):
    if type(event_revision) is not int or event_revision < 0:
        raise ValidationError("Planning state event revision must be non-negative.")


def _validate_planning_source_revision(planning_revision):
    if planning_revision is not None and (type(planning_revision) is not int or planning_revision < 0):
        raise ValidationError("Planning state source revision must be non-negative.")


def _validate_planning_content_digest(content_sha):
    if content_sha is not None and not _is_digest(content_sha):
        raise ValidationError("Planning state must bind the exact review content.")


def _validate_planning_frozen_flag(frozen):
    if type(frozen) is not bool:
        raise ValidationError("Planning state must report its authenticated freeze state.")


@dataclass
class _PlanningReplayState:
    stream: str
    planning_revision: int | None = None
    review_content_sha256: str | None = None
    record_refs: dict[str, RecordRef] = None
    checkpoint: ReviewCheckpoint | None = None
    findings: dict[str, FindingLifecycleState] = None
    conflicts: list[ReviewConflict] = None
    event_ids: list[str] = None
    frozen: bool = False

    def __post_init__(self):
        self.record_refs = {} if self.record_refs is None else self.record_refs
        self.findings = {} if self.findings is None else self.findings
        self.conflicts = [] if self.conflicts is None else self.conflicts
        self.event_ids = [] if self.event_ids is None else self.event_ids


def _planning_replay_transition(event, transitions, stream):
    transition = transitions.get(event["event_sha256"])
    if transition is None:
        raise ValidationError("Every planning event needs its retained authenticated transition.")
    target = transition["target"]
    if (target.get("workflow_stream") != stream
            or target.get("expected_parent_revision") != event["revision"] - 1
            or target.get("expected_state_head_sha256") != event["parent_sha256"]):
        raise ValidationError("Stored planning authority must bind its exact event predecessor.")
    return transition


def _replay_planning_freeze(replay, event, transition):
    payload = event["payload"]
    if not isinstance(payload, Mapping):
        raise ValidationError("Stored freeze payload must use a typed object.")
    content = {key: value for key, value in payload.items() if key != "approval_content_sha256"}
    _validate_replay_freeze_target(replay, event, transition["target"], content)
    _validate_replay_freeze_closure(replay)
    replay.frozen = True
    replay.event_ids.append(event["event_sha256"])


def _validate_replay_freeze_target(replay, event, target, content):
    _validate_replay_freeze_status(replay)
    _validate_replay_freeze_authority(target)
    _validate_replay_freeze_content(replay, target, content)


def _validate_replay_freeze_status(replay):
    if replay.frozen or replay.planning_revision is None or replay.review_content_sha256 is None:
        raise ValidationError("Stored freeze must bind a current unfrozen plan.")


def _validate_replay_freeze_authority(target):
    if target.get("action") != "planning_freeze":
        raise ValidationError("Stored freeze needs authenticated planning-freeze authority.")


def _validate_replay_freeze_content(replay, target, content):
    if target.get("target_record_ref", {}).get("content_sha256") != replay.review_content_sha256:
        raise ValidationError("Stored freeze must target the exact current plan.")
    report_sha = None if replay.checkpoint is None else replay.checkpoint.report_set_sha256
    if target.get("report_set_sha256") != report_sha:
        raise ValidationError("Stored freeze must bind the exact current report set.")
    if review_content_sha256(content) != replay.review_content_sha256:
        raise ValidationError("Stored freeze content must reproduce the reviewed plan identity.")


def _validate_replay_freeze_closure(replay):
    if replay.checkpoint is None or not replay.checkpoint.complete:
        raise ValidationError("Stored freeze must bind five complete reviews.")
    if any(item.finding.severity in {"blocker", "major"}
           and item.state not in {"resolved", "superseded"}
           for item in replay.findings.values()):
        raise ValidationError("Stored freeze must close all material findings.")


def _replay_planning_update(replay, event, transition, event_types, store):
    event_type, payload, body, revision, content_sha, identity = _validate_replay_envelope(
        event, transition, event_types,
    )
    if event_type == "planning_revision":
        _replay_plan_revision(replay, revision, content_sha, body)
        return identity
    _require_replay_current_plan(replay, revision, content_sha)
    _replay_typed_review_event(replay, event_type, body, transition, store)
    _validate_replay_report_set(replay, transition["target"])
    return identity


def _validate_replay_envelope(event, transition, event_types):
    event_type, payload = event["event_type"], event["payload"]
    _validate_replay_event_type(event_type, payload, transition["target"], event_types)
    body, revision, content_sha = _replay_event_fields(payload)
    identity = _replay_event_identity(event_type, revision, content_sha, body)
    if payload.get("event_sha256") != identity:
        raise ValidationError("Stored planning event identity or revision is invalid.")
    return event_type, payload, body, revision, content_sha, identity


def _validate_replay_event_type(event_type, payload, target, event_types):
    if not isinstance(payload, Mapping) or event_type not in event_types:
        raise ValidationError("Stored planning history contains an unknown event shape.")
    if target.get("action") != "planning_update":
        raise ValidationError("Planning state transitions need authenticated planning-update authority.")
    if payload.get("event_schema") != "planning-event-v1" or payload.get("event_type") != event_type:
        raise ValidationError("Stored planning history must use its typed event schema.")


def _replay_event_fields(payload):
    body, revision, content_sha = payload.get("body"), payload.get("planning_revision"), payload.get("review_content_sha256")
    if type(revision) is not int or revision < 0:
        raise ValidationError("Stored planning event identity or revision is invalid.")
    if not _is_digest(content_sha) or not isinstance(body, Mapping):
        raise ValidationError("Stored planning event identity or revision is invalid.")
    return body, revision, content_sha


def _replay_event_identity(event_type, revision, content_sha, body):
    return context_identity_sha256("review_content", {
        "event_type": event_type, "planning_revision": revision,
        "review_content_sha256": content_sha, "body": body,
    })


def _replay_plan_revision(replay, revision, content_sha, body):
    if replay.planning_revision is not None and revision <= replay.planning_revision:
        raise ValidationError("Planning revisions must advance monotonically.")
    if body.get("review_content_sha256") != content_sha or body.get("revision") != revision:
        raise ValidationError("Stored plan event does not bind its compiled snapshot.")
    _validate_stored_snapshot_identity(body)
    replay.planning_revision, replay.review_content_sha256 = revision, content_sha
    replay.checkpoint = None
    replay.record_refs = _record_refs_from_snapshot(body)
    replay.findings.clear()
    replay.conflicts.clear()


def _record_refs_from_snapshot(body):
    return {item["id"]: RecordRef(
        item["id"], item["revision"], item["kind"], item["schema_version"], item["content_sha256"],
    ) for item in body["records"]}


def _require_replay_current_plan(replay, revision, content_sha):
    if replay.planning_revision != revision or replay.review_content_sha256 != content_sha:
        raise ValidationError("A planning event must bind the current plan revision.")


def _replay_typed_review_event(replay, event_type, body, transition, store):
    handlers = {
        "review_checkpoint_started": _replay_checkpoint,
        "review_report_recorded": _replay_report,
        "review_conflict_recorded": _replay_conflict,
        "finding_disposition_recorded": _replay_disposition,
        "finding_reopened": _replay_reopening,
    }
    handlers[event_type](replay, body, transition, store)


def _replay_checkpoint(replay, body, transition, store):
    checkpoint = _checkpoint_from_mapping(body["checkpoint"])
    if (checkpoint.revision != replay.planning_revision
            or checkpoint.review_content_sha256 != replay.review_content_sha256
            or checkpoint.kind != "planning_freeze"
            or transition["principal_id"] != checkpoint.candidate_author):
        raise ValidationError("A planning checkpoint must bind the current exact revision.")
    replay.checkpoint = checkpoint


def _replay_report(replay, body, transition, store):
    report = _report_from_mapping(body["report"])
    if replay.checkpoint is None or body.get("checkpoint_id") != replay.checkpoint.checkpoint_id:
        raise ValidationError("A report must attach to the current durable checkpoint.")
    if transition["principal_id"] != report.reviewer_id:
        raise ValidationError("Stored report reviewer must match authenticated event provenance.")
    evidence = tuple(report.evidence) + tuple(
        proof for finding in report.findings for proof in finding.evidence
    )
    _validate_evidence_references_by_refs(store, replay.record_refs, evidence)
    replay.checkpoint = replay.checkpoint.record(report)
    replay.findings.update({item.finding_id: FindingLifecycleState(item) for item in report.findings})


def _replay_conflict(replay, body, transition, store):
    conflict = _conflict_from_mapping(body["conflict"])
    if any(item not in replay.findings for item in conflict.finding_ids):
        raise ValidationError("A conflict must link retained checkpoint findings.")
    _validate_evidence_references_by_refs(store, replay.record_refs, conflict.evidence)
    replay.conflicts.append(conflict)


def _replay_disposition(replay, body, transition, store):
    disposition = _disposition_from_mapping(body["disposition"])
    current = replay.findings.get(disposition.finding_id)
    _validate_replay_disposition(replay, current, disposition, transition)
    _validate_evidence_references_by_refs(store, replay.record_refs, disposition.evidence)
    replay.findings[disposition.finding_id] = _apply_stored_disposition(current, disposition)


def _validate_replay_disposition(replay, current, disposition, transition):
    _validate_replay_disposition_binding(replay, current, disposition, transition)
    _validate_replay_disposition_duplicate(replay, disposition)
    _validate_replay_repair_independence(replay, disposition)


def _validate_replay_disposition_binding(replay, current, disposition, transition):
    if (current is None or disposition.input_sha256 != replay.review_content_sha256
            or transition["principal_id"] != disposition.actor_id):
        raise ValidationError("A disposition must link a retained finding.")


def _validate_replay_disposition_duplicate(replay, disposition):
    if disposition.duplicate_of is not None and disposition.duplicate_of not in replay.findings:
        raise ValidationError("A duplicate must link an existing original finding.")


def _validate_replay_repair_independence(replay, disposition):
    if (disposition.disposition == "repair" and replay.checkpoint is not None
            and disposition.actor_id == replay.checkpoint.candidate_author):
        raise ValidationError("The candidate author cannot approve their own material repair.")


def _replay_reopening(replay, body, transition, store):
    reopening = _reopening_from_mapping(body["reopening"])
    current = replay.findings.get(reopening.finding_id)
    if (current is None or current.state != "resolved"
            or current.prior_disposition_sha256 != reopening.prior_disposition_sha256
            or not (set(reopening.evidence) - set(current.prior_evidence))):
        raise ValidationError("A reopening must link the current retained disposition.")
    _validate_evidence_references_by_refs(store, replay.record_refs, reopening.evidence)
    replay.findings[reopening.finding_id] = FindingLifecycleState(
        current.finding, "reopened", current.prior_disposition_sha256,
        reopening_sha256=reopening.event_sha256, prior_evidence=current.prior_evidence,
    )


def _validate_replay_report_set(replay, target):
    expected = replay.checkpoint.report_set_sha256 if replay.checkpoint is not None else None
    if target.get("report_set_sha256") != expected:
        raise ValidationError("Stored planning authority must bind the exact current report set.")


def derive_parent_applicability(foundation: ProfileFoundationValidationV1,
                                records: Sequence[CanonicalRecord]) -> ParentApplicabilityV1:
    """Derive I from exact F refs and the versioned P1 parent rule."""
    by_id, refs = _validate_applicability_source(foundation, records)
    direct = foundation.direct_applicability_v2.results
    entries = []
    blockers = []
    rank = {"requirement": 0, "acceptance_criterion": 1, "scenario": 2, "user_journey": 3}
    effective: dict[str, bool | None] = {}
    normalized_edges = foundation.strict_links.edges
    for record in sorted(records, key=lambda item: (rank.get(item.kind, 0), item.id, item.revision)):
        entry, value, issues = _derive_record_applicability(
            record, by_id, direct, effective, normalized_edges,
        )
        entries.append(entry)
        effective[record.id] = value
        blockers.extend(issues)
    return ParentApplicabilityV1.create(
        rule_descriptor=PARENT_APPLICABILITY_RULE,
        rule_sha256=PARENT_APPLICABILITY_RULE_SHA256,
        foundation=foundation, entries=entries, blockers=blockers,
    )


def _validate_applicability_source(foundation, records):
    if not isinstance(foundation, ProfileFoundationValidationV1):
        raise ValidationError("P1 applicability needs a sealed P0 foundation.")
    by_id = {record.id: record for record in records}
    refs = {ref.id: ref for ref in foundation.record_refs}
    if set(by_id) != set(refs) or any(by_id[key].reference() != refs[key] for key in refs):
        raise ValidationError("P1 applicability needs the exact canonical records from F.")
    return by_id, refs


def _derive_record_applicability(record, by_id, direct, effective, normalized_edges):
    parent_ids, field = _applicability_parent_ids(record, normalized_edges)
    if not parent_ids:
        return _derive_parentless_applicability(record, field, direct)
    if len(parent_ids) != 1:
        return _derive_multiple_parent_applicability(record, parent_ids, field, by_id, direct)
    parent_id = parent_ids[0]
    parent = by_id.get(parent_id)
    if parent is None:
        return _derive_missing_parent_applicability(record, parent_id, direct)
    return _derive_linked_parent_applicability(record, parent, parent_id, direct, effective)


def _derive_parentless_applicability(record, field, direct):
    value = direct[record.id].value
    blockers = ()
    if record.kind in {"acceptance_criterion", "scenario", "user_journey"}:
        blockers = (f"missing_applicability_parent:{record.id}:{field}",)
    return ParentApplicabilityEntryV1(None, record.reference(), value), value, blockers


def _derive_multiple_parent_applicability(record, parent_ids, field, by_id, direct):
    selected = next((by_id[item] for item in sorted(parent_ids) if item in by_id), None)
    value = direct[record.id].value if selected is None else None
    entry = ParentApplicabilityEntryV1(
        None if selected is None else selected.reference(), record.reference(), value,
    )
    blocker = f"multiple_applicability_parents:{record.id}:{field}"
    return entry, None, (blocker,)


def _derive_missing_parent_applicability(record, parent_id, direct):
    entry = ParentApplicabilityEntryV1(None, record.reference(), direct[record.id].value)
    return entry, None, (f"missing_applicability_parent:{record.id}:{parent_id}",)


def _derive_linked_parent_applicability(record, parent, parent_id, direct, effective):
    value = _combine_applicability(effective.get(parent_id), direct[record.id].value)
    blockers = () if value is not None else (
        f"unknown_inherited_applicability:{record.id}:{parent_id}",
    )
    return ParentApplicabilityEntryV1(parent.reference(), record.reference(), value), value, blockers


def _applicability_parent_ids(record, normalized_edges):
    parent_relations = {
        "acceptance_criterion": ("requirement_ids", "criterion.requirement_ids.v1"),
        "scenario": ("criterion_ids", "scenario.criterion_ids.v1"),
        "user_journey": ("requirement_ids", "journey.requirement_ids.v1"),
    }
    parent_relation = parent_relations.get(record.kind)
    if parent_relation is None:
        return (), None
    field, relation_schema_id = parent_relation
    value = record.body.get(field, ())
    if not isinstance(value, (list, tuple)) or any(not isinstance(item, str) or not item for item in value):
        return ("<invalid>", "<invalid>"), field
    parent_ids = list(value)
    exact_source = record.reference()
    for edge in normalized_edges:
        if edge.relation_schema_id == relation_schema_id and edge.source == exact_source:
            parent_ids.append(edge.target.id)
    return tuple(dict.fromkeys(parent_ids)), field


def _combine_applicability(parent: bool | None, child: bool | None) -> bool | None:
    if parent is False or child is False:
        return False
    if parent is None or child is None:
        return None
    return True


def compile_planning_snapshot(records: Sequence[CanonicalRecord], legacy_edges: Sequence[GraphEdge], *, revision: int = 0,
                              semantic_edges: Sequence[GraphEdge] = (), target_inputs=None,
                              **validation_inputs) -> PlanningSnapshot:
    records, legacy_edges, semantic_edges = tuple(records), tuple(legacy_edges), tuple(semantic_edges)
    normalized_target_inputs = target_inputs or {}
    foundation = validate_profile_foundation_v1(
        records, legacy_edges, semantic_edges=semantic_edges,
        target_inputs=normalized_target_inputs, **validation_inputs,
    )
    inherited = derive_parent_applicability(foundation, records)
    manifest = resolve_obligation_manifest_v2(foundation, inherited)
    body = _review_content_body(records, legacy_edges, semantic_edges, normalized_target_inputs,
                                foundation, inherited, manifest)
    digest = review_content_sha256(body)
    return PlanningSnapshot(
        revision, records, legacy_edges, semantic_edges, normalized_target_inputs,
        foundation, inherited, manifest, digest, render_markdown(records),
    )


def reconstruct_planning_snapshot(source_payload: Mapping[str, Any], **validation_inputs) -> PlanningSnapshot:
    """Recompile a persisted source payload and require its exact review identity."""
    source_payload = json_value(source_payload)
    if (not isinstance(source_payload, Mapping)
            or not isinstance(source_payload.get("records"), list)
            or not isinstance(source_payload.get("legacy_edges"), list)
            or not isinstance(source_payload.get("semantic_edges"), list)
            or not isinstance(source_payload.get("target_inputs"), Mapping)):
        raise ValidationError("Planning source reconstruction needs the closed persisted snapshot fields.")
    records = []
    for item in source_payload["records"]:
        if not isinstance(item, Mapping) or set(item) != {
            "id", "revision", "kind", "schema_version", "body", "content_sha256",
        }:
            raise ValidationError("Planning source records use an invalid persisted identity.")
        record = CanonicalRecord(item["id"], item["revision"], item["kind"],
                                 item["schema_version"], item["body"])
        if record.content_sha256 != item["content_sha256"]:
            raise ValidationError("Planning source record digest does not match its persisted identity.")
        records.append(record)

    def edge_from_mapping(item):
        if not isinstance(item, Mapping) or set(item) != {
            "relation_schema_id", "source", "target", "properties", "edge_sha256",
        }:
            raise ValidationError("Planning source edges use an invalid persisted identity.")
        edge = GraphEdge(item["relation_schema_id"], RecordRef.from_value(item["source"]),
                         RecordRef.from_value(item["target"]), item["properties"])
        if edge.edge_sha256 != item["edge_sha256"]:
            raise ValidationError("Planning source edge digest does not match its persisted identity.")
        return edge

    snapshot = compile_planning_snapshot(
        tuple(records), tuple(edge_from_mapping(item) for item in source_payload["legacy_edges"]),
        revision=source_payload.get("revision"),
        semantic_edges=tuple(edge_from_mapping(item) for item in source_payload["semantic_edges"]),
        target_inputs=source_payload["target_inputs"], **validation_inputs,
    )
    if (snapshot.review_content_sha256 != source_payload.get("review_content_sha256")
            or _review_content_body(snapshot.records, snapshot.legacy_edges, snapshot.semantic_edges,
                                    snapshot.target_inputs, snapshot.foundation,
                                    snapshot.inherited_applicability, snapshot.manifest)
            != source_payload.get("review_content_body")):
        raise ValidationError(
            "Available compiler inputs do not reproduce the exact authenticated planning review identity."
        )
    return snapshot


def _review_content_body(records, legacy_edges, semantic_edges, target_inputs, foundation, inherited, manifest):
    return {
        "schema_version": "context-planning-v1",
        "records": [_record_mapping(item) for item in sorted(records, key=lambda row: row.id)],
        "legacy_edges": [_edge_mapping(item) for item in legacy_edges],
        "semantic_edges": [_edge_mapping(item) for item in semantic_edges],
        "target_inputs": json_value(target_inputs),
        "foundation_sha256": foundation.foundation_sha256,
        "parent_applicability_sha256": inherited.digest,
        "parent_applicability_rule_descriptor": json_value(PARENT_APPLICABILITY_RULE),
        "parent_applicability_rule_id": PARENT_APPLICABILITY_RULE["rule_id"],
        "parent_applicability_rule_sha256": PARENT_APPLICABILITY_RULE_SHA256,
        "resolved_obligation_manifest_v2_sha256": manifest.manifest_sha256,
        "p0_projection_policy_id": manifest.p0_policy_id,
        "p0_projection_policy_sha256": manifest.p0_policy_sha256,
        "p0_projection_policy": json_value(manifest.p0_policy),
        "prior_manifest_v1_sha256": foundation.generic_validation.obligations.digest,
        "record_set_sha256": foundation.record_set_sha256,
        "strict_graph_sha256": foundation.strict_graph_sha256,
        "target_snapshot_sha256": foundation.target_snapshot_sha256,
        "direct_applicability_v2_sha256": foundation.direct_applicability_v2.digest,
        "content_schema_sha256": foundation.content_completeness.registry_sha256,
        "content_completeness_sha256": foundation.content_completeness.digest,
        "relation_registry_sha256": foundation.strict_links.registry_sha256,
        "authority_snapshot_sha256": foundation.authority_snapshot_sha256,
        "authority_policy_sha256": foundation.authority_policy_sha256,
        "check_catalog_sha256": foundation.check_catalog_sha256,
        "coverage_inputs_sha256": foundation.coverage_inputs_sha256,
        "markdown_views": dict(render_markdown(records)),
    }


def readiness_for(snapshot: PlanningSnapshot, *, planning_state: PlanningState | None = None,
                  review_coverage: Mapping[str, bool] | None = None, open_questions=(),
                  environment_blockers=(), execution_blockers=()) -> PlanningReadiness:
    if not isinstance(snapshot, PlanningSnapshot):
        raise ValidationError("Readiness needs a compiled planning snapshot.")
    _validate_readiness_inputs(planning_state, review_coverage)
    values = {
        "structural_validity": _structural_readiness_blockers(snapshot),
        "source_authority": _authority_readiness_blockers(snapshot),
        "context_sufficiency": tuple(str(item) for item in open_questions),
        "review_coverage": _review_readiness_blockers(snapshot, planning_state),
        "environment_readiness": tuple(str(item) for item in environment_blockers),
        "execution_evidence": tuple(str(item) for item in execution_blockers),
    }
    return PlanningReadiness({
        name: ReadinessDimension(name, not blockers, tuple(sorted(set(blockers))))
        for name, blockers in values.items()
    })


def _validate_readiness_inputs(planning_state, review_coverage):
    if planning_state is not None and not isinstance(planning_state, PlanningState):
        raise ValidationError("Readiness can use only verified durable planning state.")
    if review_coverage is not None:
        raise ValidationError("Review readiness derives from pinned review reports, not caller booleans.")


def _structural_readiness_blockers(snapshot):
    generic = snapshot.foundation.generic_validation
    authority_codes = {item.code for item in generic.authority_findings}
    structural = tuple(f"{item.code}:{item.record_id or ''}" for item in generic.structural_findings)
    structural += tuple(f"{item.stage}:{item.code}:{item.record_id or ''}"
                        for item in snapshot.foundation.blockers
                        if item.stage in {"structure", "links", "content", "applicability"})
    structural += tuple(f"inherited_applicability:{item}"
                        for item in snapshot.inherited_applicability.blockers)
    manifest_structure = tuple(f"resolved_manifest:{item}" for item in snapshot.manifest.blockers
                               if item not in authority_codes)
    return structural + manifest_structure


def _authority_readiness_blockers(snapshot):
    generic = snapshot.foundation.generic_validation
    authority = tuple(f"{item.code}:{item.record_id or ''}" for item in generic.authority_findings)
    return authority + tuple(f"{item.stage}:{item.code}:{item.record_id or ''}"
                             for item in snapshot.foundation.blockers if item.stage == "authority")


def _review_readiness_blockers(snapshot, planning_state):
    checkpoint = None if planning_state is None else planning_state.checkpoint
    if checkpoint is None:
        return tuple(f"missing_review_role:{role}" for role in _REVIEW_ROLES)
    if (checkpoint.revision, checkpoint.review_content_sha256) != (
            snapshot.revision, snapshot.review_content_sha256):
        return ("stale_review_checkpoint",)
    blockers = tuple(f"incomplete_review_role:{role}" for role, complete in checkpoint.coverage.items() if not complete)
    if planning_state.unresolved_material_findings:
        blockers += tuple(f"unresolved_material_finding:{item}"
                          for item in planning_state.unresolved_material_findings)
    return blockers


def render_markdown(records: Sequence[CanonicalRecord]) -> Mapping[str, str]:
    """Render stable, record-linked Markdown views from canonical source records."""
    sections = {}
    for record in sorted(records, key=lambda item: (item.kind, item.id)):
        rows = sections.setdefault(record.kind, [])
        body = json_value(record.body)
        heading_value = body.get("title") or body.get("goal") or body.get("observable_outcome")
        if heading_value:
            heading = heading_value if isinstance(heading_value, str) else _markdown_value(heading_value)
        else:
            heading = record.id.replace("\n", " ")
        anchor = f"record-{record.content_sha256}"
        rows.extend((f"## {heading} {{#{anchor}}}", "", f"Record: `{record.id}@{record.revision}`", ""))
        for key in sorted(body):
            rows.append(f"- **{key}:** {_markdown_value(body[key])}")
        rows.append("")
    return {kind: "\n".join(lines).rstrip() + "\n" for kind, lines in sorted(sections.items())}


def _markdown_value(value):
    if isinstance(value, str):
        return value.replace("\n", " ")
    encoded = canonical_json(value).decode("utf-8").replace("`", "\\`")
    return f"`{encoded}`" if isinstance(value, (dict, list, tuple)) else encoded


def _record_mapping(record):
    return {"id": record.id, "revision": record.revision, "kind": record.kind,
            "schema_version": record.schema_version, "body": json_value(record.body),
            "content_sha256": record.content_sha256}


def _edge_mapping(edge):
    return {"relation_schema_id": edge.relation_schema_id,
            "source": edge.source.to_mapping(), "target": edge.target.to_mapping(),
            "properties": json_value(edge.properties), "edge_sha256": edge.edge_sha256}


def freeze_validation(snapshot: PlanningSnapshot, *, target_ref: RecordRef, planning_state=None,
                      source_inventory=(),
                      policy_sha256: str, catalog_sha256: str, target_inputs_sha256: str,
                      derivation_policy_sha256: str, validator_version: str) -> ValidatedPlanningFreeze:
    """Seal P1's exact content and manifest checks for AuthorityVerifier admission."""
    _validate_freeze_bindings(snapshot, target_ref, target_inputs_sha256, catalog_sha256,
                              derivation_policy_sha256, policy_sha256)
    report_set_sha256 = _validate_freeze_state(snapshot, planning_state)
    result_sha = context_identity_sha256("planning_freeze_request", {
        "review_content_sha256": snapshot.review_content_sha256,
        "target_ref": target_ref.to_mapping(),
        "foundation_sha256": snapshot.foundation.foundation_sha256,
        "parent_applicability_sha256": snapshot.inherited_applicability.digest,
        "parent_applicability_rule_sha256": PARENT_APPLICABILITY_RULE_SHA256,
        "manifest_sha256": snapshot.manifest.manifest_sha256,
        "prior_manifest_v1_sha256": snapshot.foundation.generic_validation.obligations.digest,
        "report_set_sha256": report_set_sha256,
        "planning_event_set_sha256": planning_state.event_set_sha256,
        "planning_event_head_sha256": planning_state.event_head_sha256,
    })
    return _seal_validated_planning_freeze(
        review_content_sha256=snapshot.review_content_sha256, target_ref=target_ref,
        source_inventory=tuple(source_inventory), graph_sha256=snapshot.foundation.strict_graph_sha256,
        manifest_sha256=snapshot.foundation.generic_validation.obligations.digest,
        policy_sha256=policy_sha256, catalog_sha256=catalog_sha256,
        target_inputs_sha256=target_inputs_sha256, derivation_policy_sha256=derivation_policy_sha256,
        validator_version=validator_version, validation_result_sha256=result_sha,
    )


def _validate_freeze_bindings(snapshot, target_ref, target_inputs, catalog, derivation, policy):
    _validate_freeze_binding_types(snapshot, target_ref)
    _validate_freeze_snapshot_claims(snapshot, target_ref, target_inputs, catalog, derivation)
    _validate_freeze_policy_binding(snapshot, policy)
    _validate_freeze_blockers(snapshot)


def _validate_freeze_binding_types(snapshot, target_ref):
    if not isinstance(snapshot, PlanningSnapshot) or not isinstance(target_ref, RecordRef):
        raise ValidationError("Freeze validation needs a compiled snapshot and exact bundle target.")


def _validate_freeze_policy_binding(snapshot, policy):
    if snapshot.foundation.authority_policy_sha256 is not None and policy != snapshot.foundation.authority_policy_sha256:
        raise ValidationError("Freeze policy must match the compiled source-authority policy.")


def _validate_freeze_blockers(snapshot):
    if snapshot.foundation.blockers or snapshot.inherited_applicability.blockers or snapshot.manifest.blockers:
        raise ValidationError("A blocked planning snapshot cannot enter freeze approval.")


def _validate_freeze_snapshot_claims(snapshot, target_ref, target_inputs, catalog, derivation):
    claims = (
        ((target_ref.kind, target_ref.content_sha256), ("bundle", snapshot.review_content_sha256),
         "The freeze target must pin the exact compiled review content."),
        (target_inputs, snapshot.foundation.target_snapshot_sha256,
         "Freeze target inputs must match the compiled foundation snapshot."),
        (catalog, snapshot.foundation.check_catalog_sha256,
         "Freeze check catalog must match the compiled foundation catalog."),
        (derivation, snapshot.manifest.p0_policy_sha256,
         "Freeze derivation policy must match the compiled P0 projection policy."),
    )
    _require_matching_freeze_claims(claims)


def _require_matching_freeze_claims(claims):
    for actual, expected, message in claims:
        if actual != expected:
            raise ValidationError(message)


def _validate_freeze_state(snapshot, planning_state):
    _validate_freeze_state_type(planning_state)
    _validate_freeze_checkpoint(planning_state)
    _validate_freeze_revision_binding(snapshot, planning_state)
    _validate_freeze_candidate_author(planning_state.checkpoint)
    _validate_freeze_findings(planning_state)
    return planning_state.checkpoint.report_set_sha256


def _validate_freeze_state_type(planning_state):
    if not isinstance(planning_state, PlanningState):
        raise ValidationError("Freeze needs verified durable planning state.")
    if planning_state.frozen:
        raise ValidationError("A planning revision can be frozen only once.")


def _validate_freeze_checkpoint(planning_state):
    checkpoint = planning_state.checkpoint
    if checkpoint is None or checkpoint.kind != "planning_freeze" or not checkpoint.complete:
        raise ValidationError("Freeze needs all five complete reviews for this planning revision.")


def _validate_freeze_revision_binding(snapshot, planning_state):
    checkpoint = planning_state.checkpoint
    if (checkpoint.revision, checkpoint.review_content_sha256,
            planning_state.planning_revision, planning_state.review_content_sha256) != (
            snapshot.revision, snapshot.review_content_sha256,
            snapshot.revision, snapshot.review_content_sha256):
        raise ValidationError("Freeze reviews must bind the exact planning revision and content.")


def _validate_freeze_candidate_author(checkpoint):
    if not checkpoint.candidate_author:
        raise ValidationError("Freeze reviews must identify the candidate author.")


def _validate_freeze_findings(planning_state):
    if planning_state.unresolved_material_findings:
        raise ValidationError("Freeze cannot close material findings without retained dispositions.")


def prepare_freeze_approval(snapshot: PlanningSnapshot, *, authority_verifier, target,
                            operation_id: str, planning_state=None, source_inventory=(), policy_sha256: str,
                            catalog_sha256: str, target_inputs_sha256: str,
                            derivation_policy_sha256: str, validator_version: str):
    """Prepare host approval for the exact compiled revision and authority target."""
    _validate_freeze_authority_target(snapshot, target, planning_state,
                                      policy_sha256, catalog_sha256, target_inputs_sha256)
    validated = freeze_validation(
        snapshot, target_ref=target.target_record_ref, source_inventory=source_inventory,
        planning_state=planning_state,
        policy_sha256=policy_sha256, catalog_sha256=catalog_sha256,
        target_inputs_sha256=target_inputs_sha256,
        derivation_policy_sha256=derivation_policy_sha256,
        validator_version=validator_version,
    )
    prepared = authority_verifier.prepare_planning_freeze(validated, target, operation_id=operation_id)
    payload = dict(_review_content_body(
        snapshot.records, snapshot.legacy_edges, snapshot.semantic_edges,
        snapshot.target_inputs, snapshot.foundation, snapshot.inherited_applicability,
        snapshot.manifest,
    ))
    payload["approval_content_sha256"] = prepared.approval_content_record.content_sha256
    return validated, prepared, payload


def _validate_freeze_authority_target(snapshot, target, planning_state, policy, catalog, target_inputs):
    from .authority import AuthorityTarget
    if not isinstance(snapshot, PlanningSnapshot) or not isinstance(planning_state, PlanningState):
        raise ValidationError("Planning freeze needs a compiled snapshot and verified durable state.")
    if not isinstance(target, AuthorityTarget) or target.action != "planning_freeze":
        raise ValidationError("Planning freeze needs a typed planning-freeze authority target.")
    source_refs = {record.reference() for record in snapshot.records if record.kind == "source"}
    if set(target.source_record_refs) != source_refs:
        raise ValidationError("The freeze target must include every exact source record.")
    prior_v1 = snapshot.foundation.generic_validation.obligations.digest
    exact_claims = (
        (target.prior_manifest_sha256, prior_v1, "prior V1 manifest identity"),
        (target.graph_binding_sha256, snapshot.foundation.strict_graph_sha256, "strict graph identity"),
        (target.policy_sha256, policy, "freeze policy"),
        (target.classification_context.target_snapshot_sha256, target_inputs, "target-input snapshot"),
        (target.classification_context.check_catalog_sha256, catalog, "check catalog"),
        (target.workflow_stream, planning_state.stream, "planning stream"),
        (target.expected_parent_revision, planning_state.event_revision, "planning revision"),
        (target.expected_state_head_sha256, planning_state.event_head_sha256, "planning head"),
        (target.report_set_sha256, planning_state.report_set_sha256, "review report set"),
    )
    for actual, expected, label in exact_claims:
        if actual != expected:
            raise ValidationError(f"The authority target must pin the exact {label}.")


def commit_planning_freeze(*, authority_verifier, target, receipt: Mapping[str, Any] | None = None,
                           operation_id: str, validated: ValidatedPlanningFreeze,
                           prepared_approval, payload: Mapping[str, Any], state_writes=()):
    """Commit one authenticated exact-target freeze through the verifier lease."""
    if target.action != "planning_freeze" or validated.target_ref != target.target_record_ref:
        raise ValidationError("The freeze target must match the sealed planning revision.")
    content = {key: value for key, value in payload.items() if key != "approval_content_sha256"}
    if review_content_sha256(content) != validated.review_content_sha256:
        raise ValidationError("Freeze payload must retain the exact reviewed content identity.")
    if not _nonblank(operation_id):
        raise ValidationError("Planning freeze needs an idempotent operation ID.")
    if receipt is None:
        receipt = authority_verifier.issue_planning_freeze_receipt(
            validated, target, prepared_approval, operation_id=operation_id,
            event_type="planning_freeze", payload=payload, state_writes=tuple(state_writes),
        )
    return authority_verifier.commit_transition(
        receipt, target, idempotency_key=operation_id,
        event_type="planning_freeze", payload=payload,
        state_writes=tuple(state_writes), validated_freeze=validated,
        prepared_approval=prepared_approval,
    )


class PlanningEventStore:
    """Commit source-bound plan revisions through the composed authority verifier."""

    EVENT_TYPES = frozenset({
        "planning_revision", "review_checkpoint_started", "review_report_recorded",
        "review_conflict_recorded", "finding_disposition_recorded", "finding_reopened",
    })

    def __init__(self, authority_verifier, stream: str):
        from .authority import AuthorityVerifier
        if not isinstance(authority_verifier, AuthorityVerifier) or not _nonblank(stream):
            raise ValidationError("Planning state needs the composed authority verifier and stream ID.")
        self.authority_verifier, self.stream = authority_verifier, stream

    def state(self) -> PlanningState:
        """Replay and validate the authenticated P1 event projection from genesis."""
        events = self.authority_verifier._store.events(self.stream)
        replay = _PlanningReplayState(self.stream)
        transitions = {item["event_sha256"]: item
                       for item in self.authority_verifier._store.authority_transitions()}
        for event in events:
            transition = _planning_replay_transition(event, transitions, self.stream)
            if replay.frozen:
                raise ValidationError("No planning update can follow an authenticated freeze.")
            event_type = event["event_type"]
            if event_type == "planning_freeze":
                _replay_planning_freeze(replay, event, transition)
            else:
                identity = _replay_planning_update(
                    replay, event, transition, self.EVENT_TYPES, self.authority_verifier._store,
                )
                replay.event_ids.append(identity)
        head = self.authority_verifier._store.read_head(self.stream)
        return _make_planning_state(
            self.stream, 0 if head is None else head.revision,
            None if head is None else head.event_sha256, replay.planning_revision,
            replay.review_content_sha256, replay.checkpoint,
            tuple(replay.findings.values()), tuple(replay.conflicts),
            context_identity_sha256("review_content", {"events": replay.event_ids}), replay.frozen,
        )

    def state_before_freeze(self) -> PlanningState:
        """Reconstruct the authenticated predecessor of a frozen stream."""
        state = self.state()
        if not state.frozen:
            raise ValidationError("A freeze predecessor needs an authenticated frozen stream.")
        events = self.authority_verifier._store.events(self.stream)
        if not events or events[-1]["event_type"] != "planning_freeze":
            raise ValidationError("The authenticated freeze must be the final event.")
        replay = _PlanningReplayState(self.stream)
        transitions = {item["event_sha256"]: item for item in self.authority_verifier._store.authority_transitions()}
        for event in events[:-1]:
            transition = _planning_replay_transition(event, transitions, self.stream)
            replay.event_ids.append(_replay_planning_update(
                replay, event, transition, self.EVENT_TYPES, self.authority_verifier._store,
            ))
        freeze_event = events[-1]
        return _make_planning_state(
            self.stream, freeze_event["revision"] - 1, freeze_event["parent_sha256"],
            replay.planning_revision, replay.review_content_sha256, replay.checkpoint,
            tuple(replay.findings.values()), tuple(replay.conflicts),
            context_identity_sha256("review_content", {"events": replay.event_ids}), False,
        )

    def source_snapshot_payload(self, *, require_frozen: bool = True) -> Mapping[str, Any]:
        """Return the exact source snapshot from authenticated replayed history."""
        state = self.state()
        if require_frozen and not state.frozen:
            raise ValidationError("Task context requires an authenticated frozen planning stream.")
        event = next((item for item in reversed(self.authority_verifier._store.events(self.stream))
                      if item.get("event_type") == "planning_revision"), None)
        if event is None or not isinstance(event.get("payload"), Mapping):
            raise ValidationError("The authenticated planning stream has no source snapshot.")
        payload = event["payload"]
        if (payload.get("event_schema") != "planning-event-v1"
                or payload.get("event_type") != "planning_revision"
                or payload.get("planning_revision") != state.planning_revision
                or payload.get("review_content_sha256") != state.review_content_sha256
                or not isinstance(payload.get("body"), Mapping)):
            raise ValidationError("The durable planning source does not match authenticated replay state.")
        return freeze_json(payload["body"])

    def append(self, snapshot: PlanningSnapshot, *, expected_revision: int, idempotency_key: str,
               receipt: Mapping[str, Any], target):
        prior = self.state()
        expected_head = -1 if prior.planning_revision is None else prior.planning_revision
        retry = self._stored_event(idempotency_key)
        if snapshot.revision <= expected_head and retry is None:
            raise ValidationError("A planning update must advance the source revision.")
        return self._commit("planning_revision", _planning_event_payload(snapshot), snapshot,
                            expected_revision, idempotency_key, receipt, target)

    def start_checkpoint(self, snapshot: PlanningSnapshot, checkpoint: ReviewCheckpoint, *,
                         expected_revision: int, idempotency_key: str, receipt, target):
        state = self.state()
        _require_current_snapshot(state, snapshot)
        if self._stored_event(idempotency_key) is not None:
            return self._commit("review_checkpoint_started", {"checkpoint": _checkpoint_mapping(checkpoint)},
                                snapshot, expected_revision, idempotency_key, receipt, target)
        if state.checkpoint is not None:
            raise ValidationError("A current planning checkpoint already exists for this revision.")
        actor = self.authority_verifier.verify(receipt, target, idempotency_key=idempotency_key)
        if (checkpoint.candidate_author != actor.principal_id
                or checkpoint.revision != snapshot.revision
                or checkpoint.review_content_sha256 != snapshot.review_content_sha256
                or checkpoint.kind != "planning_freeze" or checkpoint.reports):
            raise ValidationError("Checkpoint author and pinned revision must match admitted planning state.")
        return self._commit("review_checkpoint_started", {"checkpoint": _checkpoint_mapping(checkpoint)},
                            snapshot, expected_revision, idempotency_key, receipt, target)

    def record_report(self, snapshot: PlanningSnapshot, report: ReviewReport, *,
                      expected_revision: int, idempotency_key: str, receipt, target):
        state = self.state()
        _require_current_snapshot(state, snapshot)
        checkpoint = state.checkpoint
        if checkpoint is None:
            raise ValidationError("A review report needs a durable current checkpoint.")
        actor = self.authority_verifier.verify(receipt, target, idempotency_key=idempotency_key)
        if actor.principal_id != report.reviewer_id:
            raise ValidationError("The admitted reviewer must match the report reviewer identity.")
        _validate_evidence_references(self.authority_verifier._store, snapshot, report.evidence)
        if not set(_evidence_digests(report.evidence)) <= set(report.inspected_artifact_sha256s):
            raise ValidationError("Review evidence must appear in its inspected artifact identities.")
        updated = checkpoint.record(report)
        if updated == checkpoint:
            # Exact retries are still delegated to the durable idempotency check.
            pass
        return self._commit("review_report_recorded", {
            "checkpoint_id": checkpoint.checkpoint_id, "report": _report_mapping(report),
        }, snapshot, expected_revision, idempotency_key, receipt, target)

    def record_conflict(self, snapshot: PlanningSnapshot, conflict: ReviewConflict, *,
                        expected_revision: int, idempotency_key: str, receipt, target):
        state = self.state()
        _require_current_snapshot(state, snapshot)
        findings = {item.finding.finding_id for item in state.findings}
        if state.checkpoint is None or not set(conflict.finding_ids) <= findings:
            raise ValidationError("A conflict must link current durable findings.")
        _validate_evidence_references(self.authority_verifier._store, snapshot, conflict.evidence)
        return self._commit("review_conflict_recorded", {
            "conflict": _conflict_mapping(conflict),
        }, snapshot, expected_revision, idempotency_key, receipt, target)

    def record_disposition(self, snapshot: PlanningSnapshot, finding: PlanningFinding,
                           disposition: FindingDisposition, *, expected_revision: int,
                           idempotency_key: str, receipt, target):
        state = self.state()
        _require_current_snapshot(state, snapshot)
        if self._stored_event(idempotency_key) is not None:
            return self._commit("finding_disposition_recorded", {"disposition": _disposition_mapping(disposition)}, snapshot,
                                expected_revision, idempotency_key, receipt, target)
        actor = self.authority_verifier.verify(receipt, target, idempotency_key=idempotency_key)
        current = _validate_disposition_admission(state, snapshot, finding, disposition, actor, target)
        _validate_evidence_references(self.authority_verifier._store, snapshot, disposition.evidence)
        _apply_stored_disposition(current, disposition)
        return self._commit("finding_disposition_recorded", {
            "disposition": _disposition_mapping(disposition),
        }, snapshot, expected_revision, idempotency_key, receipt, target)

    def record_reopening(self, snapshot: PlanningSnapshot, reopening: FindingReopening, *,
                         expected_revision: int, idempotency_key: str, receipt, target):
        state = self.state()
        _require_current_snapshot(state, snapshot)
        if self._stored_event(idempotency_key) is not None:
            return self._commit("finding_reopened", {"reopening": _reopening_mapping(reopening)}, snapshot,
                                expected_revision, idempotency_key, receipt, target)
        current = next((item for item in state.findings if item.finding.finding_id == reopening.finding_id), None)
        if (current is None or current.state != "resolved"
                or current.prior_disposition_sha256 != reopening.prior_disposition_sha256
                or not (set(reopening.evidence) - set(current.prior_evidence))):
            raise ValidationError("A reopening must bind the current retained finding disposition.")
        _validate_evidence_references(self.authority_verifier._store, snapshot, reopening.evidence)
        return self._commit("finding_reopened", {
            "reopening": _reopening_mapping(reopening),
        }, snapshot, expected_revision, idempotency_key, receipt, target)

    def record(self, event_type: str, payload: Mapping[str, Any], *, expected_revision: int,
               idempotency_key: str, receipt: Mapping[str, Any], target,
               content_sha256: str):
        raise ValidationError("Planning records require their typed transition methods.")

    def _commit(self, event_type: str, body: Mapping[str, Any], snapshot: PlanningSnapshot,
                expected_revision: int, idempotency_key: str, receipt, target):
        _validate_planning_update_target(self.stream, snapshot, expected_revision, target)
        state = self.state()
        if event_type != "planning_revision":
            _require_current_snapshot(state, snapshot)
        prior_event = self._stored_event(idempotency_key)
        payload = _planning_typed_event(event_type, snapshot, body)
        if prior_event is not None:
            return self._commit_retry(prior_event, event_type, payload, receipt, target, idempotency_key)
        _validate_commit_head(state, expected_revision, target)
        _validate_commit_event_claims(state, event_type, body, target)
        return self.authority_verifier.commit_transition(
            receipt, target, idempotency_key=idempotency_key,
            event_type=event_type, payload=payload,
        )

    def _commit_retry(self, prior_event, event_type, payload, receipt, target, idempotency_key):
        if prior_event["event_type"] != event_type or prior_event["payload"] != payload:
            raise ValidationError("An idempotency key cannot be reused for changed planning content.")
        return self.authority_verifier.commit_transition(
            receipt, target, idempotency_key=idempotency_key,
            event_type=event_type, payload=payload,
        )

    def _stored_event(self, idempotency_key):
        return next((item for item in self.authority_verifier._store.events(self.stream)
                     if item["idempotency_key"] == idempotency_key), None)


def _validate_commit_head(state, expected_revision, target):
    if state.frozen:
        raise ValidationError("No planning update can follow an authenticated freeze.")
    if expected_revision != state.event_revision:
        raise ValidationError("Planning updates must use the current durable event revision.")
    if target.expected_state_head_sha256 != state.event_head_sha256:
        raise ValidationError("The authority target must pin the exact current planning head.")


def _validate_commit_event_claims(state, event_type, body, target):
    if event_type != "planning_revision":
        _validate_commit_report_set(state, event_type, body, target)
    prior_manifest_sha256 = body.get("prior_manifest_v1_sha256")
    if prior_manifest_sha256 is not None and target.prior_manifest_sha256 != prior_manifest_sha256:
        raise ValidationError("The authority target must retain the exact prior V1 manifest identity.")
    if event_type not in PlanningEventStore.EVENT_TYPES:
        raise ValidationError("Planning history needs a supported typed transition.")


def _validate_planning_update_target(stream, snapshot, expected_revision, target):
    from .authority import AuthorityTarget
    if not isinstance(target, AuthorityTarget) or target.action != "planning_update":
        raise ValidationError("Plan updates need an authenticated planning-update target.")
    if target.workflow_stream != stream or target.expected_parent_revision != expected_revision:
        raise ValidationError("The authority target must bind the exact plan stream and expected revision.")
    if (target.target_record_ref.kind != "bundle"
            or target.target_record_ref.content_sha256 != snapshot.review_content_sha256):
        raise ValidationError("The authority target must pin the exact compiled plan content.")


def _validate_disposition_admission(state, snapshot, finding, disposition, actor, target):
    current = next((item for item in state.findings if item.finding.finding_id == finding.finding_id), None)
    if current is None or current.finding != finding:
        raise ValidationError("A disposition must bind the exact retained finding.")
    _validate_disposition_actor(disposition, actor, target)
    _validate_disposition_adjudicator_actor(disposition, actor)
    _validate_disposition_input(disposition, snapshot)
    _validate_repair_author_actor(disposition, actor, state.checkpoint)
    return current


def _validate_disposition_actor(disposition, actor, target):
    if actor.principal_id != disposition.actor_id or target.delegation_id != disposition.authority_ref:
        raise ValidationError("Disposition actor and authority must match current authenticated admission.")


def _validate_disposition_adjudicator_actor(disposition, actor):
    if disposition.disposition in {"contest", "accept"} and disposition.adjudicator_id != actor.principal_id:
        raise ValidationError("A dispute must be decided by the admitted independent adjudicator.")


def _validate_disposition_input(disposition, snapshot):
    if disposition.input_sha256 != snapshot.review_content_sha256:
        raise ValidationError("A disposition must bind the exact current reviewed plan input.")


def _validate_repair_author_actor(disposition, actor, checkpoint):
    if (disposition.disposition == "repair" and checkpoint is not None
            and actor.principal_id == checkpoint.candidate_author):
        raise ValidationError("The candidate author cannot approve their own material repair.")


def _validate_commit_report_set(state, event_type, body, target):
    expected = _expected_commit_report_set(state, event_type, body)
    if target.report_set_sha256 != expected:
        raise ValidationError("The authority target must bind the exact current report set.")


def _expected_commit_report_set(state, event_type, body):
    if event_type == "review_checkpoint_started":
        return _checkpoint_from_mapping(body["checkpoint"]).report_set_sha256
    if event_type == "review_report_recorded":
        if state.checkpoint is None:
            raise ValidationError("A review report needs the current durable checkpoint.")
        return state.checkpoint.record(_report_from_mapping(body["report"])).report_set_sha256
    return state.report_set_sha256


class PlanningArtifactPublisher:
    """Publish canonical plan and Markdown artifacts through leased authority methods."""

    def __init__(self, authority_verifier, budget):
        from .authority import AuthorityVerifier
        from .storage import ProfileArtifactBudgetV1
        if not isinstance(authority_verifier, AuthorityVerifier) or not isinstance(budget, ProfileArtifactBudgetV1):
            raise ValidationError("Planning artifacts need the composed verifier and a typed profile budget.")
        self.authority_verifier, self.budget = authority_verifier, budget

    def publish(self, snapshot: PlanningSnapshot, *, operation_id: str) -> Mapping[str, Any]:
        if not isinstance(snapshot, PlanningSnapshot) or not _nonblank(operation_id):
            raise ValidationError("Artifact publication needs one compiled snapshot and operation ID.")
        from .identity import canonical_json
        references = {
            "canonical_plan": self.authority_verifier.write_profile_artifact(
                canonical_json(_planning_event_payload(snapshot)), "application/json",
                self.budget, operation_id=operation_id,
            ),
        }
        for kind, markdown in snapshot.markdown.items():
            references[f"markdown:{kind}"] = self.authority_verifier.write_profile_artifact(
                markdown.encode("utf-8"), "text/markdown", self.budget,
                operation_id=f"{operation_id}:{kind}",
            )
        return MappingProxyType(references)

    def read(self, reference, *, operation_id: str) -> bytes:
        return self.authority_verifier.read_profile_artifact(
            reference, self.budget, operation_id=operation_id,
        )


def _nonblank(value):
    return isinstance(value, str) and bool(value.strip())


def _is_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(
        character in "0123456789abcdef" for character in value
    )


def _planning_event_payload(snapshot):
    return {
        "revision": snapshot.revision,
        "review_content_sha256": snapshot.review_content_sha256,
        "review_content_body": _review_content_body(
            snapshot.records, snapshot.legacy_edges, snapshot.semantic_edges,
            snapshot.target_inputs, snapshot.foundation, snapshot.inherited_applicability,
            snapshot.manifest,
        ),
        "records": [_record_mapping(item) for item in sorted(snapshot.records, key=lambda item: item.id)],
        "legacy_edges": [_edge_mapping(item) for item in snapshot.legacy_edges],
        "semantic_edges": [_edge_mapping(item) for item in snapshot.semantic_edges],
        "target_inputs": json_value(snapshot.target_inputs),
        "foundation_sha256": snapshot.foundation.foundation_sha256,
        "parent_applicability_sha256": snapshot.inherited_applicability.digest,
        "parent_applicability_rule_descriptor": json_value(PARENT_APPLICABILITY_RULE),
        "parent_applicability_rule_sha256": PARENT_APPLICABILITY_RULE_SHA256,
        "p0_projection_policy": json_value(snapshot.manifest.p0_policy),
        "p0_projection_policy_sha256": snapshot.manifest.p0_policy_sha256,
        "resolved_obligation_manifest_v2_sha256": snapshot.manifest.manifest_sha256,
        "prior_manifest_v1_sha256": snapshot.foundation.generic_validation.obligations.digest,
        "markdown_views": dict(snapshot.markdown),
    }


def _planning_typed_event(event_type, snapshot, body):
    value = {
        "event_schema": "planning-event-v1", "event_type": event_type,
        "planning_revision": snapshot.revision,
        "review_content_sha256": snapshot.review_content_sha256,
        "body": json_value(body),
    }
    value["event_sha256"] = context_identity_sha256("review_content", {
        "event_type": event_type, "planning_revision": snapshot.revision,
        "review_content_sha256": snapshot.review_content_sha256,
        "body": json_value(body),
    })
    return value


def _require_current_snapshot(state: PlanningState, snapshot: PlanningSnapshot):
    if (state.planning_revision != snapshot.revision
            or state.review_content_sha256 != snapshot.review_content_sha256):
        raise ValidationError("The operation must bind the exact current durable plan revision.")


def _make_planning_state(stream, event_revision, event_head_sha256, planning_revision,
                         review_content_sha256_value, checkpoint, findings, conflicts,
                         event_set_sha256, frozen):
    provisional = PlanningState.__new__(PlanningState)
    for name, value in (
        ("stream", stream), ("event_revision", event_revision),
        ("event_head_sha256", event_head_sha256), ("planning_revision", planning_revision),
        ("review_content_sha256", review_content_sha256_value), ("checkpoint", checkpoint),
        ("findings", tuple(findings)), ("conflicts", tuple(conflicts)),
        ("event_set_sha256", event_set_sha256), ("frozen", frozen), ("_seal", None),
    ):
        object.__setattr__(provisional, name, value)
    seal = (_PLANNING_STATE_SEAL, _planning_state_sha256(provisional))
    return PlanningState(
        stream, event_revision, event_head_sha256, planning_revision,
        review_content_sha256_value, checkpoint, tuple(findings), tuple(conflicts),
        event_set_sha256, frozen, seal,
    )


def _planning_state_sha256(state):
    return context_identity_sha256("review_content", {
        "stream": state.stream, "event_revision": state.event_revision,
        "event_head_sha256": state.event_head_sha256,
        "planning_revision": state.planning_revision,
        "review_content_sha256": state.review_content_sha256,
        "checkpoint": None if state.checkpoint is None else _checkpoint_mapping(state.checkpoint),
        "findings": [{
            "finding": _finding_mapping(item.finding), "state": item.state,
            "prior_disposition_sha256": item.prior_disposition_sha256,
            "duplicate_of": item.duplicate_of, "reopening_sha256": item.reopening_sha256,
            "prior_evidence": list(item.prior_evidence),
        } for item in state.findings],
        "conflicts": [_conflict_mapping(item) for item in state.conflicts],
        "event_set_sha256": state.event_set_sha256, "frozen": state.frozen,
    })


def _evidence_digests(references):
    result = []
    for reference in references:
        if reference.startswith("artifact:"):
            result.append(reference.removeprefix("artifact:"))
        elif reference.startswith("record:"):
            result.append(reference.rsplit(":", 1)[1])
    return tuple(result)


def _validate_evidence_references(store, snapshot, references):
    if not references:
        raise ValidationError("Evidence must point to retained records or stored artifacts.")
    records = {item.id: item.reference() for item in snapshot.records}
    _validate_evidence_references_by_refs(store, records, references)


def _validate_evidence_references_by_refs(store, records, references):
    if not references:
        raise ValidationError("Evidence must point to retained records or stored artifacts.")
    for value in references:
        if value.startswith("artifact:"):
            _validate_artifact_reference(store, value)
        elif value.startswith("record:"):
            _validate_record_reference(records, value)
        else:
            raise ValidationError("Evidence must use retained record or artifact references.")


def _validate_artifact_reference(store, value):
    digest = value.removeprefix("artifact:")
    if not _is_digest(digest):
        raise ValidationError("Artifact evidence must use a full SHA-256 reference.")
    try:
        store.artifact_reference(digest)
    except Exception as exc:
        raise ValidationError("Artifact evidence must resolve to retained bytes.") from exc


def _validate_record_reference(records, value):
    reference = value.removeprefix("record:")
    try:
        record_id, revision, digest = _parse_record_evidence(reference)
    except (ValueError, IndexError) as exc:
        raise ValidationError("Record evidence must identify ID, revision, and digest.") from exc
    expected = records.get(record_id)
    if expected is None or (expected.revision, expected.content_sha256) != (revision, digest):
        raise ValidationError("Record evidence must match an exact current source record.")


def _parse_record_evidence(reference):
    record_id, revision_and_digest = reference.rsplit("@", 1)
    revision_text, digest = revision_and_digest.split(":", 1)
    return record_id, int(revision_text), digest


def _validate_stored_snapshot_identity(body):
    sources = body.get("records")
    if not isinstance(sources, (list, tuple)):
        raise ValidationError("Stored planning snapshots must retain their source records.")
    records = tuple(_canonical_record_from_mapping(item) for item in sources)
    if len(records) != len(sources) or any(
            record.content_sha256 != source.get("content_sha256")
            for record, source in zip(records, sources)):
        raise ValidationError("Stored plan records must preserve canonical record identities.")
    if body.get("revision") is None or not _is_digest(body.get("review_content_sha256")):
        raise ValidationError("Stored plan revisions must bind a complete review identity.")
    content_body = body.get("review_content_body")
    if not isinstance(content_body, Mapping) or review_content_sha256(content_body) != body["review_content_sha256"]:
        raise ValidationError("Stored planning content must reproduce its review SHA.")
    if content_body.get("records") != body.get("records"):
        raise ValidationError("Stored planning body must contain the exact source records.")


def _canonical_record_from_mapping(item):
    if not isinstance(item, Mapping):
        raise ValidationError("Stored plan records must use typed source mappings.")
    try:
        return CanonicalRecord(
            item["id"], item["revision"], item["kind"], item["schema_version"], item["body"],
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValidationError("Stored plan records must preserve canonical record fields.") from exc


def _finding_mapping(item: PlanningFinding):
    return {
        "finding_id": item.finding_id, "role": item.role, "reviewer_id": item.reviewer_id,
        "summary": item.summary, "severity": item.severity,
        "affected_record_ids": list(item.affected_record_ids), "criterion_ids": list(item.criterion_ids),
        "evidence": list(item.evidence), "closure_condition": item.closure_condition,
        "content_sha256": item.content_sha256, "state": item.state,
        "linked_finding_ids": list(item.linked_finding_ids),
    }


def _finding_from_mapping(value):
    if not isinstance(value, Mapping):
        raise ValidationError("Stored findings must use a typed object.")
    return PlanningFinding(
        value["finding_id"], value["role"], value["reviewer_id"], value["summary"],
        value["severity"], tuple(value["affected_record_ids"]), tuple(value["criterion_ids"]),
        tuple(value["evidence"]), value["closure_condition"], value["content_sha256"],
        value.get("state", "open"), tuple(value.get("linked_finding_ids", ())),
    )


def _report_mapping(item: ReviewReport):
    return {
        "assignment_id": item.assignment_id, "role": item.role, "reviewer_id": item.reviewer_id,
        "reviewed_revision": item.reviewed_revision,
        "review_content_sha256": item.review_content_sha256,
        "rubric_complete": item.rubric_complete, "interpretation": item.interpretation,
        "evidence": list(item.evidence), "omissions": list(item.omissions),
        "findings": [_finding_mapping(finding) for finding in item.findings],
        "report_sha256": item.report_sha256, "rubric_results": dict(item.rubric_results),
        "inspected_artifact_sha256s": list(item.inspected_artifact_sha256s),
    }


def _report_from_mapping(value):
    if not isinstance(value, Mapping):
        raise ValidationError("Stored reports must use a typed object.")
    report = ReviewReport(
        value["assignment_id"], value["role"], value["reviewer_id"],
        value["reviewed_revision"], value["review_content_sha256"],
        value["rubric_complete"], value["interpretation"], tuple(value["evidence"]),
        tuple(value["omissions"]), tuple(_finding_from_mapping(item) for item in value["findings"]),
        value["report_sha256"], value["rubric_results"],
        tuple(value["inspected_artifact_sha256s"]),
    )
    return report


def _checkpoint_mapping(item: ReviewCheckpoint):
    return {
        "checkpoint_id": item.checkpoint_id, "kind": item.kind,
        "revision": item.revision, "review_content_sha256": item.review_content_sha256,
        "candidate_author": item.candidate_author,
        "assignments": [{"role": value.role, "reviewer_id": value.reviewer_id,
                         "assignment_id": value.assignment_id} for value in item.assignments],
        "reports": [_report_mapping(value) for value in item.reports],
    }


def _checkpoint_from_mapping(value):
    if not isinstance(value, Mapping):
        raise ValidationError("Stored checkpoints must use a typed object.")
    assignments = tuple(ReviewAssignment(**dict(item)) for item in value["assignments"])
    reports = tuple(_report_from_mapping(item) for item in value.get("reports", ()))
    return ReviewCheckpoint(
        value["checkpoint_id"], value["kind"], value["revision"],
        value["review_content_sha256"], value["candidate_author"], assignments, reports,
    )


def _conflict_mapping(item: ReviewConflict):
    return {"conflict_id": item.conflict_id, "finding_ids": list(item.finding_ids),
            "proposition": item.proposition, "conflict_type": item.conflict_type,
            "evidence": list(item.evidence), "content_sha256": item.content_sha256}


def _conflict_from_mapping(value):
    return ReviewConflict(
        value["conflict_id"], tuple(value["finding_ids"]), value["proposition"],
        value["conflict_type"], tuple(value["evidence"]), value["content_sha256"],
    )


def _disposition_mapping(item: FindingDisposition):
    return {
        "finding_id": item.finding_id, "disposition": item.disposition,
        "actor_id": item.actor_id, "evidence": list(item.evidence),
        "authority_ref": item.authority_ref, "input_sha256": item.input_sha256,
        "adjudicator_id": item.adjudicator_id, "event_sha256": item.event_sha256,
        "finding_sha256": item.finding_sha256, "duplicate_of": item.duplicate_of,
        "repair_author_id": item.repair_author_id,
    }


def _disposition_from_mapping(value):
    return FindingDisposition(
        value["finding_id"], value["disposition"], value["actor_id"],
        tuple(value["evidence"]), value["authority_ref"], value["input_sha256"],
        value["adjudicator_id"], value["event_sha256"], value["finding_sha256"],
        value["duplicate_of"], value["repair_author_id"],
    )


def _reopening_mapping(item: FindingReopening):
    return {
        "finding_id": item.finding_id,
        "prior_disposition_sha256": item.prior_disposition_sha256,
        "reason": item.reason, "evidence": list(item.evidence),
        "affected_gate_ids": list(item.affected_gate_ids), "event_sha256": item.event_sha256,
    }


def _reopening_from_mapping(value):
    return FindingReopening(
        value["finding_id"], value["prior_disposition_sha256"], value["reason"],
        tuple(value["evidence"]), tuple(value["affected_gate_ids"]), value["event_sha256"],
    )


def _apply_stored_disposition(current: FindingLifecycleState,
                              disposition: FindingDisposition) -> FindingLifecycleState:
    return apply_disposition(current, disposition)
