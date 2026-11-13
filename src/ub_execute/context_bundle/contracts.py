"""Typed validation for canonical context records and mandatory coverage."""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from .errors import ValidationError
from .identity import (
    SERIALIZATION_PROFILE, CanonicalRecord, GraphEdge, RecordRef, edge_sha256, freeze_json,
    graph_binding_sha256, sha256_bytes, sha256_json,
)
from .storage import BundleStore


_KINDS = {
    "source", "domain_concept", "decision", "component", "contract", "workflow",
    "constraint", "requirement", "acceptance_criterion", "user_journey",
    "scenario", "task", "policy", "baseline", "review", "authority",
}
_OBLIGATION_KINDS = {"requirement", "acceptance_criterion", "user_journey", "scenario"}
_INFORMATIVE_KINDS = {"informative", "required"}
_REFERENCE_FIELDS = {
    "source_refs": {"source"}, "criterion_ids": {"acceptance_criterion"},
    "requirement_ids": {"requirement"}, "scenario_ids": {"scenario"},
    "task_ids": {"task"}, "depends_on": {"task"}, "context_refs": None,
    "required_context": None,
}


@dataclass(frozen=True)
class ContextOperation:
    """New-profile dispatcher label; it does not authorize the operation."""

    operation_id: str
    execution_profile: str
    state_namespace: str


@dataclass(frozen=True)
class ContextBundleContract:
    """Stable P0 boundary for profile identity, legacy isolation, and capture."""

    bundle_kind: str
    contract_version: int
    execution_profile: str
    serialization_profile: str
    state_namespace: str
    legacy_record_kind: str
    legacy_access: str
    capture_profile: str
    capture_unit: str
    capture_snapshots: tuple[str, ...]
    supplied_packet_artifact_required: bool
    host_adapter_required_for_complete_trace: bool
    out_of_band_policy: str
    complete_trace_claimed_without_host_adapter: bool
    operation_ids: tuple[str, ...]


CONTEXT_BUNDLE_CONTRACT = ContextBundleContract(
    bundle_kind="spec_relay_context_bundle",
    contract_version=1,
    execution_profile="context_acceptance_v1",
    serialization_profile=SERIALIZATION_PROFILE,
    state_namespace="context-v1",
    legacy_record_kind="run",
    legacy_access="read_only",
    capture_profile="checkpointed_edits_v1",
    capture_unit="durable_logical_edit",
    capture_snapshots=("before", "after"),
    supplied_packet_artifact_required=True,
    host_adapter_required_for_complete_trace=True,
    out_of_band_policy="gap_requires_reconciliation",
    complete_trace_claimed_without_host_adapter=False,
    operation_ids=("claim", "check", "review", "integrate", "complete"),
)


def require_context_operation(state_namespace: str, execution_profile: str, operation_id: str) -> ContextOperation:
    """Resolve the new-profile operation seam and reject legacy namespace use.

    Callers must derive these values from persisted admitted state and composition.
    This guard names the state boundary; it does not authenticate the caller,
    approve the action, or implement any operation transition.
    """
    contract = CONTEXT_BUNDLE_CONTRACT
    if state_namespace != contract.state_namespace or execution_profile != contract.execution_profile:
        raise ValidationError("This operation requires the isolated context-acceptance profile namespace.")
    if operation_id not in contract.operation_ids:
        raise ValidationError("The operation is not part of the context-acceptance profile contract.")
    return ContextOperation(operation_id, execution_profile, state_namespace)


@dataclass(frozen=True)
class Finding:
    code: str
    message: str
    record_id: str | None = None


@dataclass(frozen=True)
class ObligationManifest:
    required_ids: tuple[str, ...]
    applicable_scenario_ids: tuple[str, ...]
    owners: Mapping[str, str]
    evidence_mappings: Mapping[str, tuple[str, ...]]
    applicability: Mapping[str, bool | None]
    policy_version: str
    digest: str

    def __post_init__(self):
        object.__setattr__(self, "required_ids", tuple(self.required_ids))
        object.__setattr__(self, "applicable_scenario_ids", tuple(self.applicable_scenario_ids))
        object.__setattr__(self, "owners", MappingProxyType(dict(self.owners)))
        object.__setattr__(self, "evidence_mappings", MappingProxyType({key: tuple(value) for key, value in self.evidence_mappings.items()}))
        object.__setattr__(self, "applicability", MappingProxyType(dict(self.applicability)))


@dataclass(frozen=True)
class ClassificationProof:
    record_id: str
    record_revision: int
    record_sha256: str
    classification_target_sha256: str
    policy_sha256: str
    receipt_id: str
    workflow_stream: str
    event_sha256: str

    def __post_init__(self):
        if not _is_nonblank_text(self.record_id) or type(self.record_revision) is not int or self.record_revision < 1:
            raise ValidationError("Classification proof needs an exact record identity.")
        if not all(_is_digest_text(value) for value in (self.record_sha256, self.classification_target_sha256, self.policy_sha256, self.event_sha256)):
            raise ValidationError("Classification proof digests must be full lowercase SHA-256 values.")
        if not _is_nonblank_text(self.receipt_id) or not _is_nonblank_text(self.workflow_stream):
            raise ValidationError("Classification proof needs its receipt and workflow stream.")


@dataclass(frozen=True)
class VerifiedAuthorityIndex:
    """A store-loaded, provider-rechecked snapshot used for manifest derivation.

    It is not a capability. Every approval-dependent transition must request
    fresh current admission from its configured host provider.
    """

    proofs: Mapping[str, ClassificationProof]
    policy_sha256: str
    snapshot_sha256: str

    def __post_init__(self):
        proofs = dict(self.proofs)
        if not _is_digest_text(self.policy_sha256) or not _is_digest_text(self.snapshot_sha256):
            raise ValidationError("A verified authority snapshot needs current policy and snapshot digests.")
        if any(not isinstance(proof, ClassificationProof) for proof in proofs.values()):
            raise ValidationError("Authority snapshots contain typed classification proofs.")
        if any(key != proof.record_id or proof.policy_sha256 != self.policy_sha256 for key, proof in proofs.items()):
            raise ValidationError("Authority snapshot proof keys and policy identities must match.")
        expected_snapshot = sha256_json({
            "authority_index_version": "verified-authority-index-v1",
            "policy_sha256": self.policy_sha256,
            "proofs": [_classification_proof_mapping(proofs[key]) for key in sorted(proofs)],
        })
        if expected_snapshot != self.snapshot_sha256:
            raise ValidationError("Authority snapshot identity does not match its proof records.")
        object.__setattr__(self, "proofs", MappingProxyType(proofs))


def _classification_proof_mapping(proof):
    return {
        "record_id": proof.record_id, "record_revision": proof.record_revision,
        "record_sha256": proof.record_sha256,
        "classification_target_sha256": proof.classification_target_sha256,
        "policy_sha256": proof.policy_sha256, "receipt_id": proof.receipt_id,
        "workflow_stream": proof.workflow_stream, "event_sha256": proof.event_sha256,
    }


@dataclass(frozen=True)
class BundleValidation:
    findings: tuple[Finding, ...]
    obligations: ObligationManifest
    mode: str = "draft"

    @property
    def valid(self) -> bool:
        return not self.findings

    @property
    def freeze_ready(self) -> bool:
        # P0 validates foundations. Only the later profile gate can certify readiness.
        return False


def validate_bundle(
    records: Sequence[Mapping[str, Any]], *, mode: str, target_inputs: Mapping[str, Any] | None = None,
    declared_coverage: Mapping[str, Sequence[str]] | None = None,
    check_catalog: "CheckCatalog | None" = None,
    planned_coverage: Sequence["PlannedCoverage"] = (),
    observed_evidence: Sequence["ObservedCheck"] = (),
    edges: Sequence[GraphEdge] | None = None,
    authority_index: "VerifiedAuthorityIndex | None" = None,
) -> BundleValidation:
    """Check typed references, authority, requiredness, coverage, and task cycles.

    A missing obligation resolves to required. Only source-approved, independently
    reviewed records can declare informative status. Applicability uses only
    explicit equality predicates against the supplied versioned target values.
    """
    if mode not in {"draft", "canonical"}:
        raise ValidationError("Bundle validation mode must be explicit draft or canonical.")
    graph_findings = []
    graph_digest = None
    canonical_digests = None
    if mode == "canonical":
        if not isinstance(records, Sequence) or isinstance(records, (str, bytes)) or not all(isinstance(item, CanonicalRecord) for item in records):
            raise ValidationError("Canonical validation requires typed immutable records.")
        if not isinstance(edges, Sequence) or isinstance(edges, (str, bytes)) or not all(isinstance(item, GraphEdge) for item in edges):
            raise ValidationError("Canonical validation requires an exact typed edge set.")
        typed_records = tuple(records)
        typed_edges = tuple(edges)
        by_typed_id = {item.id: item for item in typed_records}
        if len(by_typed_id) != len(typed_records):
            raise ValidationError("Canonical record IDs must be unique.")
        graph_findings = _canonical_edge_findings(typed_records, typed_edges, by_typed_id)
        graph_digest = graph_binding_sha256(typed_records, _unique_edges(typed_edges))
        canonical_digests = {item.id: item.content_sha256 for item in typed_records}
        records = tuple(_canonical_record_mapping(item) for item in typed_records)
        edges = typed_edges
    _require_records(records)
    if target_inputs is not None and not isinstance(target_inputs, Mapping):
        raise ValidationError("Target inputs must be an object.")
    targets = dict(target_inputs or {})
    by_id, findings = _index_records(records)
    findings.extend(_validate_declared_coverage(declared_coverage, by_id))
    coverage, check_findings = _verified_check_coverage(check_catalog, planned_coverage, observed_evidence, by_id, targets)
    findings.extend(check_findings)
    digests = _record_digests(by_id, findings)
    findings.extend(_validate_record_links(by_id, digests))
    state = _collect_obligations(by_id, targets, coverage, findings, authority_index, canonical_digests)
    findings.extend(_check_coverage(state.required, state.applicable_scenarios, by_id, coverage))
    findings.extend(_check_source_authority(by_id))
    findings.extend(_check_task_cycles(by_id))
    manifest = _obligation_manifest(state)
    if graph_digest is not None:
        manifest_body = {
            "policy_version": manifest.policy_version, "required_ids": manifest.required_ids,
            "applicable_scenario_ids": manifest.applicable_scenario_ids, "owners": manifest.owners,
            "evidence_mappings": manifest.evidence_mappings, "applicability": manifest.applicability,
            "graph_binding_sha256": graph_digest,
        }
        manifest = ObligationManifest(
            manifest.required_ids, manifest.applicable_scenario_ids, manifest.owners,
            manifest.evidence_mappings, manifest.applicability, manifest.policy_version,
            sha256_json(manifest_body),
        )
    return BundleValidation(tuple(graph_findings + findings), manifest, mode)


@dataclass
class _ObligationState:
    required: set[str]
    applicable_scenarios: set[str]
    owners: dict[str, str]
    evidence: dict[str, tuple[str, ...]]
    applicability: dict[str, bool | None]


def _require_records(records):
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise ValidationError("Bundle records must be a sequence of objects.")


def _index_records(records):
    findings = []
    by_id = {}
    for record in records:
        if not isinstance(record, Mapping):
            findings.append(Finding("record_shape", "Every record must be an object."))
            continue
        record_id = record.get("id")
        if not isinstance(record_id, str) or not record_id.strip():
            findings.append(Finding("record_id", "Every record needs a stable ID."))
            continue
        if record_id in by_id:
            findings.append(Finding("duplicate_id", "Record IDs must be unique.", record_id))
            continue
        by_id[record_id] = record
        _check_record_header(record_id, record, findings)
    return by_id, findings


def _check_record_header(record_id, record, findings):
    kind = record.get("kind")
    if not isinstance(kind, str) or kind not in _KINDS:
        findings.append(Finding("record_kind", "Record kind is not supported.", record_id))
    revision = record.get("revision")
    if type(revision) is not int or revision < 1:
        findings.append(Finding("record_revision", "Record revision must be a positive integer.", record_id))


def _record_digests(by_id, findings):
    digests = {}
    for record_id, record in by_id.items():
        actual = sha256_json({key: value for key, value in record.items() if key != "content_digest"})
        digests[record_id] = actual
        declared = record.get("content_digest")
        if declared is not None and declared != actual:
            findings.append(Finding("record_digest_mismatch", "Record content does not match its declared digest.", record_id))
    return digests


def _validate_record_links(by_id, digests):
    findings = []
    for record_id, record in by_id.items():
        findings.extend(_check_references(record_id, record, by_id, digests))
    findings.extend(_check_requirement_criterion_links(by_id))
    return findings


def _check_requirement_criterion_links(by_id):
    return _check_reciprocal_links(
        by_id,
        "requirement",
        "criterion_ids",
        "acceptance_criterion",
        "requirement_ids",
    ) + _check_reciprocal_links(
        by_id,
        "acceptance_criterion",
        "requirement_ids",
        "requirement",
        "criterion_ids",
    )


def _check_reciprocal_links(by_id, source_kind, source_field, target_kind, target_field):
    findings = []
    for source_id, source in by_id.items():
        if source.get("kind") != source_kind:
            continue
        for target_id in _ids(source, source_field):
            target = by_id.get(target_id)
            if target is None or target.get("kind") != target_kind:
                continue
            if source_id not in _ids(target, target_field):
                criterion_id = source_id if source_kind == "acceptance_criterion" else target_id
                findings.append(Finding("requirement_criterion_link", "Requirement and criterion links must be reciprocal.", criterion_id))
    return findings


def _collect_obligations(by_id, targets, coverage, findings, authority_index=None, canonical_digests=None):
    state = _ObligationState(set(), set(), {}, {}, {})
    for record_id, record in by_id.items():
        _collect_one_obligation(record_id, record, by_id, targets, coverage, findings, state, authority_index, canonical_digests)
    return state


def _collect_one_obligation(record_id, record, by_id, targets, coverage, findings, state, authority_index, canonical_digests):
    kind = record.get("kind")
    if not isinstance(kind, str) or kind not in _OBLIGATION_KINDS:
        return
    if not _is_required(record_id, kind, record, by_id, findings, authority_index, canonical_digests):
        return
    state.required.add(record_id)
    if kind == "acceptance_criterion":
        _collect_criterion(record_id, record, by_id, coverage, findings, state)
    elif kind == "requirement" and not _ids(record, "criterion_ids"):
        findings.append(Finding("missing_criteria", "Every in-scope requirement needs acceptance criteria.", record_id))
    elif kind == "scenario":
        _collect_scenario(record_id, record, targets, findings, state)
    elif kind == "user_journey":
        _collect_journey(record_id, record, coverage, findings, state)


def _collect_journey(record_id, record, coverage, findings, state):
    scenarios = tuple(_ids(record, "scenario_ids"))
    checks = tuple(_ids_from_coverage(coverage.get(record_id, ())))
    state.evidence[record_id] = scenarios + checks
    if not scenarios:
        findings.append(Finding("missing_scenario_coverage", "Every required user journey needs scenario coverage.", record_id))


def _is_required(record_id, kind, record, by_id, findings, authority_index=None, canonical_digests=None):
    obligation = record.get("obligation", "required")
    if not isinstance(obligation, str) or obligation not in _INFORMATIVE_KINDS:
        findings.append(Finding("obligation_value", "Obligation must be required or informative.", record_id))
        return True
    return _is_informative_required(record_id, kind, obligation, record, by_id, findings, authority_index, canonical_digests)


def _is_informative_required(record_id, kind, obligation, record, by_id, findings, authority_index=None, canonical_digests=None):
    inherited = _is_inherited_required(record_id, kind, by_id, authority_index, canonical_digests)
    if obligation == "informative" and inherited:
        findings.append(Finding("inherited_obligation", "An informative child cannot override an inherited required obligation.", record_id))
        return True
    if obligation == "informative":
        if not _has_informative_authority(record_id, record, authority_index, canonical_digests):
            findings.append(Finding("informative_authority", "Informative classification needs approved source authority and independent intent review.", record_id))
            return True
        return False
    return True


def _has_informative_authority(record_id, record, authority_index, canonical_digests=None):
    if not isinstance(authority_index, VerifiedAuthorityIndex):
        return False
    reference = authority_index.proofs.get(record_id)
    if reference is None:
        return False
    return (
        reference.record_revision == record.get("revision")
        and reference.record_sha256 == (canonical_digests or {}).get(record_id, _raw_record_digest(record))
        and reference.policy_sha256 == authority_index.policy_sha256
    )


def _raw_record_digest(record):
    return sha256_json({key: value for key, value in record.items() if key != "content_digest"})


def _collect_criterion(record_id, record, by_id, coverage, findings, state):
    _collect_criterion_owner(record_id, record, by_id, findings, state)
    _collect_observable_evidence(record_id, record, coverage, findings, state)
    if not _ids(record, "requirement_ids"):
        findings.append(Finding("criterion_requirement", "Every criterion must link to a requirement.", record_id))


def _collect_criterion_owner(record_id, record, by_id, findings, state):
    owner = record.get("accountable_task")
    if not _is_accountable_task(owner, by_id):
        findings.append(Finding("missing_owner", "Every criterion needs an accountable task.", record_id))
    else:
        state.owners[record_id] = owner
        _check_task_trace(record_id, record, by_id[owner], findings)


def _is_accountable_task(owner, by_id):
    # Record IDs are already checked for non-blank text before graph validation.
    if not isinstance(owner, str):
        return False
    task = by_id.get(owner)
    return task is not None and task.get("kind") == "task"


def _collect_observable_evidence(record_id, record, coverage, findings, state):
    mappings = tuple(_ids(record, "scenario_ids"))
    state.evidence[record_id] = mappings + tuple(_ids_from_coverage(coverage.get(record_id, ())))
    if not mappings and not coverage.get(record_id):
        findings.append(Finding("missing_scenario_coverage", "Every required criterion needs a scenario or declared observable check.", record_id))


def _validate_declared_coverage(declared, by_id):
    if declared is None:
        return []
    if not isinstance(declared, Mapping):
        return [Finding("coverage_shape", "Declared coverage must map record IDs to observable check IDs.")]
    return [
        finding
        for record_id, checks in declared.items()
        for finding in _coverage_entry_findings(record_id, checks, by_id)
    ]


def _coverage_entry_findings(record_id, checks, by_id):
    findings = []
    normalized_id = record_id if isinstance(record_id, str) else None
    if not _is_coverage_target(record_id, by_id):
        findings.append(Finding("coverage_unknown_criterion", "Declared coverage must name a known criterion or user journey.", normalized_id))
    if not _valid_coverage_checks(checks):
        findings.append(Finding("coverage_shape", "Coverage entries must be non-empty observable check IDs.", normalized_id))
    elif _is_coverage_target(record_id, by_id):
        findings.append(Finding("unverified_coverage", "Declared labels are not immutable check definitions or current observations.", normalized_id))
    return findings


def _is_coverage_target(record_id, by_id):
    if not isinstance(record_id, str):
        return False
    record = by_id.get(record_id)
    if record is None:
        return False
    kind = record.get("kind")
    return isinstance(kind, str) and kind in {"acceptance_criterion", "user_journey"}


def _valid_coverage_checks(checks):
    if not isinstance(checks, Sequence):
        return False
    if isinstance(checks, (str, bytes)):
        return False
    if not checks:
        return False
    return all(_is_nonblank_check(item) for item in checks)


def _is_nonblank_check(item):
    return isinstance(item, str) and bool(item.strip())


def _check_task_trace(criterion_id, criterion, task, findings):
    task_id = task.get("id")
    linked_criteria = _ids(task, "criterion_ids")
    linked_requirements = set(_ids(task, "requirement_ids"))
    criterion_requirements = set(_ids(criterion, "requirement_ids"))
    if criterion_id not in linked_criteria or not criterion_requirements <= linked_requirements:
        findings.append(Finding("task_criterion_link", "The accountable task must link to its criterion and requirement.", task_id))


def _collect_scenario(record_id, record, targets, findings, state):
    result = _applicable(record.get("applicability"), targets)
    state.applicability[record_id] = result
    if result is True:
        state.applicable_scenarios.add(record_id)
    elif result is None:
        findings.append(Finding("unknown_applicability", "Scenario applicability is unknown for the target.", record_id))


def _check_coverage(required, applicable_scenarios, by_id, coverage):
    findings = []
    for record_id in required:
        record = by_id[record_id]
        kind = record.get("kind")
        linked = _ids(record, "scenario_ids")
        if kind == "acceptance_criterion":
            findings.extend(_applicability_coverage_findings(record_id, linked, applicable_scenarios, coverage, checks_can_satisfy=True))
            findings.extend(_criterion_scenario_backlinks(record_id, linked, by_id))
            continue
        if kind == "user_journey":
            findings.extend(_applicability_coverage_findings(record_id, linked, applicable_scenarios, coverage, checks_can_satisfy=False))
    return findings


def _applicability_coverage_findings(record_id, linked, applicable_scenarios, coverage, checks_can_satisfy):
    has_applicable_scenario = any(item in applicable_scenarios for item in linked)
    if linked and not has_applicable_scenario and (not checks_can_satisfy or not coverage.get(record_id)):
        return [Finding("inapplicable_scenario_coverage", "No declared scenario applies to the current target.", record_id)]
    return []


def _criterion_scenario_backlinks(criterion_id, linked, by_id):
    findings = []
    for scenario_id in linked:
        if scenario_id in by_id and criterion_id not in _ids(by_id[scenario_id], "criterion_ids"):
            findings.append(Finding("scenario_backlink", "Scenario coverage must link back to its criterion.", scenario_id))
    return findings


def _obligation_manifest(state):
    body = {
        "policy_version": "obligation-manifest-v1",
        "required_ids": tuple(sorted(state.required)),
        "applicable_scenario_ids": tuple(sorted(state.applicable_scenarios)),
        "owners": state.owners,
        "evidence_mappings": state.evidence,
        "applicability": state.applicability,
    }
    return ObligationManifest(
        required_ids=body["required_ids"],
        applicable_scenario_ids=body["applicable_scenario_ids"],
        owners=state.owners,
        evidence_mappings=state.evidence,
        applicability=state.applicability,
        policy_version="obligation-manifest-v1",
        digest=sha256_json(body),
    )


def _ids(record: Mapping[str, Any], field: str) -> tuple[str, ...]:
    value = record.get(field, ())
    if isinstance(value, str):
        return (value,)
    if isinstance(value, bytes) or not isinstance(value, Sequence):
        return ()
    return tuple(ref_id for item in value if (ref_id := _reference_id(item)) is not None)


def _reference_id(item):
    if isinstance(item, str):
        return item
    if not isinstance(item, Mapping):
        return None
    ref_id = item.get("id")
    if isinstance(ref_id, str):
        return ref_id
    return None


def _ids_from_coverage(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, bytes) or not isinstance(value, Sequence):
        return ()
    return tuple(item for item in value if _is_nonblank_text(item))


def _is_nonblank_text(value):
    return isinstance(value, str) and bool(value.strip())


def _check_references(record_id, record, by_id, record_digests):
    findings = []
    for field, allowed_kinds in _REFERENCE_FIELDS.items():
        findings.extend(_check_reference_field(record_id, field, record.get(field, ()), allowed_kinds, by_id, record_digests))
    return findings


def _check_reference_field(record_id, field, raw, allowed_kinds, by_id, record_digests):
    if isinstance(raw, str):
        raw = (raw,)
    if isinstance(raw, bytes):
        return [Finding("reference_shape", f"{field} must contain references.", record_id)] if raw else []
    if not isinstance(raw, Sequence):
        return [Finding("reference_shape", f"{field} must contain references.", record_id)] if raw else []
    findings = []
    for item in raw:
        findings.extend(_check_reference_item(record_id, field, item, allowed_kinds, by_id, record_digests))
    return findings


def _check_reference_item(record_id, field, item, allowed_kinds, by_id, record_digests):
    ref_id = item.get("id") if isinstance(item, Mapping) else item
    target = by_id.get(ref_id) if isinstance(ref_id, str) else None
    if target is None:
        return [Finding("dangling_reference", f"{field} contains an unresolved reference.", record_id)]
    findings = []
    target_kind = target.get("kind")
    if allowed_kinds and (not isinstance(target_kind, str) or target_kind not in _KINDS or target_kind not in allowed_kinds):
        findings.append(Finding("wrong_reference_kind", f"{field} refers to the wrong record kind.", record_id))
    if isinstance(item, Mapping):
        findings.extend(_check_reference_revision(record_id, item, target))
        findings.extend(_check_reference_digest(record_id, item, ref_id, record_digests))
    return findings


def _check_reference_revision(record_id, reference, target):
    revision = reference.get("revision")
    if revision is not None and revision != target.get("revision"):
        return [Finding("stale_reference", "Reference revision does not match the target record.", record_id)]
    return []


def _check_reference_digest(record_id, reference, ref_id, record_digests):
    digest = reference.get("digest")
    if digest is not None and digest != record_digests[ref_id]:
        return [Finding("wrong_reference_digest", "Reference digest does not match target content.", record_id)]
    return []


def _check_source_authority(by_id):
    sources = _source_record_ids(by_id)
    return _source_status_findings(by_id, sources) + _normative_source_findings(by_id, sources)


def _source_record_ids(by_id):
    return {record_id for record_id, record in by_id.items() if record.get("kind") == "source"}


def _source_status_findings(by_id, sources):
    findings = []
    for source_id in sources:
        authority = by_id[source_id].get("authority")
        status = authority.get("decision_status") if isinstance(authority, Mapping) else None
        if not _approved_source_status(status):
            findings.append(Finding("source_authority_status", "Source authority needs an approved or accepted decision status.", source_id))
    return findings


def _approved_source_status(status):
    return isinstance(status, str) and status in {"approved", "accepted"}


def _normative_source_findings(by_id, sources):
    findings = []
    for record_id, record in by_id.items():
        if _needs_source_authority(record) and not _has_source_link(record, sources):
            findings.append(Finding("missing_source_authority", "Normative records need source authority.", record_id))
    return findings


def _needs_source_authority(record):
    kind = record.get("kind")
    if not isinstance(kind, str):
        return False
    return kind in {"requirement", "contract", "decision", "constraint"}


def _has_source_link(record, sources):
    return bool(set(_ids(record, "source_refs")) & sources)


def _is_inherited_required(record_id, kind, by_id, authority_index=None, canonical_digests=None):
    """Return true when a required parent links to this record."""
    return any(_parent_is_required(parent, by_id, authority_index, canonical_digests) for parent in _required_parents(record_id, kind, by_id))


def _required_parents(record_id, kind, by_id):
    if kind == "acceptance_criterion":
        return (
            parent for parent in by_id.values()
            if _criterion_parent_links(record_id, parent, by_id)
        )
    if kind == "scenario":
        return (
            parent for parent in by_id.values()
            if _scenario_parent_links(record_id, parent)
        )
    return ()


def _scenario_parent_links(record_id, parent):
    parent_kind = parent.get("kind")
    if not isinstance(parent_kind, str) or parent_kind not in {"acceptance_criterion", "user_journey"}:
        return False
    return record_id in _ids(parent, "scenario_ids")


def _criterion_parent_links(record_id, parent, by_id):
    if parent.get("kind") != "requirement":
        return False
    criterion = by_id[record_id]
    parent_lists_child = record_id in _ids(parent, "criterion_ids")
    child_lists_parent = parent.get("id") in _ids(criterion, "requirement_ids")
    return parent_lists_child or child_lists_parent


def _parent_is_required(parent, by_id, authority_index=None, canonical_digests=None):
    parent_id = parent.get("id")
    parent_obligation = parent.get("obligation", "required")
    if parent_obligation != "informative":
        return True
    return not _has_informative_authority(parent_id, parent, authority_index, canonical_digests)


def _applicable(predicate, target_inputs):
    if predicate in (None, {}):
        return True
    if not isinstance(predicate, Mapping):
        return None
    equals = predicate.get("equals", {})
    if not isinstance(equals, Mapping):
        return None
    if not equals:
        return None
    return _equals_applicability(equals, target_inputs)


def _equals_applicability(equals, target_inputs):
    unknown = False
    for key, expected in equals.items():
        if key not in target_inputs:
            unknown = True
        elif target_inputs[key] != expected:
            return False
    return None if unknown else True


def _check_task_cycles(by_id):
    graph = _task_graph(by_id)
    findings = _dangling_task_findings(graph)
    findings.extend(_cycle_findings(graph))
    return findings


def _task_graph(by_id):
    return {record_id: _ids(record, "depends_on") for record_id, record in by_id.items() if record.get("kind") == "task"}


def _dangling_task_findings(graph):
    return [
        Finding("dangling_task_dependency", "Task dependency is unresolved.", task_id)
        for task_id, parents in graph.items()
        if any(parent not in graph for parent in parents)
    ]


def _cycle_findings(graph):
    findings = []
    visiting: set[str] = set()
    visited: set[str] = set()
    for task_id in graph:
        _visit_task(task_id, graph, visiting, visited, findings)
    return findings


def _visit_task(task_id, graph, visiting, visited, findings):
    if task_id in visiting:
        findings.append(Finding("task_cycle", "Task dependency graph contains a cycle.", task_id))
        return
    if task_id in visited:
        return
    visiting.add(task_id)
    for parent in graph.get(task_id, ()):
        if parent in graph:
            _visit_task(parent, graph, visiting, visited, findings)
    visiting.remove(task_id)
    visited.add(task_id)


@dataclass(frozen=True)
class ArtifactReference:
    digest: str
    media_type: str
    byte_length: int

    def __post_init__(self):
        if not _is_digest_text(self.digest) or not _is_nonblank_text(self.media_type) or type(self.byte_length) is not int or self.byte_length < 0:
            raise ValidationError("Artifact references need a digest, media type, and byte length.")


@dataclass(frozen=True)
class SourceArtifact:
    raw_sha256: str
    locator: str
    byte_length: int
    spans: tuple[tuple[int, int], ...]
    artifact_ref: ArtifactReference

    def __post_init__(self):
        _validate_source_artifact(self)

    @classmethod
    def from_bytes(cls, raw: bytes, *, locator: str, artifact_store: BundleStore, spans: Sequence[tuple[int, int]] = ()):
        if not isinstance(raw, bytes) or not isinstance(locator, str) or not locator.strip() or not isinstance(artifact_store, BundleStore):
            raise ValidationError("Source provenance needs raw bytes and a stable locator.")
        normalized = _source_spans(spans, len(raw))
        if normalized is None:
            raise ValidationError("Source byte spans must fall within the raw source bytes.")
        digest = artifact_store.put_artifact(raw, "application/octet-stream")
        return cls(digest, locator, len(raw), normalized, ArtifactReference(digest, "application/octet-stream", len(raw)))


@dataclass(frozen=True)
class NormalizedSourceDerivative:
    derivative_sha256: str
    parent_raw_sha256: str
    transform_id: str
    transform_version: str
    artifact_ref: ArtifactReference

    def __post_init__(self):
        if not _is_digest_text(self.derivative_sha256) or not _is_digest_text(self.parent_raw_sha256):
            raise ValidationError("Source derivatives need exact parent and content digests.")
        if not _is_nonblank_text(self.transform_id) or not _is_nonblank_text(self.transform_version):
            raise ValidationError("Source transforms need stable ID and version fields.")
        if not isinstance(self.artifact_ref, ArtifactReference) or self.artifact_ref.digest != self.derivative_sha256:
            raise ValidationError("Derivative artifact reference does not match its identity.")


def normalized_source_derivative(source: SourceArtifact, content: bytes, *, transform_id: str, transform_version: str, artifact_store: BundleStore):
    if not isinstance(source, SourceArtifact) or not isinstance(content, bytes) or not isinstance(artifact_store, BundleStore):
        raise ValidationError("A normalized derivative must bind a source artifact and output bytes.")
    read_source_artifact(artifact_store, source)
    if not all(isinstance(item, str) and item.strip() for item in (transform_id, transform_version)):
        raise ValidationError("Source transforms need stable ID and version fields.")
    digest = artifact_store.put_artifact(content, "application/octet-stream")
    ref = ArtifactReference(digest, "application/octet-stream", len(content))
    return NormalizedSourceDerivative(digest, source.raw_sha256, transform_id, transform_version, ref)


def read_source_artifact(artifact_store: BundleStore, source: SourceArtifact) -> bytes:
    if not isinstance(artifact_store, BundleStore) or not isinstance(source, SourceArtifact):
        raise ValidationError("Source retrieval requires a typed artifact and store.")
    content = artifact_store.read_artifact(source.artifact_ref.digest)
    if len(content) != source.byte_length or sha256_bytes(content) != source.raw_sha256:
        raise ValidationError("Stored source bytes do not match the immutable source reference.")
    return content


def read_normalized_derivative(artifact_store: BundleStore, derivative: NormalizedSourceDerivative) -> bytes:
    if not isinstance(artifact_store, BundleStore) or not isinstance(derivative, NormalizedSourceDerivative):
        raise ValidationError("Derivative retrieval requires a typed artifact and store.")
    content = artifact_store.read_artifact(derivative.artifact_ref.digest)
    if sha256_bytes(content) != derivative.derivative_sha256 or len(content) != derivative.artifact_ref.byte_length:
        raise ValidationError("Stored derivative bytes do not match their immutable reference.")
    return content


def _validate_source_artifact(source):
    if not isinstance(source.raw_sha256, str) or len(source.raw_sha256) != 64:
        raise ValidationError("Source artifacts need a full raw-byte SHA-256.")
    if not isinstance(source.locator, str) or not source.locator.strip() or type(source.byte_length) is not int or source.byte_length < 0:
        raise ValidationError("Source artifacts need a locator and byte length.")
    if not isinstance(source.artifact_ref, ArtifactReference) or source.artifact_ref.digest != source.raw_sha256 or source.artifact_ref.byte_length != source.byte_length:
        raise ValidationError("Source artifact reference does not match raw provenance.")
    spans = _source_spans(source.spans, source.byte_length)
    if spans is None:
        raise ValidationError("Source byte spans must be immutable valid offset pairs.")
    object.__setattr__(source, "spans", spans)


def _source_spans(spans, byte_length):
    if not isinstance(spans, Sequence) or isinstance(spans, (str, bytes)):
        return None
    pairs = []
    for span in spans:
        if not isinstance(span, Sequence) or isinstance(span, (str, bytes)) or len(span) != 2:
            return None
        start, end = span
        if type(start) is not int or type(end) is not int or start < 0 or end < start or end > byte_length:
            return None
        pairs.append((start, end))
    return tuple(pairs)


@dataclass(frozen=True)
class CheckDefinition:
    id: str
    revision: int
    content_sha256: str
    check_type: str
    owner: str
    requirement_ids: tuple[str, ...]
    criterion_ids: tuple[str, ...]
    profile: str
    applicability: Mapping[str, Any]

    @classmethod
    def create(cls, *, id, revision, check_type, owner, requirement_ids, criterion_ids, profile, applicability):
        values = (id, revision, "0" * 64, check_type, owner, tuple(requirement_ids), tuple(criterion_ids), profile, applicability)
        provisional = object.__new__(cls)
        for name, value in zip(("id", "revision", "content_sha256", "check_type", "owner", "requirement_ids", "criterion_ids", "profile", "applicability"), values):
            object.__setattr__(provisional, name, freeze_json(value) if name == "applicability" else value)
        digest = check_definition_sha256(provisional)
        return cls(id, revision, digest, check_type, owner, tuple(requirement_ids), tuple(criterion_ids), profile, applicability)

    def __post_init__(self):
        if not _is_nonblank_text(self.id) or type(self.revision) is not int or self.revision < 1:
            raise ValidationError("Check definitions need a stable ID and positive revision.")
        if not all(_is_nonblank_text(item) for item in (self.check_type, self.owner, self.profile)):
            raise ValidationError("Check definitions need a type, owner, and profile.")
        object.__setattr__(self, "requirement_ids", tuple(self.requirement_ids))
        object.__setattr__(self, "criterion_ids", tuple(self.criterion_ids))
        object.__setattr__(self, "applicability", freeze_json(self.applicability))
        if not _is_digest_text(self.content_sha256) or self.content_sha256 != check_definition_sha256(self):
            raise ValidationError("Check definition SHA does not match its immutable content.")


@dataclass(frozen=True)
class CheckCatalog:
    definitions: tuple[CheckDefinition, ...]

    def __post_init__(self):
        if not isinstance(self.definitions, Sequence) or isinstance(self.definitions, (str, bytes)):
            raise ValidationError("Check catalogs need a sequence of immutable definitions.")
        object.__setattr__(self, "definitions", tuple(self.definitions))
        if not all(isinstance(item, CheckDefinition) for item in self.definitions):
            raise ValidationError("Check catalogs contain immutable definitions.")
        ids = [item.id for item in self.definitions]
        if len(ids) != len(set(ids)):
            raise ValidationError("Check catalog IDs must be unique.")

    @property
    def content_sha256(self):
        entries = sorted((item.id, item.revision, item.content_sha256) for item in self.definitions)
        return sha256_json({"catalog_version": "check-catalog-v1", "definitions": entries})


@dataclass(frozen=True)
class PlannedCoverage:
    criterion_id: str
    check_ids: tuple[str, ...]

    def __post_init__(self):
        if not isinstance(self.check_ids, Sequence) or isinstance(self.check_ids, (str, bytes)):
            raise ValidationError("Planned check IDs need a sequence.")
        object.__setattr__(self, "check_ids", tuple(self.check_ids))


@dataclass(frozen=True)
class ObservedCheck:
    check_id: str
    revision: int
    content_sha256: str
    outcome: str
    evidence_sha256: str


def check_definition_sha256(definition):
    if not isinstance(definition, CheckDefinition):
        raise ValidationError("Check definition identity requires a typed definition.")
    return sha256_json({
        "identity_version": "check-definition-v1", "id": definition.id,
        "revision": definition.revision, "check_type": definition.check_type,
        "owner": definition.owner, "requirement_ids": definition.requirement_ids,
        "criterion_ids": definition.criterion_ids, "profile": definition.profile,
        "applicability": definition.applicability,
    })


def _verified_check_coverage(catalog, planned, observed, by_id, targets):
    findings = []
    coverage = {}
    if catalog is not None and not isinstance(catalog, CheckCatalog):
        findings.append(Finding("check_catalog_shape", "Current checks need an immutable check catalog."))
    definitions = {item.id: item for item in catalog.definitions} if isinstance(catalog, CheckCatalog) else {}
    observed_keys, evidence_findings = _index_observed_evidence(observed)
    findings.extend(evidence_findings)
    if not isinstance(planned, Sequence) or isinstance(planned, (str, bytes)):
        return coverage, findings + [Finding("planned_check_shape", "Planned coverage must be a sequence of typed check bindings.")]
    for plan in planned:
        if not isinstance(plan, PlannedCoverage) or plan.criterion_id not in by_id:
            findings.append(Finding("planned_check_target", "Planned checks must target a known required criterion.", getattr(plan, "criterion_id", None)))
            continue
        for check_id in plan.check_ids:
            result = _check_one_planned_check(check_id, plan.criterion_id, definitions, by_id, targets, observed_keys)
            findings.extend(result)
            if not result and by_id[plan.criterion_id].get("kind") == "acceptance_criterion":
                coverage.setdefault(plan.criterion_id, []).append(check_id)
    return {key: tuple(values) for key, values in coverage.items()}, findings


def _index_observed_evidence(observed):
    grouped = {}
    findings = []
    if not isinstance(observed, Sequence) or isinstance(observed, (str, bytes)):
        return {}, [Finding("invalid_check_evidence", "Current observations must be a sequence.")]
    for item in observed:
        if not isinstance(item, ObservedCheck):
            findings.append(Finding("invalid_check_evidence", "Current execution evidence must use the typed observation contract."))
            continue
        key = (item.check_id, item.revision, item.content_sha256)
        if not _is_nonblank_text(item.check_id) or type(item.revision) is not int or item.revision < 1:
            findings.append(Finding("invalid_check_evidence", "Observed checks need an exact ID and positive revision."))
            continue
        if not _is_digest_text(item.content_sha256) or not _is_digest_text(item.evidence_sha256) or not isinstance(item.outcome, str) or item.outcome not in {"passed", "failed", "blocked"}:
            findings.append(Finding("invalid_check_evidence", "Observed check identity, result, and evidence digest must be valid."))
            continue
        grouped.setdefault(key, []).append(item)
    accepted = {}
    for key, items in grouped.items():
        distinct = {(item.outcome, item.evidence_sha256) for item in items}
        if len(distinct) != 1:
            findings.append(Finding("conflicting_check_evidence", "One pinned check cannot have conflicting current observations.", key[0]))
        else:
            accepted[key] = items[0]
    return accepted, findings


def _check_one_planned_check(check_id, criterion_id, definitions, by_id, targets, observed):
    definition = definitions.get(check_id)
    if definition is None:
        return [Finding("unknown_check", "A planned check must resolve to an immutable catalog definition.", criterion_id)]
    criterion = by_id[criterion_id]
    req_ids = set(_ids(criterion, "requirement_ids"))
    valid_digest = _is_digest_text(definition.content_sha256)
    valid_revision = type(definition.revision) is int and definition.revision > 0
    if not valid_revision or not valid_digest:
        return [Finding("check_identity", "Check definitions need an exact revision and SHA-256.", criterion_id)]
    if definition.profile != CONTEXT_BUNDLE_CONTRACT.execution_profile or not _is_nonblank_text(definition.owner):
        return [Finding("check_contract", "Check profile and owner must be explicit.", criterion_id)]
    owner = by_id.get(definition.owner)
    if owner is None or owner.get("kind") != "task" or definition.owner != criterion.get("accountable_task"):
        return [Finding("check_ownership", "The planned check owner must be the criterion's accountable task.", criterion_id)]
    if criterion_id not in definition.criterion_ids or not req_ids <= set(definition.requirement_ids):
        return [Finding("check_ownership", "The planned check does not own the criterion and its requirements.", criterion_id)]
    if _applicable(definition.applicability, targets) is False:
        return [Finding("inapplicable_check", "The planned check does not apply to this target.", criterion_id)]
    evidence = observed.get((check_id, definition.revision, definition.content_sha256))
    if evidence is None:
        return [Finding("unobserved_check", "A planned check is not current execution evidence.", criterion_id)]
    if evidence.outcome != "passed" or not _is_digest_text(evidence.evidence_sha256):
        return [Finding("invalid_check_evidence", "Check evidence must record a passed outcome and immutable evidence SHA.", criterion_id)]
    return []


def _is_digest_text(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


_RELATIONS = {
    ("requirement", "criterion_ids"): ("acceptance_criterion", "requirement.criterion_ids.v1"),
    ("requirement", "source_refs"): ("source", "requirement.source_refs.v1"),
    ("acceptance_criterion", "requirement_ids"): ("requirement", "criterion.requirement_ids.v1"),
    ("acceptance_criterion", "scenario_ids"): ("scenario", "criterion.scenario_ids.v1"),
    ("acceptance_criterion", "accountable_task"): ("task", "criterion.accountable_task.v1"),
    ("scenario", "criterion_ids"): ("acceptance_criterion", "scenario.criterion_ids.v1"),
    ("user_journey", "scenario_ids"): ("scenario", "journey.scenario_ids.v1"),
    ("task", "requirement_ids"): ("requirement", "task.requirement_ids.v1"),
    ("task", "criterion_ids"): ("acceptance_criterion", "task.criterion_ids.v1"),
    ("task", "depends_on"): ("task", "task.depends_on.v1"),
}
_RELATION_TARGETS = {
    "source_refs": ("source", "source_refs"),
    "criterion_ids": ("acceptance_criterion", "criterion_ids"),
    "requirement_ids": ("requirement", "requirement_ids"),
    "scenario_ids": ("scenario", "scenario_ids"),
    "task_ids": ("task", "task_ids"),
    "depends_on": ("task", "depends_on"),
    "context_refs": (None, "context_refs"),
    "required_context": (None, "required_context"),
}
for _kind in _KINDS:
    for _field, (_target_kind, _suffix) in _RELATION_TARGETS.items():
        _RELATIONS.setdefault((_kind, _field), (_target_kind, f"{_kind}.{_suffix}.v1"))


def validate_graph_bundle(
    records: Sequence[CanonicalRecord], edges: Sequence[GraphEdge], *, mode: str,
    target_inputs: Mapping[str, Any] | None = None,
    check_catalog: "CheckCatalog | None" = None,
    planned_coverage: Sequence["PlannedCoverage"] = (),
    observed_evidence: Sequence["ObservedCheck"] = (),
    authority_index: VerifiedAuthorityIndex | None = None,
) -> BundleValidation:
    """Validate one canonical graph with obligations, authority, checks and task DAG."""
    return validate_bundle(
        records, mode=mode, edges=edges, target_inputs=target_inputs,
        check_catalog=check_catalog, planned_coverage=planned_coverage,
        observed_evidence=observed_evidence, authority_index=authority_index,
    )


def _canonical_record_mapping(record):
    reserved = {"id", "revision", "kind", "schema_version", "content_digest"}
    if reserved.intersection(record.body):
        raise ValidationError("Canonical record identity fields cannot be repeated inside the body.")
    return {**record.body, "id": record.id, "revision": record.revision, "kind": record.kind}


def _canonical_edge_findings(records, edges, by_id):
    expected = {}
    findings = []
    for source in records:
        for (kind, field), (target_kind, relation) in _RELATIONS.items():
            if source.kind == kind:
                derived, errors = _declared_edges(source, field, target_kind, relation, by_id)
                findings.extend(errors)
                for identity, edge in derived.items():
                    if identity in expected:
                        findings.append(Finding("duplicate_declared_reference", "Record schema relationships must not repeat a target.", source.id))
                    expected[identity] = edge
    actual = {}
    for edge in edges:
        key = _edge_identity(edge)
        if key in actual:
            findings.append(Finding("duplicate_edge", "Graph edges must be unique."))
            continue
        actual[key] = edge
        findings.extend(_edge_endpoint_findings(edge, by_id, expected))
    for identity in expected.keys() - actual.keys():
        findings.append(Finding("missing_edge", "A schema-declared relationship has no exact graph edge.", expected[identity].source.id))
    return findings


def _unique_edges(edges):
    unique = {}
    for edge in edges:
        unique.setdefault(_edge_identity(edge), edge)
    return tuple(unique.values())


def _declared_edges(source, field, target_kind, relation, by_id):
    edges = {}
    findings = []
    for target_id in _ids(source.body, field):
        target = by_id.get(target_id)
        if target is None:
            findings.append(Finding("dangling_reference", "A schema-declared graph relationship has no record target.", source.id))
        elif target_kind is not None and target.kind != target_kind:
            findings.append(Finding("wrong_reference_kind", "A schema-declared graph relationship targets the wrong record kind.", source.id))
        else:
            edge = GraphEdge(relation, source.reference(), target.reference(), {})
            identity = _edge_identity(edge)
            if identity in edges:
                findings.append(Finding("duplicate_declared_reference", "Record relationship declarations cannot repeat an exact target.", source.id))
            else:
                edges[identity] = edge
    return edges, findings


def _edge_endpoint_findings(edge, by_id, expected):
    source = by_id.get(edge.source.id)
    target = by_id.get(edge.target.id)
    if source is None or target is None:
        return [Finding("orphan_edge", "Every graph edge endpoint must resolve to a canonical record.")]
    if source.kind != edge.source.kind or target.kind != edge.target.kind:
        return [Finding("wrong_target_kind", "Graph edge kind does not match its canonical endpoint.")]
    if source.revision != edge.source.revision or target.revision != edge.target.revision:
        return [Finding("stale_target_revision", "Graph edges must pin current record revisions.")]
    if source.content_sha256 != edge.source.content_sha256 or target.content_sha256 != edge.target.content_sha256:
        return [Finding("wrong_target_digest", "Graph edge digest does not match canonical record bytes.")]
    if _edge_identity(edge) not in expected:
        return [Finding("extra_edge", "Graph contains a relationship not declared by record schema.")]
    return []


def _edge_identity(edge):
    return edge.relation_schema_id, edge.source.id, edge.target.id, edge_sha256(edge)


def _empty_obligation_manifest(graph_digest):
    body = {"policy_version": "obligation-manifest-v1", "required_ids": (), "applicable_scenario_ids": (), "owners": {}, "evidence_mappings": {}, "applicability": {}, "graph_binding_sha256": graph_digest}
    return ObligationManifest((), (), {}, {}, {}, "obligation-manifest-v1", sha256_json(body))
