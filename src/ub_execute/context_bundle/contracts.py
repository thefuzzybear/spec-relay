"""Typed validation for canonical context records and mandatory coverage."""

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from .errors import DigestMismatchError, ValidationError
from .identity import (
    SERIALIZATION_PROFILE, CanonicalRecord, ClassificationContext, GraphEdge, RecordRef,
    RawSourceIdentity, classification_target_sha256_for, context_identity_sha256,
    edge_sha256, freeze_json, graph_binding_sha256, json_value, sha256_bytes,
    target_snapshot_sha256,
)
from .storage import BundleStore


_KINDS = {
    "source", "domain_concept", "decision", "component", "contract", "workflow",
    "constraint", "requirement", "acceptance_criterion", "user_journey",
    "scenario", "task", "policy", "baseline", "review", "authority",
    "repository_anchor", "open_question",
}
_AUTHORITY_INDEX_SEAL = object()
_OBLIGATION_KINDS = {"requirement", "acceptance_criterion", "user_journey", "scenario"}
_INFORMATIVE_KINDS = {"informative", "required"}
DIRECT_APPLICABILITY_VERSION = "direct-applicability-v1"
CONTENT_SCHEMA_VERSION = "spec-relay-content-v1"
_REFERENCE_FIELDS = {
    "source_refs": {"source"}, "criterion_ids": {"acceptance_criterion"},
    "requirement_ids": {"requirement"}, "scenario_ids": {"scenario"},
    "task_ids": {"task"}, "depends_on": {"task"}, "context_refs": None,
    "required_context": None,
}

# Every validator finding has one closed semantic owner. This map is part of
# the public result contract; a new finding must be classified before use.
_FINDING_CATEGORY = {
    "record_shape": "structural", "record_id": "structural", "record_kind": "structural",
    "record_revision": "structural", "record_digest_mismatch": "structural",
    "reference_shape": "structural", "dangling_reference": "structural",
    "wrong_reference_kind": "structural", "wrong_reference_digest": "structural",
    "stale_reference": "structural", "duplicate_declared_reference": "structural",
    "duplicate_id": "structural", "duplicate_edge": "structural", "extra_edge": "structural",
    "orphan_edge": "structural", "missing_edge": "structural", "wrong_target_kind": "structural",
    "stale_target_revision": "structural", "wrong_target_digest": "structural",
    "requirement_criterion_link": "structural", "scenario_backlink": "structural",
    "criterion_requirement": "structural", "task_criterion_link": "structural",
    "dangling_task_dependency": "structural", "task_cycle": "structural",
    "obligation_value": "structural", "inherited_obligation": "structural", "missing_owner": "structural",
    "source_authority_status": "authority", "source_authority_unverified": "authority",
    "missing_source_authority": "authority", "informative_authority": "authority",
    "check_catalog_shape": "coverage", "conflicting_check_evidence": "coverage",
    "coverage_shape": "coverage", "coverage_unknown_criterion": "coverage",
    "check_contract": "coverage", "check_ownership": "coverage", "inapplicable_check": "coverage",
    "inapplicable_scenario_coverage": "coverage", "missing_criteria": "coverage",
    "missing_scenario_coverage": "coverage", "planned_check_shape": "coverage",
    "planned_check_target": "coverage", "invalid_check_evidence": "coverage",
    "unverified_coverage": "coverage", "unknown_check": "coverage", "unobserved_check": "coverage",
    "untrusted_check_observation": "coverage", "stale_check_pin": "coverage",
    "unknown_applicability": "coverage", "unknown_check_applicability": "coverage",
}


def _include_unresolved_authority(findings, unresolved):
    findings, unresolved = tuple(findings), tuple(unresolved)
    if not all(isinstance(finding, Finding) for finding in unresolved):
        raise ValidationError("Unresolved authority entries must be validation findings.")
    return findings + tuple(finding for finding in unresolved if finding not in findings), unresolved


def _partition_validation_findings(findings):
    categories = {"structural": [], "authority": [], "coverage": []}
    for finding in findings:
        if not isinstance(finding, Finding):
            raise ValidationError("Bundle findings must use the immutable Finding type.")
        try:
            category = _FINDING_CATEGORY[finding.code]
        except (KeyError, TypeError) as exc:
            raise ValidationError(f"Unclassified validation finding: {finding.code!r}.") from exc
        categories[category].append(finding)
    return {category: tuple(items) for category, items in categories.items()}


def _validated_unresolved_authority(unresolved, authority):
    if any(finding not in authority for finding in unresolved):
        raise ValidationError("Unresolved authority entries must be authority findings.")
    return tuple(unresolved)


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
    graph_binding_sha256: str | None = None

    def __post_init__(self):
        required = _unique_nonblank_ids(self.required_ids, "Manifest obligations")
        scenarios = _unique_nonblank_ids(self.applicable_scenario_ids, "Manifest scenarios")
        owners = _validated_string_mapping(self.owners)
        evidence = {key: _unique_nonblank_ids(value, "Manifest evidence") for key, value in self.evidence_mappings.items()}
        applicability = dict(self.applicability)
        if any(not _is_nonblank_text(key) for key in (*evidence, *applicability)):
            raise ValidationError("Manifest evidence and applicability keys must be stable record IDs.")
        if any(type(value) is not bool and value is not None for value in applicability.values()):
            raise ValidationError("Manifest applicability contains only true, false, or unknown values.")
        if not _is_nonblank_text(self.policy_version) or not _is_digest_text(self.digest):
            raise ValidationError("Obligation manifests need a version and full digest.")
        if self.graph_binding_sha256 is not None and not _is_digest_text(self.graph_binding_sha256):
            raise ValidationError("Canonical manifest graph identity must be a full SHA-256 digest.")
        body = _manifest_body(required, scenarios, owners, evidence, applicability, self.policy_version, self.graph_binding_sha256)
        if context_identity_sha256("obligation_manifest", body) != self.digest:
            raise ValidationError("Obligation manifest digest does not match its content.")
        object.__setattr__(self, "required_ids", required)
        object.__setattr__(self, "applicable_scenario_ids", scenarios)
        object.__setattr__(self, "owners", MappingProxyType(owners))
        object.__setattr__(self, "evidence_mappings", MappingProxyType(evidence))
        object.__setattr__(self, "applicability", MappingProxyType(applicability))


@dataclass(frozen=True)
class ApplicabilitySourceProvenance:
    record_id: str
    revision: int | None
    kind: str | None
    content_sha256: str

    def __post_init__(self):
        _validate_applicability_source_provenance(self)

    def to_mapping(self):
        return {
            "record_id": self.record_id, "revision": self.revision,
            "kind": self.kind, "content_sha256": self.content_sha256,
        }


@dataclass(frozen=True)
class DirectApplicabilityResult:
    record_id: str
    record_kind: str
    record_revision: int | None
    record_sha256: str
    predicate: Any
    value: bool | None
    source_ref_ids: tuple[str, ...]
    source_provenance: tuple[ApplicabilitySourceProvenance, ...]
    target_snapshot_sha256: str

    def __post_init__(self):
        _validate_direct_applicability_result_identity(self)
        _validate_direct_applicability_result_digests(
            self.record_sha256, self.target_snapshot_sha256,
        )
        _validate_direct_applicability_result_value(self.value)
        predicate = freeze_json(self.predicate)
        source_ref_ids = tuple(sorted(_unique_nonblank_ids(self.source_ref_ids, "Applicability source references")))
        provenance = tuple(self.source_provenance)
        _validate_direct_applicability_source_provenance(provenance, source_ref_ids)
        object.__setattr__(self, "predicate", predicate)
        object.__setattr__(self, "source_ref_ids", source_ref_ids)
        object.__setattr__(self, "source_provenance", provenance)

    def to_mapping(self):
        return {
            "record_id": self.record_id, "record_kind": self.record_kind,
            "record_revision": self.record_revision, "record_sha256": self.record_sha256,
            "predicate": json_value(self.predicate), "value": self.value,
            "source_ref_ids": self.source_ref_ids,
            "source_provenance": [item.to_mapping() for item in self.source_provenance],
            "target_snapshot_sha256": self.target_snapshot_sha256,
        }


@dataclass(frozen=True)
class DirectApplicabilityManifest:
    schema_version: str
    target_snapshot_sha256: str
    required_record_ids: tuple[str, ...]
    results: Mapping[str, DirectApplicabilityResult]
    inapplicable_record_ids: tuple[str, ...]
    blocking_record_ids: tuple[str, ...]
    digest: str

    def __post_init__(self):
        _validate_direct_applicability_manifest_version(self.schema_version)
        _validate_direct_applicability_manifest_digests(self.target_snapshot_sha256, self.digest)
        required = tuple(sorted(_unique_nonblank_ids(self.required_record_ids, "Direct applicability obligations")))
        results = dict(self.results)
        _validate_direct_applicability_manifest_results(results, self.target_snapshot_sha256)
        _validate_direct_applicability_required_ids(required, results)
        inapplicable = _unique_nonblank_ids(self.inapplicable_record_ids, "Inapplicable records")
        blockers = _unique_nonblank_ids(self.blocking_record_ids, "Applicability blockers")
        _validate_direct_applicability_projections(required, results, inapplicable, blockers)
        body = _direct_applicability_body(
            self.schema_version, self.target_snapshot_sha256, required,
            results, inapplicable, blockers,
        )
        if context_identity_sha256("direct_applicability_manifest", body) != self.digest:
            raise ValidationError("Direct applicability manifest digest does not match its content.")
        object.__setattr__(self, "required_record_ids", required)
        object.__setattr__(self, "results", MappingProxyType(dict(sorted(results.items()))))
        object.__setattr__(self, "inapplicable_record_ids", inapplicable)
        object.__setattr__(self, "blocking_record_ids", blockers)

    @property
    def readiness_blocked(self) -> bool:
        return bool(self.blocking_record_ids)


@dataclass(frozen=True)
class ContentSchemaFinding:
    code: str
    record_id: str
    field: str

    def __post_init__(self):
        if self.code not in {"missing_field", "invalid_field", "missing_alternative"}:
            raise ValidationError("Content schema finding code is not supported.")
        if not _is_nonblank_text(self.record_id) or not _is_nonblank_text(self.field):
            raise ValidationError("Content schema findings need a record and field.")


@dataclass(frozen=True)
class RecordContentSchema:
    kind: str
    required_fields: tuple[str, ...]
    field_shapes: tuple[tuple[str, str], ...] = ()
    alternatives: tuple[tuple[str, ...], ...] = ()

    def __post_init__(self):
        if not _content_schema_header_is_valid(self.kind, self.required_fields):
            raise ValidationError("Record content schemas need a kind and required content.")
        if not _content_schema_sequence_is_valid(self.field_shapes):
            raise ValidationError("Record content field shapes must be a sequence.")
        if not _content_schema_sequence_is_valid(self.alternatives):
            raise ValidationError("Record content schema alternatives must be a sequence.")
        required_fields = tuple(self.required_fields)
        field_shapes = tuple(tuple(item) for item in self.field_shapes)
        alternatives = tuple(tuple(group) for group in self.alternatives)
        if not _content_schema_names_are_valid(required_fields):
            raise ValidationError("Record content schema fields must be non-empty names.")
        if not _content_schema_alternatives_are_valid(alternatives):
            raise ValidationError("Record content schema alternatives must list multiple field names.")
        if not _content_schema_fields_are_unique(required_fields):
            raise ValidationError("Record content schema fields must be unique.")
        if not _content_schema_shapes_are_valid(field_shapes):
            raise ValidationError("Record content field shapes must use the declared shape names.")
        shape_fields = tuple(item[0] for item in field_shapes)
        alternative_fields = {name for group in alternatives for name in group}
        if not _content_schema_fields_are_declared(required_fields, alternative_fields, shape_fields):
            raise ValidationError("Every required or alternative content field needs one declared shape.")
        object.__setattr__(self, "required_fields", required_fields)
        object.__setattr__(self, "field_shapes", field_shapes)
        object.__setattr__(self, "alternatives", alternatives)

    def to_mapping(self):
        return dict(
            kind=self.kind,
            required_fields=self.required_fields,
            field_shapes=self.field_shapes,
            alternatives=self.alternatives,
        )


def _content_schema_is_text(value):
    return isinstance(value, str) and bool(value.strip())


def _content_schema_sequence_is_valid(value):
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes))


def _content_schema_header_is_valid(kind, required_fields):
    return (
        _content_schema_is_text(kind)
        and _content_schema_sequence_is_valid(required_fields)
        and bool(required_fields)
    )


def _content_schema_names_are_valid(names):
    return all(_content_schema_is_text(item) for item in names)


def _content_schema_alternatives_are_valid(alternatives):
    return all(
        len(group) > 1 and _content_schema_names_are_valid(group)
        for group in alternatives
    )


def _content_schema_fields_are_unique(fields):
    return len(fields) == len(set(fields))


def _content_schema_shapes_are_valid(field_shapes):
    return all(
        len(item) == 2 and _content_schema_is_text(item[0]) and item[1] in _CONTENT_SHAPES
        for item in field_shapes
    )


def _content_schema_fields_are_declared(required, alternatives, shapes):
    return (
        _content_schema_fields_are_unique(shapes)
        and (set(required) | set(alternatives)) <= set(shapes)
    )


_CONTENT_SHAPES = frozenset({
    "text", "object", "content", "sequence", "nonempty_sequence",
    "references", "nonempty_references", "reference_collection", "parent_references",
    "links", "authority", "applicability", "obligation", "lifecycle", "validity", "positive_integer",
    "artifact_reference", "sha256", "repository_status",
})

COMMON_CONTENT_FIELD_SHAPES = MappingProxyType({
    "revision": "positive_integer",
    "parent_digests": "parent_references",
    "lifecycle": "lifecycle",
    "authority": "authority",
    "validity": "validity",
    "source_refs": "reference_collection",
    "links": "links",
    "applicability": "applicability",
    "obligation": "obligation",
    "supersedes": "references",
})


RECORD_CONTENT_SCHEMAS_V1 = MappingProxyType({
    "source": RecordContentSchema("source", ("authority", "locator", "raw_artifact_ref", "inclusion_reason"), (
        ("authority", "authority"), ("locator", "text"), ("raw_artifact_ref", "artifact_reference"),
        ("inclusion_reason", "text"),
    )),
    "domain_concept": RecordContentSchema("domain_concept", ("meaning", "examples", "distinctions"), (
        ("meaning", "text"), ("examples", "nonempty_sequence"), ("distinctions", "sequence"),
    )),
    "decision": RecordContentSchema("decision", ("chosen_behavior", "rationale", "alternatives", "status", "source_refs"), (
        ("chosen_behavior", "content"), ("rationale", "content"), ("alternatives", "sequence"),
        ("status", "text"), ("source_refs", "nonempty_references"),
    )),
    "component": RecordContentSchema("component", ("responsibility", "inputs", "outputs", "ownership", "interfaces"), (
        ("responsibility", "content"), ("inputs", "sequence"), ("outputs", "sequence"),
        ("ownership", "content"), ("interfaces", "sequence"),
    )),
    "contract": RecordContentSchema("contract", ("input_shape", "output_shape", "invariants", "errors", "limits", "compatibility_rules"), (
        ("input_shape", "content"), ("output_shape", "content"), ("invariants", "sequence"),
        ("errors", "sequence"), ("limits", "sequence"), ("compatibility_rules", "sequence"),
    )),
    "workflow": RecordContentSchema("workflow", ("actors", "state_transitions", "persistence", "failure_paths", "recovery"), (
        ("actors", "sequence"), ("state_transitions", "sequence"), ("persistence", "content"),
        ("failure_paths", "sequence"), ("recovery", "content"),
    )),
    "constraint": RecordContentSchema("constraint", ("applicable_limits", "prohibited_actions", "authority"), (
        ("applicable_limits", "sequence"), ("prohibited_actions", "sequence"), ("authority", "authority"),
    )),
    "requirement": RecordContentSchema("requirement", ("observable_outcome", "criterion_ids"), (
        ("observable_outcome", "content"), ("criterion_ids", "nonempty_references"),
    )),
    "acceptance_criterion": RecordContentSchema(
        "acceptance_criterion", ("preconditions", "action", "expected_observations", "negative_conditions", "evidence_needs"),
        (("preconditions", "sequence"), ("action", "content"), ("expected_observations", "nonempty_sequence"),
         ("negative_conditions", "sequence"), ("evidence_needs", "sequence")),
    ),
    "task": RecordContentSchema(
        "task", ("accountable_owner", "criterion_ids", "context_refs", "scope", "depends_on", "checks", "tdd_contract"),
        (("accountable_owner", "text"), ("criterion_ids", "nonempty_references"), ("context_refs", "references"),
         ("scope", "content"), ("depends_on", "references"), ("checks", "sequence"), ("tdd_contract", "content")),
    ),
    "scenario": RecordContentSchema("scenario", ("steps", "assertions", "criterion_ids"), (
        ("steps", "nonempty_sequence"), ("assertions", "nonempty_sequence"),
        ("criterion_ids", "nonempty_references"),
    )),
    "repository_anchor": RecordContentSchema(
        "repository_anchor", ("repository_revision", "path", "digest", "status"), (
            ("repository_revision", "text"), ("path", "text"), ("digest", "sha256"),
            ("status", "repository_status"), ("symbol", "text"), ("range", "content"),
        ), (("symbol", "range"),),
    ),
    "open_question": RecordContentSchema("open_question", ("unresolved_input", "affected_record_ids", "owner", "blocked_work"), (
        ("unresolved_input", "content"), ("affected_record_ids", "nonempty_references"),
        ("owner", "content"), ("blocked_work", "content"),
    )),
})

AUTHORITY_CONTENT_SCHEMA_V1 = RecordContentSchema(
    "authority",
    ("source_type", "decision_status", "approval_refs", "applicability"),
    (
        ("source_type", "text"),
        ("decision_status", "text"),
        ("approval_refs", "reference_collection"),
        ("applicability", "applicability"),
    ),
)


def content_schema_registry_sha256() -> str:
    """Return the identity of the closed v1 content-schema registry."""
    schemas = {
        kind: schema.to_mapping()
        for kind, schema in sorted(RECORD_CONTENT_SCHEMAS_V1.items())
    }
    return context_identity_sha256("content_schema", {
        "registry_version": CONTENT_SCHEMA_VERSION,
        "common_fields": dict(sorted(COMMON_CONTENT_FIELD_SHAPES.items())),
        "nested_schemas": {"authority": AUTHORITY_CONTENT_SCHEMA_V1.to_mapping()},
        "schemas": schemas,
    })


@dataclass(frozen=True)
class ContentCompletenessResult:
    schema_version: str
    registry_sha256: str
    record_digests: Mapping[str, str]
    checked_record_ids: tuple[str, ...]
    unspecified_record_ids: tuple[str, ...]
    findings: tuple[ContentSchemaFinding, ...]
    digest: str

    def __post_init__(self):
        _validate_content_completeness_version(self.schema_version)
        _validate_content_completeness_digests(self.registry_sha256, self.digest)
        record_digests = dict(self.record_digests)
        _validate_content_completeness_record_digests(record_digests)
        checked, unspecified = _content_completeness_record_sets(
            self.checked_record_ids, self.unspecified_record_ids,
        )
        findings = _content_completeness_findings(self.findings)
        _validate_content_completeness_records(checked, unspecified, record_digests, findings)
        body = _content_completeness_body(
            self.schema_version, self.registry_sha256, record_digests,
            checked, unspecified, findings,
        )
        if context_identity_sha256("content_schema", body) != self.digest:
            raise ValidationError("Content completeness digest does not match its inputs.")
        object.__setattr__(self, "record_digests", MappingProxyType(dict(sorted(record_digests.items()))))
        object.__setattr__(self, "checked_record_ids", checked)
        object.__setattr__(self, "unspecified_record_ids", unspecified)
        object.__setattr__(self, "findings", findings)

    @property
    def complete(self) -> bool:
        return not self.findings and not self.unspecified_record_ids


def _validate_applicability_source_provenance(value):
    if not _is_nonblank_text(value.record_id):
        raise ValidationError("Applicability source provenance needs a stable record ID.")
    if value.revision is not None and (type(value.revision) is not int or value.revision < 1):
        raise ValidationError("Applicability source revision must be positive or unknown.")
    if value.kind is not None and not _is_nonblank_text(value.kind):
        raise ValidationError("Applicability source kind must be non-empty text or unknown.")
    if not _is_digest_text(value.content_sha256):
        raise ValidationError("Applicability source provenance needs its content digest.")


def _validate_direct_applicability_result_identity(value):
    if not _is_nonblank_text(value.record_id) or value.record_kind not in _OBLIGATION_KINDS:
        raise ValidationError("Direct applicability needs an exact obligation record identity.")
    if value.record_revision is not None and (type(value.record_revision) is not int or value.record_revision < 1):
        raise ValidationError("Direct applicability revision must be positive or unknown.")


def _validate_direct_applicability_result_digests(record_digest, target_digest):
    if not _is_digest_text(record_digest) or not _is_digest_text(target_digest):
        raise ValidationError("Direct applicability needs exact record and target digests.")


def _validate_direct_applicability_result_value(value):
    if type(value) is not bool and value is not None:
        raise ValidationError("Direct applicability value must be true, false, or unknown.")


def _validate_direct_applicability_source_provenance(provenance, source_ref_ids):
    if not all(isinstance(item, ApplicabilitySourceProvenance) for item in provenance):
        raise ValidationError("Applicability source provenance must use typed record identities.")
    provenance_ids = tuple(item.record_id for item in provenance)
    if provenance_ids != tuple(sorted(set(provenance_ids))) or not set(provenance_ids) <= set(source_ref_ids):
        raise ValidationError("Applicability source provenance must match unique declared source IDs.")


def _validate_direct_applicability_manifest_version(version):
    if version != DIRECT_APPLICABILITY_VERSION:
        raise ValidationError("Direct applicability manifest version is not supported.")


def _validate_direct_applicability_manifest_digests(target_digest, content_digest):
    if not _is_digest_text(target_digest) or not _is_digest_text(content_digest):
        raise ValidationError("Direct applicability manifest needs full target and content digests.")


def _validate_direct_applicability_manifest_results(results, target_digest):
    if any(not isinstance(value, DirectApplicabilityResult) for value in results.values()):
        raise ValidationError("Direct applicability entries must use the typed result contract.")
    if any(
        key != value.record_id or value.target_snapshot_sha256 != target_digest
        for key, value in results.items()
    ):
        raise ValidationError("Direct applicability entries must bind their exact record and target.")


def _validate_direct_applicability_required_ids(required, results):
    if set(required) - set(results):
        raise ValidationError("Every required record needs a direct applicability result.")


def _validate_direct_applicability_projections(required, results, inapplicable, blockers):
    expected_inapplicable = tuple(sorted(key for key, value in results.items() if value.value is False))
    expected_blockers = tuple(sorted(key for key in required if results[key].value is None))
    if inapplicable != expected_inapplicable or blockers != expected_blockers:
        raise ValidationError("Direct applicability projections do not match their exact results.")


def _validate_content_completeness_version(version):
    if version != CONTENT_SCHEMA_VERSION:
        raise ValidationError("Record content schema version is not supported.")


def _validate_content_completeness_digests(registry_digest, result_digest):
    if not _is_digest_text(registry_digest) or not _is_digest_text(result_digest):
        raise ValidationError("Content completeness needs full registry and result digests.")


def _validate_content_completeness_record_digests(record_digests):
    if any(not _is_nonblank_text(key) or not _is_digest_text(value) for key, value in record_digests.items()):
        raise ValidationError("Content completeness record identities need full digests.")


def _content_completeness_record_sets(checked_ids, unspecified_ids):
    checked = tuple(sorted(_unique_nonblank_ids(checked_ids, "Schema-checked record IDs")))
    unspecified = tuple(sorted(_unique_nonblank_ids(unspecified_ids, "Unspecified record IDs")))
    return checked, unspecified


def _content_completeness_findings(findings):
    findings = tuple(findings)
    if not all(isinstance(item, ContentSchemaFinding) for item in findings):
        raise ValidationError("Content completeness findings must use the typed schema result.")
    return tuple(sorted(findings, key=_content_finding_sort_key))


def _validate_content_completeness_records(checked, unspecified, record_digests, findings):
    if set(checked) & set(unspecified) or set((*checked, *unspecified)) != set(record_digests):
        raise ValidationError("Content completeness record sets do not match their identities.")
    if any(item.record_id not in record_digests for item in findings):
        raise ValidationError("Content findings must refer to an identified record.")


def _direct_applicability_body(version, target_sha, required_ids, results, inapplicable_ids, blocking_ids):
    return {
        "schema_version": version,
        "target_snapshot_sha256": target_sha,
        "required_record_ids": required_ids,
        "results": {key: value.to_mapping() for key, value in sorted(results.items())},
        "inapplicable_record_ids": inapplicable_ids,
        "blocking_record_ids": blocking_ids,
    }


def _content_completeness_body(version, registry_sha, record_digests, checked_ids, unspecified_ids, findings):
    ordered_findings = tuple(sorted(findings, key=_content_finding_sort_key))
    return {
        "schema_version": version,
        "registry_sha256": registry_sha,
        "record_digests": dict(sorted(record_digests.items())),
        "checked_record_ids": checked_ids,
        "unspecified_record_ids": unspecified_ids,
        "findings": [
            {"code": item.code, "record_id": item.record_id, "field": item.field}
            for item in ordered_findings
        ],
    }


def _content_finding_sort_key(finding):
    return finding.record_id, finding.field, finding.code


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
    action: str = "classification_amendment"
    raw_source_sha256: str | None = None
    raw_source_media_type: str | None = None
    raw_source_byte_length: int | None = None
    approval_scope: str | None = None
    independent_review_ref: Mapping[str, Any] | None = None

    def __post_init__(self):
        _validate_classification_proof_record_identity(self.record_id, self.record_revision)
        _validate_classification_proof_digests(self)
        _validate_classification_proof_source(self.receipt_id, self.workflow_stream)
        _validate_classification_proof_action(self.action)
        if self.action == "source_approval":
            review_ref = _validate_source_approval_proof_fields(self)
            object.__setattr__(self, "independent_review_ref", MappingProxyType(review_ref.to_mapping()))


def _validate_classification_proof_record_identity(record_id, revision):
    if not _is_nonblank_text(record_id) or type(revision) is not int or revision < 1:
        raise ValidationError("Classification proof needs an exact record identity.")


def _validate_classification_proof_digests(proof):
    values = (proof.record_sha256, proof.classification_target_sha256,
              proof.policy_sha256, proof.event_sha256)
    if not all(_is_digest_text(value) for value in values):
        raise ValidationError("Classification proof digests must be full lowercase SHA-256 values.")


def _validate_classification_proof_source(receipt_id, workflow_stream):
    if not _is_nonblank_text(receipt_id) or not _is_nonblank_text(workflow_stream):
        raise ValidationError("Classification proof needs its receipt and workflow stream.")


def _validate_classification_proof_action(action):
    if action not in {"classification_amendment", "source_approval"}:
        raise ValidationError("Authority proof action is not supported.")


def _validate_source_approval_proof_fields(proof):
    if not _is_digest_text(proof.raw_source_sha256):
        raise ValidationError("Source approval needs its exact raw artifact and fixed approval scope.")
    if not _is_nonblank_text(proof.raw_source_media_type):
        raise ValidationError("Source approval needs its exact raw artifact and fixed approval scope.")
    if type(proof.raw_source_byte_length) is not int or proof.raw_source_byte_length < 0:
        raise ValidationError("Source approval needs its exact raw artifact and fixed approval scope.")
    if proof.approval_scope != "source:approve":
        raise ValidationError("Source approval needs its exact raw artifact and fixed approval scope.")
    review_ref = RecordRef.from_value(proof.independent_review_ref)
    if review_ref.kind != "review":
        raise ValidationError("Source approval needs an exact independent review reference.")
    return review_ref


@dataclass(frozen=True, init=False)
class VerifiedAuthorityIndex:
    """A store-loaded, provider-rechecked snapshot used for manifest derivation.

    It is not a capability. Every approval-dependent transition must request
    fresh current admission from its configured host provider. ``proofs`` is
    keyed by the SHA-256 identity of each full proof, so one record ID can
    retain multiple revisions and classification contexts.
    """

    proofs: Mapping[str, ClassificationProof]
    policy_sha256: str
    snapshot_sha256: str
    _seal: object = field(repr=False, compare=False)

    def __init__(self, *args, **kwargs):
        raise ValidationError("Verified authority indexes are created only from the trusted ledger loader.")

    def matching_proofs(
        self, record_id: str, record_revision: int, record_sha256: str,
        *, classification_target_sha256: str | None = None,
    ) -> tuple[ClassificationProof, ...]:
        """Return all verified proofs for one exact record and optional context."""
        lookup = _classification_lookup(record_id, record_revision, record_sha256, classification_target_sha256)
        matches = [proof for proof in self.proofs.values() if _proof_matches_lookup(proof, lookup, self.policy_sha256)]
        return tuple(sorted(matches, key=_classification_proof_sort_key))

    def matching_source_approval(self, record: RecordRef, raw_sha256: str, scope: str = "source:approve"):
        _validate_source_approval_lookup(record, raw_sha256)
        return tuple(
            proof for proof in self.proofs.values()
            if _source_approval_proof_matches(proof, record, raw_sha256, scope, self.policy_sha256)
        )


def _validate_source_approval_lookup(record, raw_sha256):
    if not isinstance(record, RecordRef):
        raise ValidationError("Source approval lookup needs an exact source record and raw artifact digest.")
    if not _is_digest_text(raw_sha256):
        raise ValidationError("Source approval lookup needs an exact source record and raw artifact digest.")


def _source_approval_proof_matches(proof, record, raw_sha256, scope, policy_sha256):
    return (
        proof.action == "source_approval"
        and proof.record_id == record.id
        and proof.record_revision == record.revision
        and proof.record_sha256 == record.content_sha256
        and proof.policy_sha256 == policy_sha256
        and proof.raw_source_sha256 == raw_sha256
        and proof.approval_scope == scope
    )


def _classification_lookup(record_id, record_revision, record_sha256, classification_target_sha256):
    if not _is_nonblank_text(record_id):
        raise ValidationError("Authority proof lookup needs an exact record ID.")
    if type(record_revision) is not int or record_revision < 1:
        raise ValidationError("Authority proof lookup needs a positive exact revision.")
    if not _is_digest_text(record_sha256):
        raise ValidationError("Authority proof lookup needs the exact record digest.")
    if classification_target_sha256 is not None and not _is_digest_text(classification_target_sha256):
        raise ValidationError("Authority proof context must be a full SHA-256 digest.")
    return record_id, record_revision, record_sha256, classification_target_sha256


def _proof_matches_lookup(proof, lookup, policy_sha256):
    record_id, revision, record_sha256, classification_target_sha256 = lookup
    if proof.record_id != record_id or proof.record_revision != revision:
        return False
    if proof.record_sha256 != record_sha256 or proof.policy_sha256 != policy_sha256:
        return False
    return classification_target_sha256 is None or proof.classification_target_sha256 == classification_target_sha256


def _make_verified_authority_index(proofs, policy_sha256, snapshot_sha256, *, seal):
    """Build an index from values supplied by the trusted ledger loader only.

    The sole production caller validates the policy, constructs typed proofs
    from persisted and rechecked events, keys them by full proof identity,
    and computes the snapshot digest locally. Keep the digest recomputation
    here as an integrity assertion across that internal boundary.
    """
    if seal is not _AUTHORITY_INDEX_SEAL:
        raise ValidationError("Authority index construction requires the ledger loader seal.")
    proof_set = _ordered_classification_proofs(proofs)
    copied = {_classification_proof_key(proof): proof for proof in proof_set}
    expected_snapshot = _authority_index_snapshot_sha256(proof_set, policy_sha256)
    if expected_snapshot != snapshot_sha256:
        raise ValidationError("Authority snapshot identity does not match its proof records.")
    index = object.__new__(VerifiedAuthorityIndex)
    object.__setattr__(index, "proofs", MappingProxyType(copied))
    object.__setattr__(index, "policy_sha256", policy_sha256)
    object.__setattr__(index, "snapshot_sha256", snapshot_sha256)
    object.__setattr__(index, "_seal", seal)
    return index


def _is_sealed_authority_index(value):
    return isinstance(value, VerifiedAuthorityIndex) and getattr(value, "_seal", None) is _AUTHORITY_INDEX_SEAL


def _classification_proof_mapping(proof):
    return {
        "record_id": proof.record_id, "record_revision": proof.record_revision,
        "record_sha256": proof.record_sha256,
        "classification_target_sha256": proof.classification_target_sha256,
        "policy_sha256": proof.policy_sha256, "receipt_id": proof.receipt_id,
        "workflow_stream": proof.workflow_stream, "event_sha256": proof.event_sha256,
        "action": proof.action, "raw_source_sha256": proof.raw_source_sha256,
        "raw_source_media_type": proof.raw_source_media_type,
        "raw_source_byte_length": proof.raw_source_byte_length,
        "approval_scope": proof.approval_scope,
        "independent_review_ref": json_value(proof.independent_review_ref),
    }


def _classification_proof_sort_key(proof):
    return (
        proof.record_id, proof.record_revision, proof.record_sha256,
        proof.classification_target_sha256, proof.policy_sha256,
        proof.receipt_id, proof.workflow_stream, proof.event_sha256,
    )


def _ordered_classification_proofs(proofs):
    return tuple(sorted(proofs, key=_classification_proof_sort_key))


def _classification_proof_key(proof):
    return context_identity_sha256("classification_proof", _classification_proof_mapping(proof))


def _authority_index_snapshot_sha256(proofs, policy_sha256):
    return context_identity_sha256("authority_index", {
        "authority_index_version": "verified-authority-index-v1",
        "policy_sha256": policy_sha256,
        "proofs": [_classification_proof_mapping(proof) for proof in _ordered_classification_proofs(proofs)],
    })


@dataclass(frozen=True)
class BundleValidation:
    findings: tuple[Finding, ...]
    obligations: ObligationManifest
    mode: str = "draft"
    stage: str = "planning"
    unresolved_authority: tuple[Finding, ...] = ()
    direct_applicability: DirectApplicabilityManifest | None = None
    content_completeness: ContentCompletenessResult | None = None
    structural_findings: tuple[Finding, ...] = field(init=False, default=())
    authority_findings: tuple[Finding, ...] = field(init=False, default=())
    coverage_findings: tuple[Finding, ...] = field(init=False, default=())
    canonicalizable: bool = field(init=False, default=False)

    def __post_init__(self):
        _validate_bundle_validation_results(self.direct_applicability, self.content_completeness)
        findings, unresolved = _include_unresolved_authority(self.findings, self.unresolved_authority)
        categories = _partition_validation_findings(findings)
        authority = categories["authority"]
        unresolved = _validated_unresolved_authority(unresolved, authority)
        object.__setattr__(self, "findings", findings)
        object.__setattr__(self, "unresolved_authority", unresolved)
        object.__setattr__(self, "structural_findings", categories["structural"])
        object.__setattr__(self, "authority_findings", authority)
        object.__setattr__(self, "coverage_findings", categories["coverage"])
        object.__setattr__(self, "canonicalizable", self.mode == "canonical" and not categories["structural"])

    @property
    def valid(self) -> bool:
        return not self.findings

    @property
    def authority_resolved(self) -> bool:
        """Report authority independently from structure and coverage."""
        return not self.authority_findings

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
    prior_manifest_sha256: str | None = None,
    classification_contexts: Mapping[str, ClassificationContext] | None = None,
    artifact_store: BundleStore | None = None,
    stage: str = "planning",
) -> BundleValidation:
    """Coordinate validation stages over an explicit draft or canonical boundary."""
    _validate_bundle_mode(mode)
    _validate_bundle_stage(stage)
    _validate_prior_manifest_identity(prior_manifest_sha256)
    inputs = _prepare_validation_records(mode, records, edges)
    targets = _target_snapshot(target_inputs)
    by_id, findings = _index_records(inputs.records)
    findings.extend(inputs.graph_findings)
    coverage = _coverage_stage(declared_coverage, check_catalog, planned_coverage, observed_evidence, by_id, targets, findings, stage)
    findings.extend(_record_link_stage(by_id))
    authority_targets = _expected_classification_targets(
        inputs, authority_index, prior_manifest_sha256, targets, check_catalog, classification_contexts,
        artifact_store,
    )
    proof_context = _AuthorityProofContext(
        authority_index, inputs.canonical_digests, authority_targets, inputs.canonical_references,
    )
    state = _obligation_stage(by_id, targets, coverage, findings, proof_context)
    findings.extend(_policy_findings(by_id, state, coverage, proof_context))
    manifest = _bind_graph_manifest(_obligation_manifest(state), inputs.graph_digest)
    unresolved_authority = _unresolved_source_authority(by_id, mode, findings)
    record_digests = inputs.canonical_digests or _record_digests(by_id, [])
    direct_applicability = _direct_applicability_manifest(
        by_id, state.required, targets, record_digests, inputs.canonical_references,
    )
    content_completeness = _content_completeness_result(by_id, record_digests)
    return BundleValidation(
        tuple(findings), manifest, mode, stage, unresolved_authority,
        direct_applicability, content_completeness,
    )


def _validate_bundle_validation_results(direct_applicability, content_completeness):
    if direct_applicability is not None and not isinstance(direct_applicability, DirectApplicabilityManifest):
        raise ValidationError("Direct applicability must use its versioned manifest type.")
    if content_completeness is not None and not isinstance(content_completeness, ContentCompletenessResult):
        raise ValidationError("Content completeness must use its versioned result type.")


def _validate_bundle_mode(mode):
    if mode not in {"draft", "canonical"}:
        raise ValidationError("Bundle validation mode must be explicit draft or canonical.")


def _validate_bundle_stage(stage):
    if stage not in {"planning", "execution"}:
        raise ValidationError("Bundle validation stage must be planning or execution.")


def _validate_prior_manifest_identity(prior_manifest_sha256):
    if prior_manifest_sha256 is not None and not _is_digest_text(prior_manifest_sha256):
        raise ValidationError("A prior manifest identity must be null or a full SHA-256 digest.")


def _direct_applicability_manifest(by_id, required_ids, targets, record_digests, references):
    target_sha = target_snapshot_sha256(targets)
    results = {}
    for record_id, record in sorted(by_id.items()):
        result = _direct_applicability_result(
            record_id, record, by_id, targets, record_digests, references, target_sha,
        )
        if result is not None:
            results[record_id] = result
    required = tuple(sorted(required_ids))
    inapplicable, blockers = _direct_applicability_projections(required, results)
    return _build_direct_applicability_manifest(
        target_sha, required, results, inapplicable, blockers,
    )


def _direct_applicability_result(record_id, record, by_id, targets, record_digests, references, target_sha):
    kind = record.get("kind")
    if not isinstance(kind, str) or kind not in _OBLIGATION_KINDS:
        return None
    revision = _applicability_record_revision(record_id, record, references)
    source_ref_ids = tuple(sorted(set(_ids(record, "source_refs"))))
    provenance = _applicability_source_provenance(
        source_ref_ids, by_id, record_digests, references,
    )
    predicate = record.get("applicability")
    return DirectApplicabilityResult(
        record_id, kind, revision, record_digests[record_id], predicate,
        _applicable(predicate, targets), source_ref_ids, provenance, target_sha,
    )


def _applicability_record_revision(record_id, record, references):
    if references is not None:
        return references[record_id].revision
    revision = record.get("revision")
    return revision if type(revision) is int and revision > 0 else None


def _applicability_source_provenance(source_ref_ids, by_id, record_digests, references):
    provenance = []
    for source_id in source_ref_ids:
        source = by_id.get(source_id)
        if source is None or source_id not in record_digests:
            continue
        revision = _applicability_source_revision(source_id, source, references)
        kind = source.get("kind")
        provenance.append(ApplicabilitySourceProvenance(
            source_id, revision, kind if _is_nonblank_text(kind) else None, record_digests[source_id],
        ))
    return tuple(sorted(provenance, key=lambda item: item.record_id))


def _applicability_source_revision(source_id, source, references):
    if references is not None:
        return references[source_id].revision
    revision = source.get("revision")
    return revision if type(revision) is int and revision >= 1 else None


def _direct_applicability_projections(required, results):
    inapplicable = tuple(sorted(key for key, result in results.items() if result.value is False))
    blockers = tuple(sorted(key for key in required if results[key].value is None))
    return inapplicable, blockers


def _build_direct_applicability_manifest(target_sha, required, results, inapplicable, blockers):
    body = _direct_applicability_body(
        DIRECT_APPLICABILITY_VERSION, target_sha, required, results, inapplicable, blockers,
    )
    return DirectApplicabilityManifest(
        DIRECT_APPLICABILITY_VERSION, target_sha, required, results,
        inapplicable, blockers,
        context_identity_sha256("direct_applicability_manifest", body),
    )


def _content_completeness_result(by_id, record_digests):
    checked_ids = []
    unspecified_ids = []
    findings = []
    for record_id, record in sorted(by_id.items()):
        kind = record.get("kind")
        schema = RECORD_CONTENT_SCHEMAS_V1.get(kind) if isinstance(kind, str) else None
        if schema is None:
            unspecified_ids.append(record_id)
            _validate_common_content_fields(record_id, record, findings)
            continue
        checked_ids.append(record_id)
        findings.extend(_content_record_findings(record_id, record, schema))
    findings = tuple(sorted(set(findings), key=_content_finding_sort_key))
    checked = tuple(checked_ids)
    unspecified = tuple(unspecified_ids)
    registry_sha = content_schema_registry_sha256()
    body = _content_completeness_body(
        CONTENT_SCHEMA_VERSION, registry_sha, record_digests,
        checked, unspecified, findings,
    )
    return ContentCompletenessResult(
        CONTENT_SCHEMA_VERSION, registry_sha, record_digests,
        checked, unspecified, findings,
        context_identity_sha256("content_schema", body),
    )


def _content_record_findings(record_id, record, schema):
    findings = []
    _validate_common_content_fields(record_id, record, findings)
    _append_required_content_findings(record_id, record, schema, findings)
    _append_alternative_content_findings(record_id, record, schema, findings)
    _append_kind_content_findings(record_id, record, schema.kind, findings)
    return findings


def _append_required_content_findings(record_id, record, schema, findings):
    field_shapes = dict(schema.field_shapes)
    for field_name in schema.required_fields:
        if field_name not in record:
            findings.append(ContentSchemaFinding("missing_field", record_id, field_name))
            continue
        if _schema_field_is_validated_separately(schema.kind, field_name):
            continue
        if not _content_value_matches_shape(record[field_name], field_shapes[field_name]):
            findings.append(ContentSchemaFinding("invalid_field", record_id, field_name))


def _schema_field_is_validated_separately(kind, field_name):
    return (
        kind == "source" and field_name == "raw_artifact_ref"
        or kind == "repository_anchor" and field_name in {"digest", "status"}
    )


def _append_alternative_content_findings(record_id, record, schema, findings):
    field_shapes = dict(schema.field_shapes)
    for alternatives in schema.alternatives:
        if not _has_valid_content_alternative(record, alternatives, field_shapes):
            findings.append(ContentSchemaFinding("missing_alternative", record_id, "|".join(alternatives)))


def _has_valid_content_alternative(record, alternatives, field_shapes):
    return any(
        field_name in record and _content_value_matches_shape(record[field_name], field_shapes[field_name])
        for field_name in alternatives
    )


def _append_kind_content_findings(record_id, record, kind, findings):
    if kind == "source":
        _validate_source_content(record_id, record, findings)
    elif kind == "repository_anchor":
        _validate_repository_anchor_content(record_id, record, findings)


def _content_value_matches_shape(value, shape):
    validator = _CONTENT_SHAPE_VALIDATORS.get(shape) if isinstance(shape, str) else None
    return validator(value) if validator is not None else False


def _content_shape_object(value):
    return isinstance(value, Mapping) and bool(value)


def _content_shape_value(value):
    return _is_nonblank_text(value) or (
        isinstance(value, (Mapping, list, tuple)) and bool(value)
    )


def _content_shape_sequence(value):
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes))


def _content_shape_nonempty_sequence(value):
    return _content_shape_sequence(value) and bool(value)


def _content_shape_references(value):
    if isinstance(value, str):
        return _is_nonblank_text(value)
    return _content_shape_sequence(value) and all(_content_reference_item(item) for item in value)


def _content_shape_nonempty_references(value):
    if isinstance(value, str):
        return _is_nonblank_text(value)
    return _content_shape_sequence(value) and bool(value) and all(
        _content_reference_item(item) for item in value
    )


def _content_shape_parent_references(value):
    return _content_shape_sequence(value) and all(_exact_record_reference(item) for item in value)


def _content_shape_links(value):
    return _content_shape_sequence(value) and all(_content_link_item(item) for item in value)


def _content_shape_authority(value):
    if not isinstance(value, Mapping):
        return False
    shapes = dict(AUTHORITY_CONTENT_SCHEMA_V1.field_shapes)
    return all(
        field_name in value and _content_value_matches_shape(value[field_name], shape)
        for field_name, shape in shapes.items()
    )


def _content_shape_applicability(value):
    return value is None or isinstance(value, Mapping)


def _content_shape_obligation(value):
    return isinstance(value, str) and value in _INFORMATIVE_KINDS


def _content_shape_lifecycle(value):
    return isinstance(value, str) and value in {"draft", "active", "superseded"}


def _content_shape_validity(value):
    return isinstance(value, str) and value in {"current", "stale", "unknown"}


def _content_shape_positive_integer(value):
    return type(value) is int and value > 0


def _content_shape_repository_status(value):
    return isinstance(value, str) and value in {"existing", "planned"}


def _content_reference_item(value):
    if isinstance(value, str):
        return _is_nonblank_text(value)
    if not isinstance(value, Mapping) or not _is_nonblank_text(value.get("id")):
        return False
    exact_fields = {"id", "revision", "kind", "schema_version", "content_sha256"}
    if set(value) == exact_fields:
        return _exact_record_reference(value)
    return _content_compact_reference_item(value)


def _content_compact_reference_item(value):
    allowed = {"id", "revision", "digest", "locator"}
    if not set(value) <= allowed:
        return False
    if "revision" in value and (type(value["revision"]) is not int or value["revision"] < 1):
        return False
    if "digest" in value and not _is_digest_text(value["digest"]):
        return False
    if "locator" in value and not _is_nonblank_text(value["locator"]):
        return False
    return True


def _exact_record_reference(value):
    try:
        RecordRef.from_value(value)
    except (TypeError, ValidationError):
        return False
    return True


def _content_link_item(value):
    if not isinstance(value, Mapping) or set(value) != {"relation_schema_id", "target", "properties"}:
        return False
    return (
        _is_nonblank_text(value["relation_schema_id"])
        and _exact_record_reference(value["target"])
        and isinstance(value["properties"], Mapping)
    )


def _content_artifact_reference(value):
    return _content_artifact_envelope(value) and _content_artifact_fields(value)


def _content_artifact_envelope(value):
    return isinstance(value, Mapping) and set(value) == {"digest", "media_type", "byte_length"}


def _content_artifact_fields(value):
    return (
        _is_digest_text(value["digest"])
        and _is_nonblank_text(value["media_type"])
        and type(value["byte_length"]) is int
        and value["byte_length"] >= 0
    )


def _content_shape_text(value):
    return _is_nonblank_text(value)


def _content_shape_sha256(value):
    return _is_digest_text(value)


_CONTENT_SHAPE_VALIDATORS = {
    "text": _content_shape_text,
    "object": _content_shape_object,
    "content": _content_shape_value,
    "sequence": _content_shape_sequence,
    "nonempty_sequence": _content_shape_nonempty_sequence,
    "references": _content_shape_references,
    "nonempty_references": _content_shape_nonempty_references,
    "reference_collection": _content_shape_references,
    "parent_references": _content_shape_parent_references,
    "links": _content_shape_links,
    "authority": _content_shape_authority,
    "applicability": _content_shape_applicability,
    "obligation": _content_shape_obligation,
    "lifecycle": _content_shape_lifecycle,
    "validity": _content_shape_validity,
    "positive_integer": _content_shape_positive_integer,
    "artifact_reference": _content_artifact_reference,
    "sha256": _content_shape_sha256,
    "repository_status": _content_shape_repository_status,
}


def _validate_common_content_fields(record_id, record, findings):
    for field_name, shape in COMMON_CONTENT_FIELD_SHAPES.items():
        if field_name not in record:
            if field_name == "revision":
                findings.append(ContentSchemaFinding("missing_field", record_id, field_name))
            continue
        if field_name == "authority":
            _append_authority_content_findings(record_id, record[field_name], findings)
            continue
        if not _content_value_matches_shape(record[field_name], shape):
            findings.append(ContentSchemaFinding("invalid_field", record_id, field_name))


def _append_authority_content_findings(record_id, authority, findings):
    if not isinstance(authority, Mapping):
        findings.append(ContentSchemaFinding("invalid_field", record_id, "authority"))
        return
    for field_name, shape in AUTHORITY_CONTENT_SCHEMA_V1.field_shapes:
        full_name = f"authority.{field_name}"
        if field_name not in authority:
            findings.append(ContentSchemaFinding("missing_field", record_id, full_name))
        elif not _content_value_matches_shape(authority[field_name], shape):
            findings.append(ContentSchemaFinding("invalid_field", record_id, full_name))


def _validate_source_content(record_id, record, findings):
    if "raw_artifact_ref" not in record:
        return
    raw_ref = record.get("raw_artifact_ref")
    if not isinstance(raw_ref, Mapping):
        findings.append(ContentSchemaFinding("invalid_field", record_id, "raw_artifact_ref"))
        return
    _append_source_artifact_reference_findings(record_id, raw_ref, findings)


def _append_source_artifact_reference_findings(record_id, raw_ref, findings):
    _append_missing_source_artifact_fields(record_id, raw_ref, findings)
    _append_source_artifact_digest_finding(record_id, raw_ref, findings)
    _append_source_artifact_media_type_finding(record_id, raw_ref, findings)
    _append_source_artifact_length_finding(record_id, raw_ref, findings)
    _append_source_artifact_envelope_finding(record_id, raw_ref, findings)


def _append_missing_source_artifact_fields(record_id, raw_ref, findings):
    for field_name in ("digest", "media_type", "byte_length"):
        if field_name not in raw_ref:
            findings.append(ContentSchemaFinding("missing_field", record_id, f"raw_artifact_ref.{field_name}"))


def _append_source_artifact_digest_finding(record_id, raw_ref, findings):
    if "digest" in raw_ref and not _is_digest_text(raw_ref["digest"]):
        findings.append(ContentSchemaFinding("invalid_field", record_id, "raw_artifact_ref.digest"))


def _append_source_artifact_media_type_finding(record_id, raw_ref, findings):
    if "media_type" in raw_ref and not _is_nonblank_text(raw_ref["media_type"]):
        findings.append(ContentSchemaFinding("invalid_field", record_id, "raw_artifact_ref.media_type"))


def _append_source_artifact_length_finding(record_id, raw_ref, findings):
    if "byte_length" in raw_ref and (type(raw_ref["byte_length"]) is not int or raw_ref["byte_length"] < 0):
        findings.append(ContentSchemaFinding("invalid_field", record_id, "raw_artifact_ref.byte_length"))


def _append_source_artifact_envelope_finding(record_id, raw_ref, findings):
    if set(raw_ref) != {"digest", "media_type", "byte_length"}:
        findings.append(ContentSchemaFinding("invalid_field", record_id, "raw_artifact_ref"))
def _validate_repository_anchor_content(record_id, record, findings):
    if "digest" in record and not _is_digest_text(record.get("digest")):
        findings.append(ContentSchemaFinding("invalid_field", record_id, "digest"))
    if "status" in record and (not isinstance(record.get("status"), str) or record["status"] not in {"existing", "planned"}):
        findings.append(ContentSchemaFinding("invalid_field", record_id, "status"))


def _unresolved_source_authority(by_id, mode, findings):
    if mode == "draft":
        return tuple(
            Finding(
                "source_authority_unverified",
                "Draft inspection cannot verify source authority from record-body labels.",
                record_id,
            )
            for record_id in sorted(_source_record_ids(by_id))
        )
    return tuple(
        finding for finding in findings if finding.code == "source_authority_status"
    )


@dataclass(frozen=True)
class _ValidationInputs:
    records: tuple[Mapping[str, Any], ...]
    graph_findings: tuple[Finding, ...]
    graph_digest: str | None
    canonical_digests: Mapping[str, str] | None
    canonical_references: Mapping[str, RecordRef] | None
    source_references: Mapping[str, tuple[RecordRef, ...]] | None


@dataclass(frozen=True)
class _AuthorityProofContext:
    index: VerifiedAuthorityIndex | None
    canonical_digests: Mapping[str, str] | None
    classification_targets: Mapping[str, str]
    canonical_references: Mapping[str, RecordRef] | None


def _prepare_validation_records(mode, records, edges):
    _require_records(records)
    if mode == "draft":
        return _ValidationInputs(tuple(records), (), None, None, None, None)
    return _canonical_validation_inputs(records, edges)


def _canonical_validation_inputs(records, edges):
    _require_canonical_records(records)
    _require_canonical_edges(edges)
    typed_records, typed_edges = tuple(records), tuple(edges)
    by_id = _canonical_record_index(typed_records)
    graph_findings = tuple(_canonical_edge_findings(typed_records, typed_edges, by_id))
    graph_digest = graph_binding_sha256(typed_records, _unique_edges(typed_edges))
    digests = MappingProxyType({item.id: item.content_sha256 for item in typed_records})
    references = MappingProxyType({item.id: item.reference() for item in typed_records})
    source_references = MappingProxyType({
        item.id: _typed_source_references(item, typed_edges)
        for item in typed_records
    })
    mappings = tuple(_canonical_record_mapping(item) for item in typed_records)
    return _ValidationInputs(mappings, graph_findings, graph_digest, digests, references, source_references)


def _typed_source_references(record, edges):
    relation = _RELATIONS.get((record.kind, "source_refs"))
    if relation is None:
        return ()
    relation_id = relation[1]
    source_ref = record.reference()
    return tuple(sorted(
        (edge.target for edge in edges
         if edge.relation_schema_id == relation_id and edge.source == source_ref),
        key=_record_ref_sort_key,
    ))


def _record_ref_sort_key(reference):
    return (
        reference.id, reference.revision, reference.kind,
        reference.schema_version, reference.content_sha256,
    )


def _expected_classification_targets(inputs, authority_index, prior_manifest_sha256, target_inputs, check_catalog, contexts, artifact_store):
    if not _classification_target_inputs_are_ready(inputs, authority_index):
        return _empty_classification_targets()
    if not isinstance(contexts, Mapping):
        return _empty_classification_targets()
    catalog_sha = _classification_catalog_sha(check_catalog)
    if catalog_sha is None:
        return _empty_classification_targets()
    if any(not isinstance(value, ClassificationContext) for value in contexts.values()):
        raise ValidationError("Classification contexts must use the immutable typed contract.")
    if not isinstance(artifact_store, BundleStore):
        return _empty_classification_targets()
    target_sha = target_snapshot_sha256(target_inputs)
    if not _classification_context_artifacts_are_current(contexts, artifact_store):
        return _empty_classification_targets()
    return _derive_classification_targets(
        inputs, authority_index, prior_manifest_sha256, contexts, catalog_sha, target_sha,
    )


def _classification_target_inputs_are_ready(inputs, authority_index):
    return _is_sealed_authority_index(authority_index) and inputs.graph_digest is not None


def _empty_classification_targets():
    return MappingProxyType({})


def _classification_catalog_sha(check_catalog):
    if not isinstance(check_catalog, CheckCatalog):
        return None
    return check_catalog.content_sha256


def _classification_context_artifacts_are_current(contexts, artifact_store):
    try:
        for context in contexts.values():
            for source in context.raw_source_artifacts:
                artifact_store.read_artifact_reference(ArtifactReference(
                    source.raw_sha256, source.media_type, source.byte_length,
                ))
    except (ValidationError, DigestMismatchError):
        return False
    return True


def _derive_classification_targets(inputs, authority_index, prior_manifest_sha256,
                                   contexts, catalog_sha, target_sha):
    references = inputs.canonical_references or {}
    sources = inputs.source_references or {}
    return MappingProxyType({
        record_id: classification_target_sha256_for(
            reference, sources.get(record_id, ()), inputs.graph_digest,
            authority_index.policy_sha256, prior_manifest_sha256, contexts[record_id],
        )
        for record_id, reference in references.items()
        if record_id in contexts
        and contexts[record_id].target_snapshot_sha256 == target_sha
        and contexts[record_id].check_catalog_sha256 == catalog_sha
    })


def _require_canonical_records(records):
    if not all(isinstance(item, CanonicalRecord) for item in records):
        raise ValidationError("Canonical validation requires typed immutable records.")


def _require_canonical_edges(edges):
    if not isinstance(edges, Sequence) or isinstance(edges, (str, bytes)):
        raise ValidationError("Canonical validation requires an exact typed edge set.")
    if not all(isinstance(item, GraphEdge) for item in edges):
        raise ValidationError("Canonical validation requires an exact typed edge set.")


def _canonical_record_index(records):
    by_id = {item.id: item for item in records}
    if len(by_id) != len(records):
        raise ValidationError("Canonical record IDs must be unique.")
    return by_id


def _target_snapshot(target_inputs):
    if target_inputs is not None and not isinstance(target_inputs, Mapping):
        raise ValidationError("Target inputs must be an object.")
    return dict(target_inputs or {})


def _coverage_stage(declared, catalog, planned, observed, by_id, targets, findings, stage):
    findings.extend(_validate_declared_coverage(declared, by_id))
    coverage, check_findings = _verified_check_coverage(catalog, planned, observed, by_id, targets, stage)
    findings.extend(check_findings)
    return coverage


def _record_link_stage(by_id):
    findings = []
    digests = _record_digests(by_id, findings)
    findings.extend(_validate_record_links(by_id, digests))
    return findings


def _obligation_stage(by_id, targets, coverage, findings, authority_context):
    return _collect_obligations(by_id, targets, coverage, findings, authority_context)


def _policy_findings(by_id, state, coverage, authority_context):
    findings = _check_coverage(state.required, state.applicable_scenarios, by_id, coverage)
    findings.extend(_check_source_authority(by_id, authority_context))
    findings.extend(_check_task_cycles(by_id))
    return findings


def _bind_graph_manifest(manifest, graph_digest):
    if graph_digest is None:
        return manifest
    body = _manifest_body(manifest.required_ids, manifest.applicable_scenario_ids, manifest.owners,
                          manifest.evidence_mappings, manifest.applicability, manifest.policy_version, graph_digest)
    return ObligationManifest(
        manifest.required_ids, manifest.applicable_scenario_ids, manifest.owners,
        manifest.evidence_mappings, manifest.applicability, manifest.policy_version,
        context_identity_sha256("obligation_manifest", body), graph_digest,
    )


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
        actual = context_identity_sha256("draft_record", {key: value for key, value in record.items() if key != "content_digest"})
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


def _collect_obligations(by_id, targets, coverage, findings, authority_context):
    state = _ObligationState(set(), set(), {}, {}, {})
    for record_id, record in by_id.items():
        _collect_one_obligation(record_id, record, by_id, targets, coverage, findings, state, authority_context)
    return state


def _collect_one_obligation(record_id, record, by_id, targets, coverage, findings, state, authority_context):
    kind = record.get("kind")
    if not isinstance(kind, str) or kind not in _OBLIGATION_KINDS:
        return
    if not _is_required(record_id, kind, record, by_id, findings, authority_context):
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


def _is_required(record_id, kind, record, by_id, findings, authority_context):
    obligation = record.get("obligation", "required")
    if not isinstance(obligation, str) or obligation not in _INFORMATIVE_KINDS:
        findings.append(Finding("obligation_value", "Obligation must be required or informative.", record_id))
        return True
    return _is_informative_required(record_id, kind, obligation, record, by_id, findings, authority_context)


def _is_informative_required(record_id, kind, obligation, record, by_id, findings, authority_context):
    inherited = _is_inherited_required(record_id, kind, by_id, authority_context)
    if obligation == "informative" and inherited:
        findings.append(Finding("inherited_obligation", "An informative child cannot override an inherited required obligation.", record_id))
        return True
    if obligation == "informative":
        if not _has_informative_authority(record_id, record, authority_context):
            findings.append(Finding("informative_authority", "Informative classification needs approved source authority and independent intent review.", record_id))
            return True
        return False
    return True


def _has_informative_authority(record_id, record, authority_context):
    classification_target = authority_context.classification_targets.get(record_id)
    if classification_target is None:
        return False
    record_digest = authority_context.canonical_digests[record_id]
    return bool(authority_context.index.matching_proofs(
        record_id, record.get("revision"),
        record_digest, classification_target_sha256=classification_target,
    ))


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
            findings.extend(_applicability_coverage_findings(record_id, linked, applicable_scenarios, coverage))
            findings.extend(_criterion_scenario_backlinks(record_id, linked, by_id))
            continue
        if kind == "user_journey":
            findings.extend(_applicability_coverage_findings(record_id, linked, applicable_scenarios, {}))
    return findings


def _applicability_coverage_findings(record_id, linked, applicable_scenarios, coverage):
    has_applicable_scenario = any(item in applicable_scenarios for item in linked)
    if linked and not has_applicable_scenario and not coverage.get(record_id):
        return [Finding("inapplicable_scenario_coverage", "No declared scenario applies to the current target.", record_id)]
    return []


def _criterion_scenario_backlinks(criterion_id, linked, by_id):
    findings = []
    for scenario_id in linked:
        if scenario_id in by_id and criterion_id not in _ids(by_id[scenario_id], "criterion_ids"):
            findings.append(Finding("scenario_backlink", "Scenario coverage must link back to its criterion.", scenario_id))
    return findings


def _obligation_manifest(state):
    required = tuple(sorted(state.required))
    scenarios = tuple(sorted(state.applicable_scenarios))
    body = _manifest_body(required, scenarios, state.owners, state.evidence, state.applicability, "obligation-manifest-v1", None)
    return ObligationManifest(
        required_ids=required,
        applicable_scenario_ids=scenarios,
        owners=state.owners,
        evidence_mappings=state.evidence,
        applicability=state.applicability,
        policy_version="obligation-manifest-v1",
        digest=context_identity_sha256("obligation_manifest", body),
    )


def _manifest_body(required, scenarios, owners, evidence, applicability, version, graph_sha):
    body = {
        "policy_version": version, "required_ids": required,
        "applicable_scenario_ids": scenarios, "owners": owners,
        "evidence_mappings": evidence, "applicability": applicability,
    }
    if graph_sha is not None:
        body["graph_binding_sha256"] = graph_sha
    return body


def _validated_string_mapping(value):
    if not isinstance(value, Mapping):
        raise ValidationError("Manifest owners must be an object.")
    result = dict(value)
    if any(not _is_nonblank_text(key) or not _is_nonblank_text(item) for key, item in result.items()):
        raise ValidationError("Manifest owner identifiers must be non-empty text.")
    return result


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
    # The only caller supplies tuples emitted by _verified_check_coverage.
    return tuple(value)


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


def _check_source_authority(by_id, authority_context):
    sources = _source_record_ids(by_id)
    return _source_status_findings(by_id, sources, authority_context) + _normative_source_findings(by_id, sources)


def _source_record_ids(by_id):
    return {record_id for record_id, record in by_id.items() if record.get("kind") == "source"}


def _source_status_findings(by_id, sources, authority_context):
    findings = []
    for source_id in sources:
        record = by_id[source_id]
        reference = (authority_context.canonical_references or {}).get(source_id) if authority_context else None
        if reference is None:
            finding = _draft_source_status_finding(source_id, record)
            if finding is not None:
                findings.append(finding)
            continue
        finding = _verified_source_status_finding(source_id, record, reference, authority_context)
        if finding is not None:
            findings.append(finding)
    return findings


def _draft_source_status_finding(source_id, record):
    authority = record.get("authority")
    status = authority.get("decision_status") if isinstance(authority, Mapping) else None
    if _approved_source_status(status):
        return None
    return Finding("source_authority_status", "Draft source authority status is invalid or absent.", source_id)


def _verified_source_status_finding(source_id, record, reference, authority_context):
    raw_ref = record.get("raw_artifact_ref")
    if not isinstance(reference, RecordRef) or not isinstance(raw_ref, Mapping):
        return Finding("source_authority_status", "Source authority needs a trusted exact approval proof.", source_id)
    artifact_ref = _source_status_artifact_reference(source_id, raw_ref)
    if artifact_ref is None:
        return Finding("source_authority_status", "Source approval needs a valid raw artifact reference.", source_id)
    if _has_current_source_approval(reference, artifact_ref, source_id, authority_context):
        return None
    return Finding("source_authority_status", "Source authority needs a current trusted approval proof.", source_id)


def _source_status_artifact_reference(source_id, raw_ref):
    try:
        return ArtifactReference(**dict(raw_ref))
    except (TypeError, ValidationError):
        return None


def _has_current_source_approval(reference, artifact_ref, source_id, authority_context):
    index = authority_context.index if authority_context else None
    if not _is_sealed_authority_index(index):
        return False
    proofs = index.matching_source_approval(reference, artifact_ref.digest)
    expected_target = authority_context.classification_targets.get(source_id)
    return any(_source_approval_proof_matches_artifact(proof, expected_target, artifact_ref) for proof in proofs)


def _source_approval_proof_matches_artifact(proof, target_sha, artifact_ref):
    return (
        proof.classification_target_sha256 == target_sha
        and proof.raw_source_media_type == artifact_ref.media_type
        and proof.raw_source_byte_length == artifact_ref.byte_length
    )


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


def _is_inherited_required(record_id, kind, by_id, authority_context):
    """Return true when a required parent links to this record."""
    return any(_parent_is_required(parent, by_id, authority_context) for parent in _required_parents(record_id, kind, by_id))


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


def _parent_is_required(parent, by_id, authority_context):
    parent_id = parent.get("id")
    parent_obligation = parent.get("obligation", "required")
    if parent_obligation != "informative":
        return True
    return not _has_informative_authority(parent_id, parent, authority_context)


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
        _require_digest_values((self.digest,), "Artifact references need a full content digest.")
        if not _is_nonblank_text(self.media_type) or type(self.byte_length) is not int or self.byte_length < 0:
            raise ValidationError("Artifact references need a digest, media type, and byte length.")


@dataclass(frozen=True)
class SourceArtifact:
    raw_sha256: str
    locator: str
    byte_length: int
    spans: tuple[tuple[int, int], ...]
    artifact_ref: ArtifactReference

    def __post_init__(self):
        _validate_source_locator(self.locator, self.byte_length)
        _validate_source_artifact_link(self.raw_sha256, self.byte_length, self.artifact_ref)
        spans = _source_spans(self.spans, self.byte_length)
        if spans is None:
            raise ValidationError("Source byte spans must be immutable valid offset pairs.")
        object.__setattr__(self, "spans", spans)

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
        _validate_derivative_identity(self.derivative_sha256, self.parent_raw_sha256)
        _validate_transform_identity(self.transform_id, self.transform_version)
        _validate_artifact_link(self.derivative_sha256, self.artifact_ref)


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
    return _read_verified_artifact(artifact_store, source.artifact_ref, source.raw_sha256, source.byte_length)


def read_normalized_derivative(artifact_store: BundleStore, derivative: NormalizedSourceDerivative) -> bytes:
    if not isinstance(artifact_store, BundleStore) or not isinstance(derivative, NormalizedSourceDerivative):
        raise ValidationError("Derivative retrieval requires a typed artifact and store.")
    return _read_verified_artifact(artifact_store, derivative.artifact_ref, derivative.derivative_sha256, derivative.artifact_ref.byte_length)


def _validate_source_artifact(source):
    _validate_source_locator(source.locator, source.byte_length)
    _validate_source_artifact_link(source.raw_sha256, source.byte_length, source.artifact_ref)
    spans = _source_spans(source.spans, source.byte_length)
    if spans is None:
        raise ValidationError("Source byte spans must be immutable valid offset pairs.")
    return spans


def _validate_source_locator(locator, byte_length):
    if not _is_nonblank_text(locator) or type(byte_length) is not int or byte_length < 0:
        raise ValidationError("Source artifacts need a locator and non-negative byte length.")


def _validate_source_artifact_link(digest, byte_length, artifact_ref):
    if not _is_digest_text(digest) or not isinstance(artifact_ref, ArtifactReference):
        raise ValidationError("Source artifacts need an exact raw-byte artifact reference.")
    if (artifact_ref.digest, artifact_ref.byte_length, artifact_ref.media_type) != (digest, byte_length, "application/octet-stream"):
        raise ValidationError("Source artifact reference does not match raw provenance.")


def _validate_derivative_identity(digest, parent_digest):
    if not _is_digest_text(digest) or not _is_digest_text(parent_digest):
        raise ValidationError("Source derivatives need exact parent and content digests.")


def _validate_transform_identity(transform_id, transform_version):
    if not _is_nonblank_text(transform_id) or not _is_nonblank_text(transform_version):
        raise ValidationError("Source transforms need stable ID and version fields.")


def _validate_artifact_link(digest, artifact_ref):
    if not isinstance(artifact_ref, ArtifactReference) or artifact_ref.digest != digest:
        raise ValidationError("Derivative artifact reference does not match its identity.")


def _read_verified_artifact(store, reference, digest, byte_length):
    if reference.digest != digest or reference.byte_length != byte_length:
        raise ValidationError("Artifact reference does not match its declared provenance.")
    content = store.read_artifact_reference(reference)
    if len(content) != byte_length or sha256_bytes(content) != digest:
        raise ValidationError("Stored artifact bytes do not match the immutable digest and length.")
    return content


def _source_spans(spans, byte_length):
    if not isinstance(spans, Sequence) or isinstance(spans, (str, bytes)):
        return None
    pairs = []
    for span in spans:
        pair = _source_span(span, byte_length)
        if pair is None:
            return None
        pairs.append(pair)
    return tuple(pairs)


def _source_span(span, byte_length):
    if not isinstance(span, Sequence) or isinstance(span, (str, bytes)) or len(span) != 2:
        return None
    start, end = span
    if type(start) is not int or type(end) is not int:
        return None
    if start < 0 or end < start or end > byte_length:
        return None
    return (start, end)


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
        requirements = _unique_nonblank_ids(requirement_ids, "Check requirements")
        criteria = _unique_nonblank_ids(criterion_ids, "Check criteria")
        frozen_applicability = freeze_json(applicability)
        digest = _check_definition_digest(id, revision, check_type, owner, requirements, criteria, profile, frozen_applicability)
        return cls(id, revision, digest, check_type, owner, requirements, criteria, profile, frozen_applicability)

    def __post_init__(self):
        requirements = _unique_nonblank_ids(self.requirement_ids, "Check requirements")
        criteria = _unique_nonblank_ids(self.criterion_ids, "Check criteria")
        if not _is_nonblank_text(self.id) or type(self.revision) is not int or self.revision < 1:
            raise ValidationError("Check definitions need a stable ID and positive revision.")
        if not all(_is_nonblank_text(item) for item in (self.check_type, self.owner, self.profile)):
            raise ValidationError("Check definitions need a type, owner, and profile.")
        object.__setattr__(self, "requirement_ids", requirements)
        object.__setattr__(self, "criterion_ids", criteria)
        applicability = freeze_json(self.applicability)
        if not isinstance(applicability, Mapping):
            raise ValidationError("Check applicability must be an immutable object.")
        object.__setattr__(self, "applicability", applicability)
        if not _is_digest_text(self.content_sha256) or self.content_sha256 != check_definition_sha256(self):
            raise ValidationError("Check definition SHA does not match its immutable content.")

    def reference(self):
        return CheckRef(self.id, self.revision, self.content_sha256)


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
        return context_identity_sha256("check_catalog", {"catalog_version": "check-catalog-v3", "definitions": entries})


@dataclass(frozen=True)
class PlannedCoverage:
    criterion_id: str
    checks: tuple["CheckRef", ...]

    def __post_init__(self):
        if not _is_nonblank_text(self.criterion_id) or not isinstance(self.checks, Sequence) or isinstance(self.checks, (str, bytes)):
            raise ValidationError("Planned checks need a criterion and immutable pinned definitions.")
        refs = tuple(self.checks)
        if not all(isinstance(item, CheckRef) for item in refs) or len({item.id for item in refs}) != len(refs):
            raise ValidationError("Planned checks must use unique immutable check references.")
        object.__setattr__(self, "checks", refs)


@dataclass(frozen=True)
class CheckRef:
    id: str
    revision: int
    content_sha256: str

    def __post_init__(self):
        if not _is_nonblank_text(self.id) or type(self.revision) is not int or self.revision < 1 or not _is_digest_text(self.content_sha256):
            raise ValidationError("Pinned check references need an exact ID, revision, and digest.")


@dataclass(frozen=True)
class ObservedCheck:
    """Caller-claimed result; this value is not authenticated host evidence."""

    check_id: str
    revision: int
    content_sha256: str
    outcome: str
    evidence_sha256: str

    def __post_init__(self):
        if not _is_nonblank_text(self.check_id) or type(self.revision) is not int or self.revision < 1:
            raise ValidationError("Observed checks need an exact ID and positive revision.")
        _require_digest_values((self.content_sha256, self.evidence_sha256), "Observed checks need exact definition and evidence digests.")
        if self.outcome not in {"passed", "failed", "blocked"}:
            raise ValidationError("Observed check outcome must be passed, failed, or blocked.")


def check_definition_sha256(definition):
    if not isinstance(definition, CheckDefinition):
        raise ValidationError("Check definition identity requires a typed definition.")
    return _check_definition_digest(
        definition.id, definition.revision, definition.check_type, definition.owner,
        definition.requirement_ids, definition.criterion_ids, definition.profile,
        definition.applicability,
    )


def _unique_nonblank_ids(values, label):
    if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
        raise ValidationError(f"{label} need a sequence of identifiers.")
    items = tuple(values)
    if not all(_is_nonblank_text(item) for item in items) or len(items) != len(set(items)):
        raise ValidationError(f"{label} need unique non-empty identifiers.")
    return items


def _require_digest_values(values, message):
    if not all(_is_digest_text(value) for value in values):
        raise ValidationError(message)


def _check_definition_digest(check_id, revision, check_type, owner, requirements, criteria, profile, applicability):
    return context_identity_sha256("check_definition", {
        "identity_version": "check-definition-v3", "id": check_id,
        "revision": revision, "check_type": check_type,
        "owner": owner, "requirement_ids": requirements,
        "criterion_ids": criteria, "profile": profile,
        "applicability": applicability,
    })


def _verified_check_coverage(catalog, planned, observed, by_id, targets, stage):
    definitions, findings = _check_definitions(catalog)
    observed_keys, evidence_findings = _index_observed_evidence(observed)
    if stage != "execution":
        observed_keys = {}
    findings.extend(evidence_findings)
    coverage = {}
    if not isinstance(planned, Sequence) or isinstance(planned, (str, bytes)):
        return coverage, findings + [Finding("planned_check_shape", "Planned coverage must be a sequence of typed check bindings.")]
    for plan in planned:
        _collect_plan_coverage(plan, definitions, by_id, targets, observed_keys, coverage, findings, stage)
    return {key: tuple(values) for key, values in coverage.items()}, findings


def _check_definitions(catalog):
    if catalog is None:
        return {}, []
    if not isinstance(catalog, CheckCatalog):
        return {}, [Finding("check_catalog_shape", "Current checks need an immutable check catalog.")]
    return {item.id: item for item in catalog.definitions}, []


def _collect_plan_coverage(plan, definitions, by_id, targets, observed, coverage, findings, stage):
    if not isinstance(plan, PlannedCoverage) or plan.criterion_id not in by_id:
        findings.append(Finding("planned_check_target", "Planned checks must target a known criterion.", getattr(plan, "criterion_id", None)))
        return
    criterion = by_id[plan.criterion_id]
    for check_ref in plan.checks:
        binding_findings = _check_plan_binding(check_ref, criterion, definitions, by_id, targets)
        findings.extend(binding_findings)
        if not binding_findings and criterion.get("kind") == "acceptance_criterion":
            coverage.setdefault(plan.criterion_id, []).append(check_ref.id)
        if not binding_findings and stage == "execution":
            findings.extend(_check_execution_evidence(check_ref, criterion, observed))


def _index_observed_evidence(observed):
    grouped = {}
    findings = []
    if not isinstance(observed, Sequence) or isinstance(observed, (str, bytes)):
        return {}, [Finding("invalid_check_evidence", "Current observations must be a sequence.")]
    for item in observed:
        if not isinstance(item, ObservedCheck):
            findings.append(Finding("invalid_check_evidence", "Current execution evidence must use the typed observation contract."))
            continue
        findings.append(Finding("untrusted_check_observation", "Caller-supplied observations are claims, not authenticated current host evidence.", item.check_id))
        key = (item.check_id, item.revision, item.content_sha256)
        grouped.setdefault(key, []).append(item)
    accepted = {}
    for key, items in grouped.items():
        distinct = {(item.outcome, item.evidence_sha256) for item in items}
        if len(distinct) != 1:
            findings.append(Finding("conflicting_check_evidence", "One pinned check cannot have conflicting current observations.", key[0]))
        else:
            accepted[key] = items[0]
    return accepted, findings


def _check_plan_binding(check_ref, criterion, definitions, by_id, targets):
    criterion_id = criterion["id"]
    definition = definitions.get(check_ref.id)
    if definition is None:
        return [Finding("unknown_check", "A planned check must resolve to an immutable catalog definition.", criterion_id)]
    identity_issue = _check_binding_issue(check_ref, definition, criterion, by_id)
    if identity_issue:
        return [Finding(identity_issue[0], identity_issue[1], criterion_id)]
    applicable = _planned_check_applicability(definition, targets)
    if applicable is not True:
        code = "inapplicable_check" if applicable is False else "unknown_check_applicability"
        message = "The planned check does not apply to this target." if applicable is False else "The planned check applicability is unknown for this target."
        return [Finding(code, message, criterion_id)]
    return []


def _check_execution_evidence(check_ref, criterion, observed):
    criterion_id = criterion["id"]
    evidence = observed.get((check_ref.id, check_ref.revision, check_ref.content_sha256))
    if evidence is None:
        return [Finding("unobserved_check", "A planned check is not current execution evidence.", criterion_id)]
    if evidence.outcome != "passed":
        return [Finding("invalid_check_evidence", "Check evidence must record a passed outcome and immutable evidence SHA.", criterion_id)]
    return []


def _check_binding_issue(reference, definition, criterion, by_id):
    if (reference.revision, reference.content_sha256) != (definition.revision, definition.content_sha256):
        return ("stale_check_pin", "The planned check pin does not match its immutable catalog definition.")
    if definition.profile != CONTEXT_BUNDLE_CONTRACT.execution_profile:
        return ("check_contract", "The check profile does not match the context-acceptance contract.")
    owner = by_id.get(definition.owner)
    requirement_ids = set(_ids(criterion, "requirement_ids"))
    if owner is None or owner.get("kind") != "task" or definition.owner != criterion.get("accountable_task"):
        return ("check_ownership", "The check owner must be the criterion's accountable task.")
    if criterion["id"] not in definition.criterion_ids or not requirement_ids <= set(definition.requirement_ids):
        return ("check_ownership", "The check must own the criterion and its requirements.")
    return None


def _planned_check_applicability(definition, targets):
    return _applicable(definition.applicability, targets)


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
    prior_manifest_sha256: str | None = None,
    classification_contexts: Mapping[str, ClassificationContext] | None = None,
    artifact_store: BundleStore | None = None,
    stage: str = "planning",
) -> BundleValidation:
    """Validate one canonical graph with obligations, authority, checks and task DAG."""
    return validate_bundle(
        records, mode=mode, edges=edges, target_inputs=target_inputs,
        check_catalog=check_catalog, planned_coverage=planned_coverage,
        observed_evidence=observed_evidence, authority_index=authority_index,
        prior_manifest_sha256=prior_manifest_sha256,
        classification_contexts=classification_contexts, artifact_store=artifact_store, stage=stage,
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
    endpoint_finding = _edge_endpoint_identity_finding(edge, by_id)
    if endpoint_finding:
        return [endpoint_finding]
    revision_finding = _edge_reference_mismatch(edge, by_id, "revision", "stale_target_revision", "Graph edges must pin current record revisions.")
    if revision_finding:
        return [revision_finding]
    digest_finding = _edge_reference_mismatch(edge, by_id, "content_sha256", "wrong_target_digest", "Graph edge digest does not match canonical record bytes.")
    if digest_finding:
        return [digest_finding]
    return _edge_declaration_finding(edge, expected)


def _edge_endpoint_identity_finding(edge, by_id):
    source = by_id.get(edge.source.id)
    target = by_id.get(edge.target.id)
    if source is None or target is None:
        return Finding("orphan_edge", "Every graph edge endpoint must resolve to a canonical record.")
    if source.kind != edge.source.kind or target.kind != edge.target.kind:
        return Finding("wrong_target_kind", "Graph edge kind does not match its canonical endpoint.")
    return None


def _edge_reference_mismatch(edge, by_id, attribute, code, message):
    source, target = by_id[edge.source.id], by_id[edge.target.id]
    if getattr(source, attribute) != getattr(edge.source, attribute) or getattr(target, attribute) != getattr(edge.target, attribute):
        return Finding(code, message)
    return None


def _edge_declaration_finding(edge, expected):
    if _edge_identity(edge) not in expected:
        return [Finding("extra_edge", "Graph contains a relationship not declared by record schema.")]
    return []


def _edge_identity(edge):
    return edge.relation_schema_id, edge.source.id, edge.target.id, edge_sha256(edge)


def _empty_obligation_manifest(graph_digest):
    body = _manifest_body((), (), {}, {}, {}, "obligation-manifest-v1", graph_digest)
    return ObligationManifest((), (), {}, {}, {}, "obligation-manifest-v1", context_identity_sha256("obligation_manifest", body), graph_digest)
