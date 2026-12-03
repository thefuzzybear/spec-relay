"""Typed validation for canonical context records and mandatory coverage."""

from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import PurePosixPath
import re
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from .errors import DigestMismatchError, ValidationError
from .identity import (
    SERIALIZATION_PROFILE, CanonicalRecord, ClassificationContext, GraphEdge, RecordRef, canonical_json,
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
    source_provenance: tuple["DirectApplicabilitySourceProvenanceV2", ...]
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


def _validated_sequence(value, message):
    if not _content_schema_sequence_is_valid(value):
        raise ValidationError(message)
    return tuple(value)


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
    "user_journey": RecordContentSchema(
        "user_journey", ("actor", "goal", "preconditions", "steps", "expected_outcomes", "scenario_ids", "requirement_ids"),
        (("actor", "text"), ("goal", "content"), ("preconditions", "sequence"),
         ("steps", "nonempty_sequence"), ("expected_outcomes", "nonempty_sequence"),
         ("scenario_ids", "nonempty_references"), ("requirement_ids", "nonempty_references")),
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


DIRECT_APPLICABILITY_V2_VERSION = "direct-applicability-v2"
PROFILE_LINKS_V1_VERSION = "spec-relay-links-v1"
PROFILE_FOUNDATION_V1_VERSION = "profile-foundation-v1"
PARENT_APPLICABILITY_V1_VERSION = "parent-applicability-v1"
RESOLVED_OBLIGATION_MANIFEST_V2_VERSION = "resolved-obligation-manifest-v2"
P0_PROJECTION_POLICY_V1_ID = "p0-native-obligation-projection-v1"
_PROFILE_FOUNDATION_SEAL = object()


@dataclass(frozen=True)
class ProfileFindingV1:
    stage: str
    code: str
    record_id: str | None = None

    def __post_init__(self):
        if not _is_nonblank_text(self.stage) or not _is_nonblank_text(self.code):
            raise ValidationError("Profile findings need a stage and code.")
        if self.record_id is not None and not _is_nonblank_text(self.record_id):
            raise ValidationError("Profile finding record IDs must be non-empty or null.")


@dataclass(frozen=True)
class DirectApplicabilityResultV2:
    record_ref: RecordRef
    predicate: Any
    value: bool | None
    source_refs: tuple[RecordRef, ...]
    source_provenance: tuple[ApplicabilitySourceProvenance, ...]
    finding_codes: tuple[str, ...] = ()

    def __post_init__(self):
        _validate_direct_applicability_v2_result(self)
        object.__setattr__(self, "predicate", freeze_json(self.predicate))
        provenance = tuple(sorted(self.source_provenance, key=lambda item: _record_ref_sort_key(item.record_ref)))
        refs = tuple(item.record_ref for item in provenance)
        if len(set(refs)) != len(refs):
            raise ValidationError("Applicability source provenance cannot repeat a record.")
        object.__setattr__(self, "source_refs", refs)
        object.__setattr__(self, "source_provenance", provenance)
        object.__setattr__(self, "finding_codes", tuple(sorted(set(self.finding_codes))))

    def to_mapping(self):
        return {
            "record_ref": self.record_ref.to_mapping(), "predicate": json_value(self.predicate),
            "value": self.value, "source_refs": [ref.to_mapping() for ref in self.source_refs],
            "source_provenance": [item.to_mapping() for item in self.source_provenance],
            "finding_codes": self.finding_codes,
        }


@dataclass(frozen=True)
class DirectApplicabilitySourceProvenanceV2:
    record_ref: RecordRef
    raw_artifact_reference: "ArtifactReference | None"

    def __post_init__(self):
        if not isinstance(self.record_ref, RecordRef) or self.record_ref.kind != "source":
            raise ValidationError("Applicability provenance must pin an exact source record.")
        if self.raw_artifact_reference is not None and not isinstance(self.raw_artifact_reference, ArtifactReference):
            raise ValidationError("Source provenance artifact references must use the immutable artifact type.")

    def to_mapping(self):
        return {
            "record_ref": self.record_ref.to_mapping(),
            "raw_artifact_reference": None if self.raw_artifact_reference is None else {
                "digest": self.raw_artifact_reference.digest,
                "media_type": self.raw_artifact_reference.media_type,
                "byte_length": self.raw_artifact_reference.byte_length,
            },
        }


@dataclass(frozen=True)
class DirectApplicabilityManifestV2:
    schema_version: str
    schema_sha256: str
    target_snapshot_sha256: str
    record_refs: tuple[RecordRef, ...]
    results: Mapping[str, DirectApplicabilityResultV2]
    blocking_record_ids: tuple[str, ...]
    findings: tuple[ProfileFindingV1, ...]
    digest: str

    def __post_init__(self):
        _validate_direct_applicability_v2_manifest(self)
        object.__setattr__(self, "record_refs", tuple(self.record_refs))
        object.__setattr__(self, "results", MappingProxyType(dict(sorted(self.results.items()))))
        object.__setattr__(self, "blocking_record_ids", tuple(sorted(set(self.blocking_record_ids))))
        object.__setattr__(self, "findings", tuple(sorted(self.findings, key=_profile_finding_key)))

    @property
    def readiness_blocked(self) -> bool:
        return bool(self.blocking_record_ids or self.findings)


@dataclass(frozen=True)
class ProfileLinkFindingV1:
    code: str
    relation_schema_id: str
    source_id: str | None = None
    target_id: str | None = None

    def __post_init__(self):
        if not _is_nonblank_text(self.code) or not _is_nonblank_text(self.relation_schema_id):
            raise ValidationError("Profile link findings need a code and relation.")
        if any(value is not None and not _is_nonblank_text(value)
               for value in (self.source_id, self.target_id)):
            raise ValidationError("Profile link finding IDs must be non-empty or null.")


@dataclass(frozen=True)
class ProfileLinkValidationV1:
    schema_version: str
    registry_sha256: str
    record_refs: tuple[RecordRef, ...]
    edges: tuple[GraphEdge, ...]
    findings: tuple[ProfileLinkFindingV1, ...]
    strict_graph_sha256: str
    digest: str

    def __post_init__(self):
        _validate_profile_link_validation(self)
        object.__setattr__(self, "record_refs", tuple(self.record_refs))
        object.__setattr__(self, "edges", tuple(self.edges))
        object.__setattr__(self, "findings", tuple(sorted(self.findings, key=_profile_link_finding_key)))

    @property
    def valid(self) -> bool:
        return not self.findings


@dataclass(frozen=True)
class ProfileFoundationValidationV1:
    schema_version: str
    generic_validation: BundleValidation
    record_refs: tuple[RecordRef, ...]
    target_inputs: Mapping[str, Any]
    target_snapshot_sha256: str
    record_set_sha256: str
    legacy_graph_sha256: str
    strict_graph_sha256: str
    direct_applicability_v2: DirectApplicabilityManifestV2
    content_completeness: ContentCompletenessResult
    strict_links: ProfileLinkValidationV1
    authority_snapshot_sha256: str | None
    authority_policy_sha256: str | None
    check_catalog_sha256: str | None
    coverage_inputs_sha256: str
    blockers: tuple[ProfileFindingV1, ...]
    foundation_sha256: str
    _seal: object = field(repr=False, compare=False)

    def __init__(self, *args, **kwargs):
        raise ValidationError("Profile foundations are created only by canonical validation.")

    @property
    def blocked(self) -> bool:
        return bool(self.blockers)

    @property
    def freeze_ready(self) -> bool:
        """P0 exposes evidence for the later profile gate but never grants readiness."""
        return False


@dataclass(frozen=True)
class ParentApplicabilityEntryV1:
    parent_ref: RecordRef | None
    record_ref: RecordRef
    value: bool | None

    def __post_init__(self):
        _validate_parent_applicability_entry(self)

    def to_mapping(self):
        return {
            "parent_ref": None if self.parent_ref is None else self.parent_ref.to_mapping(),
            "record_ref": self.record_ref.to_mapping(), "value": self.value,
        }


@dataclass(frozen=True)
class ParentApplicabilityV1:
    schema_version: str
    rule_descriptor: Mapping[str, Any]
    rule_sha256: str
    foundation_sha256: str
    direct_applicability_sha256: str
    record_refs: tuple[RecordRef, ...]
    target_snapshot_sha256: str
    entries: tuple[ParentApplicabilityEntryV1, ...]
    blockers: tuple[str, ...]
    digest: str

    def __post_init__(self):
        _validate_parent_applicability_result(self)
        object.__setattr__(self, "rule_descriptor", freeze_json(self.rule_descriptor))
        object.__setattr__(self, "record_refs", tuple(self.record_refs))
        object.__setattr__(self, "entries", tuple(sorted(
            self.entries, key=lambda item: _record_ref_sort_key(item.record_ref),
        )))
        object.__setattr__(self, "blockers", tuple(sorted(set(self.blockers))))

    @classmethod
    def create(cls, *, rule_descriptor, rule_sha256, foundation, entries, blockers):
        descriptor = freeze_json(rule_descriptor)
        refs = tuple(foundation.record_refs)
        entries = _validated_sequence(entries, "Parent applicability entries must be a sequence.")
        if not all(isinstance(item, ParentApplicabilityEntryV1) for item in entries):
            raise ValidationError("Parent applicability entries must use their typed contract.")
        entries = tuple(sorted(entries, key=lambda item: _record_ref_sort_key(item.record_ref)))
        blockers = _validated_sequence(blockers, "Parent applicability blockers must be a sequence.")
        if not all(_is_nonblank_text(item) for item in blockers):
            raise ValidationError("Parent applicability blockers must be non-empty codes.")
        blockers = tuple(sorted(set(blockers)))
        body = _parent_applicability_body(
            descriptor, rule_sha256, foundation.foundation_sha256,
            foundation.direct_applicability_v2.digest, refs,
            foundation.target_snapshot_sha256, entries, blockers,
        )
        return cls(
            PARENT_APPLICABILITY_V1_VERSION, descriptor, rule_sha256,
            foundation.foundation_sha256, foundation.direct_applicability_v2.digest,
            refs, foundation.target_snapshot_sha256, entries, blockers,
            context_identity_sha256("parent_applicability", body),
        )

    @property
    def values(self) -> Mapping[str, bool | None]:
        return MappingProxyType({entry.record_ref.id: entry.value for entry in self.entries})


@dataclass(frozen=True)
class ResolvedObligationManifestV2:
    schema_version: str
    p0_policy_id: str
    p0_policy_sha256: str
    p0_policy: Mapping[str, Any]
    parent_rule_id: str
    parent_rule_sha256: str
    foundation_sha256: str
    parent_applicability_sha256: str
    record_set_sha256: str
    strict_graph_sha256: str
    target_snapshot_sha256: str
    applicability_schema_sha256: str
    applicability_result_sha256: str
    content_schema_sha256: str
    content_result_sha256: str
    relation_registry_sha256: str
    authority_snapshot_sha256: str | None
    authority_policy_sha256: str | None
    check_catalog_sha256: str | None
    coverage_inputs_sha256: str
    record_refs: tuple[RecordRef, ...]
    required_ids: tuple[str, ...]
    applicable_scenario_ids: tuple[str, ...]
    owners: Mapping[str, str]
    evidence_mappings: Mapping[str, tuple[str, ...]]
    applicability: Mapping[str, bool | None]
    blockers: tuple[str, ...]
    manifest_sha256: str

    def __post_init__(self):
        _validate_resolved_obligation_manifest_v2(self)
        object.__setattr__(self, "p0_policy", freeze_json(self.p0_policy))
        object.__setattr__(self, "record_refs", tuple(self.record_refs))
        object.__setattr__(self, "required_ids", tuple(sorted(set(self.required_ids))))
        object.__setattr__(self, "applicable_scenario_ids", tuple(sorted(set(self.applicable_scenario_ids))))
        object.__setattr__(self, "owners", MappingProxyType(dict(sorted(self.owners.items()))))
        object.__setattr__(self, "evidence_mappings", MappingProxyType({
            key: tuple(value) for key, value in sorted(self.evidence_mappings.items())
        }))
        object.__setattr__(self, "applicability", MappingProxyType(dict(sorted(self.applicability.items()))))
        object.__setattr__(self, "blockers", tuple(sorted(set(self.blockers))))

    @property
    def blocked(self) -> bool:
        return bool(self.blockers)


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
        if source is None:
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
    return kind == "source" and field_name == "raw_artifact_ref"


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


def _content_value_matches_shape(value, shape):
    return _CONTENT_SHAPE_VALIDATORS[shape](value)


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
    execution_config: Mapping[str, Any] | None = None

    @classmethod
    def create(cls, *, id, revision, check_type, owner, requirement_ids, criterion_ids, profile, applicability,
               execution_config=None):
        requirements = _unique_nonblank_ids(requirement_ids, "Check requirements")
        criteria = _unique_nonblank_ids(criterion_ids, "Check criteria")
        frozen_applicability = freeze_json(applicability)
        frozen_execution = _validate_check_execution_config(execution_config)
        digest = _check_definition_digest(id, revision, check_type, owner, requirements, criteria,
                                          profile, frozen_applicability, frozen_execution)
        return cls(id, revision, digest, check_type, owner, requirements, criteria, profile,
                   frozen_applicability, frozen_execution)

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
        execution_config = _validate_check_execution_config(self.execution_config)
        object.__setattr__(self, "execution_config", execution_config)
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
        definition.applicability, definition.execution_config,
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


def _check_definition_digest(check_id, revision, check_type, owner, requirements, criteria, profile,
                             applicability, execution_config=None):
    value = {
        "identity_version": "check-definition-v3" if execution_config is None else "check-definition-v4",
        "id": check_id, "revision": revision, "check_type": check_type,
        "owner": owner, "requirement_ids": requirements,
        "criterion_ids": criteria, "profile": profile,
        "applicability": applicability,
    }
    if execution_config is not None:
        value["execution_config"] = execution_config
    return context_identity_sha256("check_definition", value)


def _validate_check_execution_config(value):
    """Validate an immutable command plan without claiming to run it."""
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValidationError("Check execution configuration must be an immutable object.")
    version = value.get("schema")
    if version == "context-check-execution-v1":
        if set(value) != {"schema", "executable", "executable_sha256", "argv", "working_directory",
                          "environment", "timeout_seconds", "isolation_policy"}:
            raise ValidationError("Check execution configuration needs the exact supported fields.")
        executable = value["executable"]
        if (not isinstance(executable, str) or not executable.startswith("/")
                or "\0" in executable or PurePosixPath(executable).as_posix() != executable
                or ".." in PurePosixPath(executable).parts
                or not _is_digest_text(value["executable_sha256"])):
            raise ValidationError("Check execution configuration needs an exact absolute executable pin.")
        executable_config = {"executable": executable, "executable_sha256": value["executable_sha256"]}
    elif version == "context-check-execution-v2":
        if set(value) != {"schema", "runtime", "argv", "working_directory", "environment",
                          "timeout_seconds", "isolation_policy"}:
            raise ValidationError("Docker check configuration needs the exact supported fields.")
        runtime = value["runtime"]
        if (not isinstance(runtime, Mapping) or set(runtime) != {
                "kind", "image_ref", "image_digest", "executable", "executable_sha256"}
                or runtime.get("kind") != "docker"):
            raise ValidationError("Docker checks need an exact image and executable pin.")
        image_ref, image_digest, executable = runtime["image_ref"], runtime["image_digest"], runtime["executable"]
        if (not isinstance(image_digest, str) or not _is_digest_text(image_digest)
                or not isinstance(image_ref, str) or not image_ref.endswith("@sha256:" + image_digest)
                or not isinstance(executable, str) or not executable.startswith("/")
                or PurePosixPath(executable).as_posix() != executable or ".." in PurePosixPath(executable).parts
                or "\0" in executable or not _is_digest_text(runtime["executable_sha256"])):
            raise ValidationError("Docker checks need a digest-pinned image and exact in-image executable.")
        executable_config = {"runtime": dict(runtime)}
    else:
        raise ValidationError("Check execution configuration needs a supported schema version.")
    argv = value["argv"]
    if (not isinstance(argv, Sequence) or isinstance(argv, (str, bytes)) or len(argv) > 128
            or any(not isinstance(item, str) or "\0" in item or len(item.encode("utf-8")) > 4096 for item in argv)
            or sum(len(item.encode("utf-8")) for item in argv) > 65536):
        raise ValidationError("Check execution arguments must be a bounded exact argument list.")
    cwd = value["working_directory"]
    if (not isinstance(cwd, str) or not cwd or "\0" in cwd or "\\" in cwd
            or cwd.startswith("/") or any(part in {"", ".", ".."} for part in cwd.split("/"))
            and cwd != "."):
        raise ValidationError("Check working directory must be a safe path inside the candidate.")
    environment = value["environment"]
    safe_environment = {
        "CI", "LANG", "LC_ALL", "TZ", "PATH", "NO_COLOR", "TERM",
        "PGHOST", "PGPORT", "PGUSER", "PGDATABASE", "PGSSLMODE",
    }
    if (not isinstance(environment, Mapping) or len(environment) > 128
            or any(not isinstance(key, str) for key in environment)
            or any(key not in safe_environment for key in environment)
            or any(not isinstance(key, str) or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", key) is None
                   or not isinstance(item, str) or "\0" in item or len(item.encode("utf-8")) > 8192
                   for key, item in environment.items())
            or sum(len(key.encode("utf-8")) + len(item.encode("utf-8")) for key, item in environment.items()) > 65536):
        raise ValidationError("Check environment must use the safe exact key set and bounded string values.")
    path_value = environment.get("PATH")
    if path_value is not None and any(
            not item.startswith("/") or os.path.normpath(item) != item or item == "/"
            for item in path_value.split(":")):
        raise ValidationError("Check PATH entries must use normalized absolute directories.")
    timeout = value["timeout_seconds"]
    if type(timeout) is not int or not 1 <= timeout <= 3600:
        raise ValidationError("Check timeout must be an integer from 1 to 3600 seconds.")
    policy = _validate_check_isolation_policy(value["isolation_policy"], version)
    return freeze_json({
        "schema": version, **executable_config, "argv": list(argv),
        "working_directory": cwd, "environment": dict(environment),
        "timeout_seconds": timeout, "isolation_policy": json_value(policy),
    })


def _validate_check_isolation_policy(value, execution_version="context-check-execution-v1"):
    if (not isinstance(value, Mapping) or set(value) != {
            "schema", "profile", "network", "candidate_access", "scratch_access",
            "credential_access", "child_processes"}
            or value.get("schema") != "context-check-isolation-v1"
            or value.get("profile") not in {"darwin_seatbelt_v1", "linux_namespace_v1", "docker_container_v1"}
            or value.get("candidate_access") != "read_only"
            or value.get("scratch_access") != "private"
            or value.get("credential_access") != "deny"
            or value.get("child_processes") not in {"contained", "deny"}
            or execution_version == "context-check-execution-v2"
                and (value.get("profile") != "docker_container_v1" or value.get("child_processes") != "contained")
            or execution_version == "context-check-execution-v1" and value.get("profile") == "docker_container_v1"):
        raise ValidationError("Check isolation policy needs a supported closed profile and exact controls.")
    network = value["network"]
    if (not isinstance(network, Mapping) or set(network) != {"mode", "endpoints"}
            or network.get("mode") not in {"none", "allowlist"}
            or not isinstance(network.get("endpoints"), Sequence)
            or isinstance(network.get("endpoints"), (str, bytes))):
        raise ValidationError("Check network policy needs an explicit mode and endpoint list.")
    endpoints = tuple(network["endpoints"])
    if (len(endpoints) > 64 or any(not isinstance(item, str) for item in endpoints)
            or len(set(endpoints)) != len(endpoints)
            or network["mode"] == "none" and endpoints
            or network["mode"] == "allowlist" and not endpoints):
        raise ValidationError("Check network endpoints must match the explicit network mode.")
    for endpoint in endpoints:
        _validate_check_network_endpoint(endpoint)
    return freeze_json({
        "schema": "context-check-isolation-v1", "profile": value["profile"],
        "network": {"mode": network["mode"], "endpoints": sorted(endpoints)},
        "candidate_access": "read_only", "scratch_access": "private",
        "credential_access": "deny", "child_processes": value["child_processes"],
    })


def _validate_check_network_endpoint(value):
    if not isinstance(value, str) or len(value) > 512 or "\0" in value:
        raise ValidationError("Check network endpoints must use an exact supported address form.")
    if value.startswith("unix:"):
        path = value[5:]
        if (not path.startswith("/") or PurePosixPath(path).as_posix() != path
                or ".." in PurePosixPath(path).parts):
            raise ValidationError("Unix check endpoints need a normalized absolute socket path.")
        return
    match = re.fullmatch(r"tcp://(\[[0-9a-fA-F:]+\]|[0-9.]+):([0-9]{1,5})", value)
    if match is None:
        raise ValidationError("TCP check endpoints must use a numeric IP address and port.")
    address = match.group(1).strip("[]")
    try:
        ipaddress.ip_address(address)
    except ValueError as exc:
        raise ValidationError("TCP check endpoints must use a numeric IP address.") from exc
    if not 1 <= int(match.group(2)) <= 65535:
        raise ValidationError("TCP check endpoint port is outside its supported range.")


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
    ("user_journey", "requirement_ids"): ("requirement", "journey.requirement_ids.v1"),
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


# The strict profile seams are additive and leave all v1 identities unchanged.
_PROFILE_PREDICATE_SCHEMA = {
    "version": DIRECT_APPLICABILITY_V2_VERSION,
    "forms": {"unconditional": [None, {}], "equals": "non-empty direct-key scalar map"},
    "comparison": "canonical JCS scalar bytes", "unknown_policy": "block",
}
_PROFILE_RELATION_RULES = {
    "spec-relay-link.implements.v1": ({"task", "component", "workflow"}, {"requirement", "acceptance_criterion"}),
    "spec-relay-link.governed_by.v1": ({"decision", "component", "contract", "workflow", "requirement", "acceptance_criterion", "user_journey", "scenario", "task", "repository_anchor", "review"}, {"policy", "constraint"}),
    "task.depends_on.v1": ({"task"}, {"task"}),
    "spec-relay-link.uses_contract.v1": ({"component", "workflow", "task"}, {"contract"}),
    "spec-relay-link.verified_by.v1": ({"requirement", "acceptance_criterion", "user_journey", "task"}, {"scenario"}),
    "spec-relay-link.reads.v1": ({"component", "workflow", "task"}, {"source", "repository_anchor"}),
    "spec-relay-link.writes.v1": ({"component", "workflow", "task"}, {"repository_anchor"}),
    "spec-relay-link.owned_by.v1": ({"component", "workflow", "requirement", "acceptance_criterion", "scenario", "task", "repository_anchor", "review"}, {"task"}),
}
_P0_PROJECTION_POLICY = {
    "policy_id": P0_PROJECTION_POLICY_V1_ID, "algorithm_version": "1",
    "required_ids": "canonical graph obligations", "scenario_policy": "applicability true",
    "unknown_policy": "block",
    "owner_projection": "criterion.accountable_task_to_task.v1",
    "owner_projection_algorithm_version": "1",
    "evidence_mapping_projection": "scenario_ids_then_verified_check_ids.v1",
    "evidence_mapping_projection_algorithm_version": "1",
}


def _profile_finding_key(item):
    return item.stage, item.code, item.record_id or ""


def _profile_link_finding_key(item):
    return item.code, item.relation_schema_id, item.source_id or "", item.target_id or ""


def _profile_refs(records):
    return tuple(sorted((item.reference() for item in records), key=_record_ref_sort_key))


def _scalar_jcs(value):
    if value is not None and type(value) not in {bool, int, float, str}:
        raise ValidationError("Applicability values must be JSON scalars.")
    return canonical_json(value)


def _evaluate_applicability_v2(record, targets):
    predicate = record.body.get("applicability")
    if predicate is None or predicate == {}:
        return True, ()
    if not isinstance(predicate, Mapping):
        return None, ("predicate_not_object",)
    if set(predicate) != {"equals"}:
        return None, ("predicate_operator_unsupported",)
    expected = predicate.get("equals")
    if not isinstance(expected, Mapping):
        return None, ("predicate_equals_missing",)
    if not expected:
        return None, ("predicate_equals_empty",)
    return _compare_applicability_equals(expected, targets)


def _compare_applicability_equals(expected, targets):
    comparisons = []
    for key, wanted in sorted(expected.items(), key=lambda pair: str(pair[0])):
        if not _is_nonblank_text(key):
            return None, ("predicate_key_malformed",)
        try:
            wanted_bytes = _scalar_jcs(wanted)
        except (ValidationError, TypeError, ValueError):
            return None, ("predicate_value_malformed",)
        if key not in targets:
            return None, ("target_input_missing",)
        try:
            actual_bytes = _scalar_jcs(targets[key])
        except (ValidationError, TypeError, ValueError):
            return None, ("target_input_malformed",)
        comparisons.append(actual_bytes == wanted_bytes)
    return all(comparisons), ()


def _applicability_source_provenance_v2(record, by_id):
    provenance = []
    for item in record.body.get("source_refs", ()):
        source_id = _reference_id(item)
        source = by_id.get(source_id) if source_id else None
        if source is None or source.kind != "source":
            continue
        artifact = None
        raw = source.body.get("raw_artifact_ref")
        try:
            if isinstance(raw, Mapping):
                artifact = ArtifactReference(**dict(raw))
        except (TypeError, ValidationError):
            pass
        provenance.append(DirectApplicabilitySourceProvenanceV2(source.reference(), artifact))
    return tuple(sorted(provenance, key=lambda item: _record_ref_sort_key(item.record_ref)))


def _direct_applicability_v2_body(schema_sha, target_sha, refs, results, blockers, findings):
    return {
        "schema_version": DIRECT_APPLICABILITY_V2_VERSION, "schema_sha256": schema_sha,
        "target_snapshot_sha256": target_sha,
        "record_refs": [item.to_mapping() for item in refs],
        "results": {key: item.to_mapping() for key, item in sorted(results.items())},
        "blocking_record_ids": blockers,
        "findings": [{"stage": item.stage, "code": item.code, "record_id": item.record_id} for item in findings],
    }


def _validate_direct_applicability_v2_result(value):
    if not isinstance(value.record_ref, RecordRef) or (type(value.value) is not bool and value.value is not None):
        raise ValidationError("Direct applicability V2 needs an exact record and tri-state result.")
    source_refs = _validated_sequence(value.source_refs, "Applicability source references must be a sequence.")
    provenance = _validated_sequence(value.source_provenance, "Applicability source provenance must be a sequence.")
    finding_codes = _validated_sequence(value.finding_codes, "Applicability finding codes must be a sequence.")
    _validate_direct_applicability_v2_result_sources(source_refs, provenance)
    _validate_direct_applicability_v2_result_findings(finding_codes)


def _validate_direct_applicability_v2_result_sources(source_refs, provenance):
    if not all(isinstance(ref, RecordRef) for ref in source_refs):
        raise ValidationError("Applicability source references must be exact record references.")
    if not all(isinstance(item, DirectApplicabilitySourceProvenanceV2) for item in provenance):
        raise ValidationError("Applicability source provenance must use typed references.")
    if tuple(source_refs) != tuple(item.record_ref for item in provenance):
        raise ValidationError("Applicability source provenance must match its exact source references.")


def _validate_direct_applicability_v2_result_findings(finding_codes):
    if not all(_is_nonblank_text(code) for code in finding_codes):
        raise ValidationError("Applicability V2 findings must use closed codes.")
    allowed_findings = {
        "predicate_not_object", "predicate_operator_unsupported", "predicate_equals_missing",
        "predicate_equals_empty", "predicate_key_malformed", "predicate_value_malformed",
        "target_inputs_malformed", "target_input_missing", "target_input_malformed",
    }
    if set(finding_codes) - allowed_findings:
        raise ValidationError("Applicability V2 finding code is unsupported.")


def _validate_direct_applicability_v2_manifest(value):
    _validate_direct_applicability_v2_manifest_header(value)
    refs = _validated_sequence(value.record_refs, "Direct applicability V2 references must be a sequence.")
    if not isinstance(value.results, Mapping):
        raise ValidationError("Direct applicability V2 results must be a mapping.")
    results = dict(value.results)
    _validate_direct_applicability_v2_manifest_records(refs, results)
    raw_blockers = _validated_sequence(value.blocking_record_ids, "Direct applicability V2 blockers must be a sequence.")
    raw_findings = _validated_sequence(value.findings, "Direct applicability V2 findings must be a sequence.")
    blockers, findings = _validate_direct_applicability_v2_manifest_blockers(
        raw_blockers, raw_findings, results,
    )
    body = _direct_applicability_v2_body(value.schema_sha256, value.target_snapshot_sha256,
                                         refs, results, blockers, findings)
    if context_identity_sha256("direct_applicability_v2", body) != value.digest:
        raise ValidationError("Direct applicability V2 digest does not match its content.")


def _validate_direct_applicability_v2_manifest_header(value):
    if value.schema_version != DIRECT_APPLICABILITY_V2_VERSION:
        raise ValidationError("Direct applicability V2 version is not supported.")
    _require_digest_values((value.schema_sha256, value.target_snapshot_sha256, value.digest),
                           "Direct applicability V2 needs exact full digests.")


def _validate_direct_applicability_v2_manifest_records(refs, results):
    if not all(isinstance(item, RecordRef) for item in refs):
        raise ValidationError("Direct applicability V2 references must be exact record references.")
    if refs != tuple(sorted(refs, key=_record_ref_sort_key)) or len({item.id for item in refs}) != len(refs):
        raise ValidationError("Direct applicability V2 references must be unique and ordered.")
    if set(results) != {item.id for item in refs}:
        raise ValidationError("Direct applicability V2 results must cover exact records.")
    if not all(isinstance(item, DirectApplicabilityResultV2) for item in results.values()):
        raise ValidationError("Direct applicability V2 results must use typed values.")
    if any(results[item.id].record_ref != item for item in refs):
        raise ValidationError("Direct applicability V2 results must bind exact records.")


def _validate_direct_applicability_v2_manifest_blockers(raw_blockers, raw_findings, results):
    if not all(_is_nonblank_text(item) for item in raw_blockers):
        raise ValidationError("Direct applicability V2 blockers must be non-empty IDs.")
    if not all(isinstance(item, ProfileFindingV1) for item in raw_findings):
        raise ValidationError("Direct applicability V2 findings must use typed values.")
    blockers = tuple(sorted(set(raw_blockers)))
    findings = tuple(sorted(raw_findings, key=_profile_finding_key))
    if set(blockers) != {key for key, item in results.items() if item.value is None}:
        raise ValidationError("Direct applicability V2 blockers do not match unknown values.")
    return blockers, findings


def _profile_relation_registry():
    registry = dict(_PROFILE_RELATION_RULES)
    for (kind, _field_name), (target_kind, relation_id) in _RELATIONS.items():
        registry.setdefault(relation_id, ({kind}, {target_kind} if target_kind else set(_KINDS)))
    registry["spec-relay-link.supersedes.v1"] = (set(_KINDS), set(_KINDS))
    return registry


def _declared_field_edge_keys(records):
    declared = set()
    for record in records:
        for (kind, field_name), (_target_kind, relation_id) in _RELATIONS.items():
            if record.kind == kind:
                declared.update((relation_id, record.id, target_id)
                                for target_id in _ids(record.body, field_name))
    return declared


def _profile_edge_finding(edge, by_id, registry, declared):
    finding = _profile_edge_identity_finding(edge, by_id, registry)
    if finding is not None:
        return finding
    return _profile_edge_policy_finding(edge, by_id, registry, declared)


def _profile_edge_identity_finding(edge, by_id, registry):
    relation_id = edge.relation_schema_id
    source, target = by_id.get(edge.source.id), by_id.get(edge.target.id)
    if relation_id not in registry:
        return ProfileLinkFindingV1("unknown_relation", relation_id, edge.source.id, edge.target.id)
    if source is None or target is None:
        return ProfileLinkFindingV1("missing_endpoint", relation_id, edge.source.id, edge.target.id)
    if edge.source != source.reference() or edge.target != target.reference():
        return ProfileLinkFindingV1("stale_reference", relation_id, edge.source.id, edge.target.id)
    if source.kind not in registry[relation_id][0] or target.kind not in registry[relation_id][1]:
        return ProfileLinkFindingV1("wrong_endpoint_kind", relation_id, edge.source.id, edge.target.id)
    return None


def _profile_edge_policy_finding(edge, by_id, registry, declared):
    relation_id = edge.relation_schema_id
    source, target = by_id[edge.source.id], by_id[edge.target.id]
    if dict(edge.properties):
        return ProfileLinkFindingV1("unsupported_properties", relation_id, edge.source.id, edge.target.id)
    if relation_id == "spec-relay-link.supersedes.v1" and (
        source.kind != target.kind or source.id == target.id
        or target.body.get("lifecycle") != "superseded"
    ):
        return ProfileLinkFindingV1("invalid_supersedes", relation_id, edge.source.id, edge.target.id)
    if relation_id != "task.depends_on.v1" and relation_id in {
        relation for _key, (_kind, relation) in _RELATIONS.items()
    } and (relation_id, edge.source.id, edge.target.id) not in declared:
        return ProfileLinkFindingV1("undeclared_field_link", relation_id, edge.source.id, edge.target.id)
    return None


def _body_link_edges(records):
    edges, findings = [], []
    for record in records:
        raw_links = record.body.get("links", ())
        if not _content_shape_links(raw_links):
            findings.append(ProfileLinkFindingV1("malformed_body_links", "body.links", record.id))
            continue
        seen = {}
        for item in raw_links:
            try:
                edge = GraphEdge(
                    item["relation_schema_id"], record.reference(),
                    RecordRef.from_value(item["target"]), item["properties"],
                )
            except (TypeError, ValidationError):
                findings.append(ProfileLinkFindingV1("malformed_body_link", "body.links", record.id))
                continue
            key = (edge.relation_schema_id, edge.source, edge.target)
            previous = seen.get(key)
            if previous is not None:
                code = ("duplicate_within_form" if dict(previous.properties) == dict(edge.properties)
                        else "conflicting_within_form")
                findings.append(ProfileLinkFindingV1(code, edge.relation_schema_id, record.id, edge.target.id))
            else:
                seen[key] = edge
            edges.append(edge)
    return tuple(edges), findings


def _collect_profile_link_form_edges(forms, by_id, registry, declared):
    all_edges, findings = [], []
    for form in forms:
        seen = {}
        for edge in form:
            identity = (edge.relation_schema_id, edge.source, edge.target)
            previous = seen.get(identity)
            if previous is not None:
                code = ("duplicate_within_form" if dict(previous.properties) == dict(edge.properties)
                        else "conflicting_within_form")
                findings.append(ProfileLinkFindingV1(
                    code, edge.relation_schema_id, edge.source.id, edge.target.id,
                ))
            else:
                seen[identity] = edge
            all_edges.append(edge)
            issue = _profile_edge_finding(edge, by_id, registry, declared)
            if issue is not None:
                findings.append(issue)
    return all_edges, findings


def _strict_link_validation(records, legacy_edges, semantic_edges):
    by_id = {record.id: record for record in records}
    refs = _profile_refs(records)
    registry = _profile_relation_registry()
    registry_payload = {}
    for relation_id, allowed_kinds in sorted(registry.items()):
        source_kinds = sorted(allowed_kinds[0])
        target_kinds = sorted(allowed_kinds[1])
        registry_payload[relation_id] = [source_kinds, target_kinds]
    registry_sha = context_identity_sha256("profile_link_validation", {
        "schema_version": PROFILE_LINKS_V1_VERSION, "registry": registry_payload,
    })
    body_edges, findings = _body_link_edges(records)
    forms = (tuple(legacy_edges), tuple(semantic_edges), body_edges)
    declared = _declared_field_edge_keys(records)
    all_edges, form_findings = _collect_profile_link_form_edges(forms, by_id, registry, declared)
    findings.extend(form_findings)
    logical_edges, unique_edges = {}, {}
    for edge in all_edges:
        logical = (edge.relation_schema_id, edge.source, edge.target)
        previous = logical_edges.get(logical)
        if previous is not None and dict(previous.properties) != dict(edge.properties):
            findings.append(ProfileLinkFindingV1(
                "cross_form_conflict", edge.relation_schema_id, edge.source.id, edge.target.id,
            ))
        else:
            logical_edges[logical] = edge
            unique_edges[_edge_identity(edge)] = edge
    edges = tuple(sorted(unique_edges.values(), key=lambda edge: (
        edge.relation_schema_id, _record_ref_sort_key(edge.source),
        _record_ref_sort_key(edge.target), edge.edge_sha256,
    )))
    findings.extend(_task_dependency_cycles(edges))
    graph_sha = context_identity_sha256("profile_link_validation", {
        "graph_version": PROFILE_LINKS_V1_VERSION,
        "record_refs": [item.to_mapping() for item in refs],
        "edges": [edge.edge_sha256 for edge in edges],
    })
    ordered = tuple(sorted(set(findings), key=_profile_link_finding_key))
    body = {
        "schema_version": PROFILE_LINKS_V1_VERSION, "registry_sha256": registry_sha,
        "record_refs": [item.to_mapping() for item in refs],
        "edges": [edge.edge_sha256 for edge in edges],
        "findings": [vars(item) for item in ordered],
        "strict_graph_sha256": graph_sha,
    }
    return ProfileLinkValidationV1(
        PROFILE_LINKS_V1_VERSION, registry_sha, refs, edges, ordered, graph_sha,
        context_identity_sha256("profile_link_validation", body),
    )


def _task_dependency_cycles(edges):
    adjacency = {}
    for edge in edges:
        if edge.relation_schema_id == "task.depends_on.v1":
            adjacency.setdefault(edge.source.id, set()).add(edge.target.id)
    visiting, visited, found = set(), set(), False

    def visit(node):
        nonlocal found
        if node in visiting:
            found = True
            return
        if node in visited:
            return
        visiting.add(node)
        for child in sorted(adjacency.get(node, ())):
            visit(child)
        visiting.remove(node)
        visited.add(node)

    for node in sorted(adjacency):
        visit(node)
    return [ProfileLinkFindingV1("task_cycle", "task.depends_on.v1")] if found else []


def _validate_profile_link_validation(value):
    if value.schema_version != PROFILE_LINKS_V1_VERSION:
        raise ValidationError("Profile link schema version is unsupported.")
    _require_digest_values(
        (value.registry_sha256, value.strict_graph_sha256, value.digest),
        "Profile link validation requires exact digests.",
    )
    refs = _validated_sequence(value.record_refs, "Profile link records must be a sequence.")
    edges = _validated_sequence(value.edges, "Profile links must be a sequence.")
    findings = _validated_sequence(value.findings, "Profile link findings must be a sequence.")
    if not all(isinstance(item, RecordRef) for item in refs):
        raise ValidationError("Profile link records must use exact references.")
    if not all(isinstance(item, GraphEdge) for item in edges):
        raise ValidationError("Profile links must use typed edges.")
    if not all(isinstance(item, ProfileLinkFindingV1) for item in findings):
        raise ValidationError("Profile link findings must use typed values.")
    _validate_profile_link_order(value)
    body = {
        "schema_version": value.schema_version, "registry_sha256": value.registry_sha256,
        "record_refs": [item.to_mapping() for item in refs],
        "edges": [item.edge_sha256 for item in edges],
        "findings": [vars(item) for item in sorted(findings, key=_profile_link_finding_key)],
        "strict_graph_sha256": value.strict_graph_sha256,
    }
    if context_identity_sha256("profile_link_validation", body) != value.digest:
        raise ValidationError("Profile link validation digest does not match its content.")


def _validate_profile_link_order(value):
    refs = tuple(value.record_refs)
    if refs != tuple(sorted(refs, key=_record_ref_sort_key)) or len({item.id for item in refs}) != len(refs):
        raise ValidationError("Profile link records must be unique and canonically ordered.")
    edges = tuple(value.edges)
    if edges != tuple(sorted(edges, key=_profile_graph_edge_sort_key)):
        raise ValidationError("Profile links must be canonically ordered.")
    if len({item.edge_sha256 for item in edges}) != len(edges):
        raise ValidationError("Profile links cannot repeat an edge identity.")
    findings = tuple(value.findings)
    if findings != tuple(sorted(set(findings), key=_profile_link_finding_key)):
        raise ValidationError("Profile link findings must be unique and canonically ordered.")


def _profile_graph_edge_sort_key(edge):
    return (
        edge.relation_schema_id, _record_ref_sort_key(edge.source),
        _record_ref_sort_key(edge.target), edge.edge_sha256,
    )


def _profile_coverage_inputs_sha256(catalog, planned, observed, declared):
    planned_values = _profile_planned_coverage_values(planned)
    observed_values = _profile_observed_coverage_values(observed)
    return context_identity_sha256("profile_foundation", {
        "coverage_inputs_version": "claimed-observations-v1",
        "check_catalog_sha256": catalog.content_sha256 if isinstance(catalog, CheckCatalog) else None,
        "planned": planned_values, "observed_claims": observed_values,
        "declared": {} if declared is None else declared,
    })


def _profile_planned_coverage_values(planned):
    planned_values = []
    if isinstance(planned, Sequence) and not isinstance(planned, (str, bytes)):
        for item in planned:
            if isinstance(item, PlannedCoverage):
                planned_values.append({
                    "criterion_id": item.criterion_id,
                    "checks": [{"id": ref.id, "revision": ref.revision,
                                "content_sha256": ref.content_sha256} for ref in item.checks],
                })
            else:
                planned_values.append({"invalid_value_type": type(item).__name__})
    return planned_values


def _profile_observed_coverage_values(observed):
    observed_values = []
    if isinstance(observed, Sequence) and not isinstance(observed, (str, bytes)):
        for item in observed:
            observed_values.append(vars(item) if isinstance(item, ObservedCheck)
                                   else {"invalid_value_type": type(item).__name__})
    return observed_values


def _profile_foundation_blockers(generic, applicability, content, links):
    findings = [ProfileFindingV1("generic", item.code, item.record_id) for item in generic.findings]
    findings.extend(applicability.findings)
    findings.extend(ProfileFindingV1("content", f"{item.code}:{item.field}", item.record_id)
                    for item in content.findings)
    if content.unspecified_record_ids:
        findings.extend(ProfileFindingV1("content", "unspecified_kind", item)
                        for item in content.unspecified_record_ids)
    findings.extend(ProfileFindingV1("links", item.code, item.source_id) for item in links.findings)
    return tuple(sorted(set(findings), key=_profile_finding_key))


def _profile_foundation_identity(value):
    return {
        "schema_version": value.schema_version,
        "record_refs": [item.to_mapping() for item in value.record_refs],
        "target_inputs": json_value(value.target_inputs),
        "target_snapshot_sha256": value.target_snapshot_sha256,
        "record_set_sha256": value.record_set_sha256,
        "legacy_graph_sha256": value.legacy_graph_sha256,
        "strict_graph_sha256": value.strict_graph_sha256,
        "generic_manifest_v1_sha256": value.generic_validation.obligations.digest,
        "direct_applicability_v1_sha256": value.generic_validation.direct_applicability.digest,
        "direct_applicability_v2_sha256": value.direct_applicability_v2.digest,
        "content_registry_sha256": value.content_completeness.registry_sha256,
        "content_completeness_sha256": value.content_completeness.digest,
        "strict_link_validation_sha256": value.strict_links.digest,
        "authority_snapshot_sha256": value.authority_snapshot_sha256,
        "authority_policy_sha256": value.authority_policy_sha256,
        "check_catalog_sha256": value.check_catalog_sha256,
        "coverage_inputs_sha256": value.coverage_inputs_sha256,
        "blockers": [{"stage": item.stage, "code": item.code, "record_id": item.record_id}
                     for item in value.blockers],
    }


def _validate_profile_foundation(value):
    _require_profile_foundation_seal(value)
    _validate_profile_foundation_components(value)
    if context_identity_sha256("profile_foundation", _profile_foundation_identity(value)) != value.foundation_sha256:
        raise ValidationError("Profile foundation identity does not match its inputs.")


def _require_profile_foundation_seal(value):
    if not isinstance(value, ProfileFoundationValidationV1) or value._seal is not _PROFILE_FOUNDATION_SEAL:
        raise ValidationError("A profile foundation must come from canonical validation.")
    if value.schema_version != PROFILE_FOUNDATION_V1_VERSION:
        raise ValidationError("Profile foundation version is unsupported.")


def _validate_profile_foundation_components(value):
    _validate_direct_applicability_v2_manifest(value.direct_applicability_v2)
    _validate_profile_link_validation(value.strict_links)
    if not isinstance(value.generic_validation, BundleValidation) or value.generic_validation.mode != "canonical":
        raise ValidationError("Profile foundation must retain canonical generic validation.")


def validate_profile_foundation_v1(
    records, legacy_edges, *, semantic_edges=(), target_inputs=None, mode="canonical",
    authority_index=None, prior_manifest_sha256=None, classification_contexts=None,
    check_catalog=None, planned_coverage=(), observed_evidence=(), declared_coverage=None,
    artifact_store=None,
):
    if mode != "canonical":
        raise ValidationError("Profile foundations require canonical records only.")
    _require_canonical_records(records)
    _require_canonical_edges(legacy_edges)
    _require_canonical_edges(semantic_edges)
    records, legacy_edges, semantic_edges = tuple(records), tuple(legacy_edges), tuple(semantic_edges)
    targets = _target_snapshot(target_inputs)
    generic = validate_graph_bundle(
        records, legacy_edges, mode="canonical", target_inputs=targets,
        check_catalog=check_catalog, planned_coverage=planned_coverage,
        observed_evidence=observed_evidence, authority_index=authority_index,
        prior_manifest_sha256=prior_manifest_sha256,
        classification_contexts=classification_contexts, artifact_store=artifact_store,
    )
    refs = _profile_refs(records)
    target_sha = target_snapshot_sha256(targets)
    record_set_sha = context_identity_sha256("record_set", {
        "record_refs": [item.to_mapping() for item in refs],
    })
    by_id = {item.id: item for item in records}
    schema_sha = context_identity_sha256("direct_applicability_v2", {
        "schema": _PROFILE_PREDICATE_SCHEMA,
    })
    results, blockers, findings = {}, [], []
    for record in sorted(records, key=lambda item: item.id):
        result_value, codes = _evaluate_applicability_v2(record, targets)
        provenance = _applicability_source_provenance_v2(record, by_id)
        result = DirectApplicabilityResultV2(
            record.reference(), record.body.get("applicability"), result_value,
            tuple(item.record_ref for item in provenance), provenance, codes,
        )
        results[record.id] = result
        if result_value is None:
            blockers.append(record.id)
            findings.extend(ProfileFindingV1("applicability", code, record.id) for code in codes)
    blockers, findings = tuple(sorted(blockers)), tuple(sorted(findings, key=_profile_finding_key))
    app_body = _direct_applicability_v2_body(schema_sha, target_sha, refs, results, blockers, findings)
    applicability = DirectApplicabilityManifestV2(
        DIRECT_APPLICABILITY_V2_VERSION, schema_sha, target_sha, refs, results,
        blockers, findings, context_identity_sha256("direct_applicability_v2", app_body),
    )
    content_records = {item.id: _canonical_record_mapping(item) for item in records}
    content_digests = {item.id: item.content_sha256 for item in records}
    completeness = _content_completeness_result(content_records, content_digests)
    links = _strict_link_validation(records, legacy_edges, semantic_edges)
    all_blockers = _profile_foundation_blockers(generic, applicability, completeness, links)
    foundation = object.__new__(ProfileFoundationValidationV1)
    values = {
        "schema_version": PROFILE_FOUNDATION_V1_VERSION,
        "generic_validation": generic, "record_refs": refs,
        "target_inputs": freeze_json(targets), "target_snapshot_sha256": target_sha,
        "record_set_sha256": record_set_sha,
        "legacy_graph_sha256": generic.obligations.graph_binding_sha256,
        "strict_graph_sha256": links.strict_graph_sha256,
        "direct_applicability_v2": applicability, "content_completeness": completeness,
        "strict_links": links,
        "authority_snapshot_sha256": authority_index.snapshot_sha256 if _is_sealed_authority_index(authority_index) else None,
        "authority_policy_sha256": authority_index.policy_sha256 if _is_sealed_authority_index(authority_index) else None,
        "check_catalog_sha256": check_catalog.content_sha256 if isinstance(check_catalog, CheckCatalog) else None,
        "coverage_inputs_sha256": _profile_coverage_inputs_sha256(
            check_catalog, planned_coverage, observed_evidence, declared_coverage,
        ),
        "blockers": all_blockers,
    }
    for name, value in values.items():
        object.__setattr__(foundation, name, value)
    object.__setattr__(foundation, "_seal", _PROFILE_FOUNDATION_SEAL)
    object.__setattr__(foundation, "foundation_sha256", context_identity_sha256(
        "profile_foundation", _profile_foundation_identity(foundation),
    ))
    _validate_profile_foundation(foundation)
    return foundation


def _validate_parent_applicability_entry(value):
    _validate_parent_applicability_entry_parent(value.parent_ref)
    _validate_parent_applicability_entry_result(value.record_ref, value.value)


def _validate_parent_applicability_entry_parent(parent_ref):
    if parent_ref is not None and not isinstance(parent_ref, RecordRef):
        raise ValidationError("Parent applicability needs an exact parent reference or null.")


def _validate_parent_applicability_entry_result(record_ref, value):
    if not isinstance(record_ref, RecordRef) or (type(value) is not bool and value is not None):
        raise ValidationError("Parent applicability entries need exact records and tri-state values.")


def _parent_applicability_body(descriptor, rule_sha, foundation_sha, direct_sha, refs,
                               target_sha, entries, blockers):
    return {
        "schema_version": PARENT_APPLICABILITY_V1_VERSION,
        "rule_descriptor": json_value(descriptor), "rule_sha256": rule_sha,
        "foundation_sha256": foundation_sha, "direct_applicability_sha256": direct_sha,
        "record_refs": [item.to_mapping() for item in refs],
        "target_snapshot_sha256": target_sha,
        "entries": [item.to_mapping() for item in entries],
        "blockers": tuple(sorted(set(blockers))),
    }


def _validate_parent_applicability_result(value):
    _validate_parent_applicability_identity(value)
    refs = _validated_sequence(value.record_refs, "Parent applicability records must be a sequence.")
    entries = _validated_sequence(value.entries, "Parent applicability entries must be a sequence.")
    blockers = _validated_sequence(value.blockers, "Parent applicability blockers must be a sequence.")
    _validate_parent_applicability_rows(refs, entries)
    _validate_parent_applicability_blockers(blockers)
    body = _parent_applicability_body(
        value.rule_descriptor, value.rule_sha256, value.foundation_sha256,
        value.direct_applicability_sha256, refs,
        value.target_snapshot_sha256, entries, blockers,
    )
    if context_identity_sha256("parent_applicability", body) != value.digest:
        raise ValidationError("Parent applicability digest does not match its content.")


def _validate_parent_applicability_identity(value):
    if value.schema_version != PARENT_APPLICABILITY_V1_VERSION:
        raise ValidationError("Parent applicability version is unsupported.")
    _require_digest_values((
        value.rule_sha256, value.foundation_sha256, value.direct_applicability_sha256,
        value.target_snapshot_sha256, value.digest,
    ), "Parent applicability needs exact identity digests.")
    descriptor = value.rule_descriptor
    required = {"rule_id", "algorithm_version", "selected_behavior", "unknown_policy"}
    if not isinstance(descriptor, Mapping) or set(descriptor) != required:
        raise ValidationError("Parent applicability rule descriptor has an unsupported shape.")
    if not all(_is_nonblank_text(descriptor[key]) for key in required) or descriptor["unknown_policy"] != "block":
        raise ValidationError("Parent applicability rule descriptor is not supported.")
    if context_identity_sha256("parent_applicability_rule", descriptor) != value.rule_sha256:
        raise ValidationError("Parent applicability rule SHA does not match its descriptor.")


def _validate_parent_applicability_rows(refs, entries):
    if not all(isinstance(item, RecordRef) for item in refs):
        raise ValidationError("Parent applicability records must use exact references.")
    if not all(isinstance(item, ParentApplicabilityEntryV1) for item in entries):
        raise ValidationError("Parent applicability entries must use their typed contract.")
    _validate_parent_applicability_members(refs, entries)
    _validate_parent_applicability_order(refs, entries)
    _validate_parent_applicability_parents(refs, entries)


def _validate_parent_applicability_members(refs, entries):
    if len({item.id for item in refs}) != len(refs) or {item.record_ref for item in entries} != set(refs):
        raise ValidationError("Parent applicability must cover exact foundation records.")


def _validate_parent_applicability_order(refs, entries):
    if refs != tuple(sorted(refs, key=_record_ref_sort_key)) or entries != tuple(sorted(
        entries, key=lambda item: _record_ref_sort_key(item.record_ref),
    )):
        raise ValidationError("Parent applicability records and entries must be canonically ordered.")


def _validate_parent_applicability_parents(refs, entries):
    if len(entries) != len(refs):
        raise ValidationError("Parent applicability entries must be unique and use exact in-foundation parents.")
    if any(
        item.parent_ref is not None and item.parent_ref not in set(refs) for item in entries
    ):
        raise ValidationError("Parent applicability entries must be unique and use exact in-foundation parents.")


def _validate_parent_applicability_blockers(blockers):
    if not all(_is_nonblank_text(item) for item in blockers):
        raise ValidationError("Parent applicability blockers must be non-empty codes.")
    if blockers != tuple(sorted(set(blockers))):
        raise ValidationError("Parent applicability blockers must be unique and canonically ordered.")


def _validate_resolved_obligation_manifest_v2(value):
    _validate_resolved_manifest_identity(value)
    _validate_resolved_manifest_projections(value)
    body = _resolved_obligation_manifest_v2_body(value)
    if context_identity_sha256("resolved_obligation_manifest_v2", body) != value.manifest_sha256:
        raise ValidationError("Resolved obligation manifest digest does not match its inputs.")


def _validate_resolved_manifest_identity(value):
    if value.schema_version != RESOLVED_OBLIGATION_MANIFEST_V2_VERSION:
        raise ValidationError("Resolved obligation manifest version is unsupported.")
    _require_digest_values((
        value.p0_policy_sha256, value.parent_rule_sha256, value.foundation_sha256,
        value.parent_applicability_sha256, value.record_set_sha256, value.strict_graph_sha256,
        value.target_snapshot_sha256, value.applicability_schema_sha256,
        value.applicability_result_sha256, value.content_schema_sha256,
        value.content_result_sha256, value.relation_registry_sha256,
        value.coverage_inputs_sha256, value.manifest_sha256,
    ), "Resolved obligation manifest needs complete input digests.")
    for digest in (value.authority_snapshot_sha256, value.authority_policy_sha256, value.check_catalog_sha256):
        if digest is not None and not _is_digest_text(digest):
            raise ValidationError("Optional manifest inputs must be null or full digests.")
    if not _is_nonblank_text(value.p0_policy_id) or not _is_nonblank_text(value.parent_rule_id):
        raise ValidationError("Resolved obligation manifest needs both policy identities.")
    _validate_resolved_manifest_p0_policy(value)


def _validate_resolved_manifest_p0_policy(value):
    if not isinstance(value.p0_policy, Mapping) or dict(value.p0_policy) != _P0_PROJECTION_POLICY:
        raise ValidationError("Resolved obligation manifest needs the declared P0 projection policy descriptor.")
    if value.p0_policy_id != P0_PROJECTION_POLICY_V1_ID or value.p0_policy_sha256 != context_identity_sha256(
        "obligation_derivation_policy", _P0_PROJECTION_POLICY,
    ):
        raise ValidationError("Resolved obligation manifest needs the declared P0 projection policy.")


def _validate_resolved_manifest_projections(value):
    refs = _validated_sequence(value.record_refs, "Resolved obligation records must be a sequence.")
    if not all(isinstance(item, RecordRef) for item in refs):
        raise ValidationError("Resolved obligation records must use exact references.")
    if refs != tuple(sorted(refs, key=_record_ref_sort_key)) or len({item.id for item in refs}) != len(refs):
        raise ValidationError("Resolved obligation records must be unique and canonically ordered.")
    record_ids = {item.id for item in refs}
    scenarios = {item.id for item in refs if item.kind == "scenario"}
    required_ids = _validated_sequence(value.required_ids, "Resolved required IDs must be a sequence.")
    scenario_ids = _validated_sequence(value.applicable_scenario_ids, "Resolved scenario IDs must be a sequence.")
    blockers = _validated_sequence(value.blockers, "Resolved blockers must be a sequence.")
    _validate_resolved_manifest_id_sets(required_ids, scenario_ids, record_ids, scenarios)
    _validate_resolved_manifest_owner_evidence(value, record_ids)
    _validate_resolved_manifest_applicability(value, record_ids, blockers)


def _validate_resolved_manifest_id_sets(required_ids, scenario_ids, record_ids, scenarios):
    for values, allowed, label in (
        (required_ids, record_ids, "required"),
        (scenario_ids, scenarios, "scenario"),
    ):
        if not all(_is_nonblank_text(item) for item in values):
            raise ValidationError(f"Resolved {label} IDs must be non-empty text.")
        if tuple(values) != tuple(sorted(set(values))) or not set(values) <= allowed:
            raise ValidationError(f"Resolved {label} IDs must be unique, ordered, and present in the records.")


def _validate_resolved_manifest_owner_evidence(value, record_ids):
    if not isinstance(value.owners, Mapping) or any(
        key not in record_ids or not _is_nonblank_text(owner)
        for key, owner in value.owners.items()
    ):
        raise ValidationError("Resolved owners must bind known records to non-empty text.")
    if not isinstance(value.evidence_mappings, Mapping) or any(
        key not in record_ids or not isinstance(checks, tuple)
        or not all(_is_nonblank_text(check) for check in checks)
        for key, checks in value.evidence_mappings.items()
    ):
        raise ValidationError("Resolved evidence mappings must use known records and typed check IDs.")


def _validate_resolved_manifest_applicability(value, record_ids, blockers):
    if not isinstance(value.applicability, Mapping) or set(value.applicability) != record_ids:
        raise ValidationError("Resolved applicability must cover the exact records.")
    if any(type(item) is not bool and item is not None for item in value.applicability.values()):
        raise ValidationError("Resolved applicability values must be true, false, or unknown.")
    if not all(_is_nonblank_text(item) for item in blockers):
        raise ValidationError("Resolved blockers must be non-empty text.")
    if blockers != tuple(sorted(set(blockers))):
        raise ValidationError("Resolved blockers must be unique and canonically ordered.")


def _resolved_obligation_manifest_v2_body(value):
    return {
        "schema_version": value.schema_version,
        "p0_policy_id": value.p0_policy_id, "p0_policy_sha256": value.p0_policy_sha256,
        "p0_policy": dict(value.p0_policy),
        "parent_rule_id": value.parent_rule_id, "parent_rule_sha256": value.parent_rule_sha256,
        "foundation_sha256": value.foundation_sha256,
        "parent_applicability_sha256": value.parent_applicability_sha256,
        "record_set_sha256": value.record_set_sha256,
        "strict_graph_sha256": value.strict_graph_sha256,
        "target_snapshot_sha256": value.target_snapshot_sha256,
        "applicability_schema_sha256": value.applicability_schema_sha256,
        "applicability_result_sha256": value.applicability_result_sha256,
        "content_schema_sha256": value.content_schema_sha256,
        "content_result_sha256": value.content_result_sha256,
        "relation_registry_sha256": value.relation_registry_sha256,
        "authority_snapshot_sha256": value.authority_snapshot_sha256,
        "authority_policy_sha256": value.authority_policy_sha256,
        "check_catalog_sha256": value.check_catalog_sha256,
        "coverage_inputs_sha256": value.coverage_inputs_sha256,
        "record_refs": [item.to_mapping() for item in value.record_refs],
        "required_ids": value.required_ids,
        "applicable_scenario_ids": value.applicable_scenario_ids,
        "owners": dict(value.owners), "evidence_mappings": dict(value.evidence_mappings),
        "applicability": dict(value.applicability), "blockers": value.blockers,
    }


def resolve_obligation_manifest_v2(foundation, inherited_applicability):
    _validate_profile_foundation(foundation)
    _validate_parent_applicability_result(inherited_applicability)
    _validate_parent_foundation_binding(foundation, inherited_applicability)
    direct = foundation.direct_applicability_v2.results
    _validate_initial_applicability_values(inherited_applicability.entries, direct)
    values = inherited_applicability.values
    fields = _resolved_obligation_manifest_fields(foundation, inherited_applicability, values)
    return _create_resolved_obligation_manifest(fields)


def _validate_parent_foundation_binding(foundation, inherited_applicability):
    if (
        inherited_applicability.foundation_sha256 != foundation.foundation_sha256
        or inherited_applicability.direct_applicability_sha256 != foundation.direct_applicability_v2.digest
        or inherited_applicability.record_refs != foundation.record_refs
        or inherited_applicability.target_snapshot_sha256 != foundation.target_snapshot_sha256
    ):
        raise ValidationError("Parent applicability does not bind the exact foundation inputs.")


def _validate_initial_applicability_values(entries, direct):
    for entry in entries:
        if entry.parent_ref is None and entry.value != direct[entry.record_ref.id].value:
            raise ValidationError("Parent applicability result does not match the exact direct result.")


def _resolved_obligation_manifest_fields(foundation, inherited_applicability, values):
    blockers = list(inherited_applicability.blockers)
    blockers.extend(item.code for item in foundation.blockers)
    policy_sha = context_identity_sha256("obligation_derivation_policy", _P0_PROJECTION_POLICY)
    generic = foundation.generic_validation.obligations
    direct = foundation.direct_applicability_v2.results
    scenario_ids = []
    for record_id, value in values.items():
        if value is True:
            record_kind = direct[record_id].record_ref.kind
            if record_kind == "scenario":
                scenario_ids.append(record_id)
    scenarios = tuple(sorted(scenario_ids))
    return {
        "schema_version": RESOLVED_OBLIGATION_MANIFEST_V2_VERSION,
        "p0_policy_id": P0_PROJECTION_POLICY_V1_ID, "p0_policy_sha256": policy_sha,
        "p0_policy": dict(_P0_PROJECTION_POLICY),
        "parent_rule_id": inherited_applicability.rule_descriptor["rule_id"],
        "parent_rule_sha256": inherited_applicability.rule_sha256,
        "foundation_sha256": foundation.foundation_sha256,
        "parent_applicability_sha256": inherited_applicability.digest,
        "record_set_sha256": foundation.record_set_sha256,
        "strict_graph_sha256": foundation.strict_graph_sha256,
        "target_snapshot_sha256": foundation.target_snapshot_sha256,
        "applicability_schema_sha256": foundation.direct_applicability_v2.schema_sha256,
        "applicability_result_sha256": foundation.direct_applicability_v2.digest,
        "content_schema_sha256": foundation.content_completeness.registry_sha256,
        "content_result_sha256": foundation.content_completeness.digest,
        "relation_registry_sha256": foundation.strict_links.registry_sha256,
        "authority_snapshot_sha256": foundation.authority_snapshot_sha256,
        "authority_policy_sha256": foundation.authority_policy_sha256,
        "check_catalog_sha256": foundation.check_catalog_sha256,
        "coverage_inputs_sha256": foundation.coverage_inputs_sha256,
        "record_refs": foundation.record_refs,
        "required_ids": generic.required_ids, "applicable_scenario_ids": scenarios,
        "owners": generic.owners, "evidence_mappings": generic.evidence_mappings,
        "applicability": values, "blockers": tuple(sorted(set(blockers))),
    }


def _create_resolved_obligation_manifest(fields):
    result = object.__new__(ResolvedObligationManifestV2)
    for name, value in fields.items():
        object.__setattr__(result, name, value)
    object.__setattr__(result, "manifest_sha256", context_identity_sha256(
        "resolved_obligation_manifest_v2", _resolved_obligation_manifest_v2_body(result),
    ))
    return ResolvedObligationManifestV2(**{
        **fields, "manifest_sha256": result.manifest_sha256,
    })
