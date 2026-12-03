"""Durable exact-target authority checks at a composed host boundary."""

from dataclasses import dataclass
from contextlib import contextmanager
import math
import sys
import time
from typing import TYPE_CHECKING, Any, Mapping, Protocol, Sequence

from .errors import AuthorityError, ValidationError
from .identity import (
    CanonicalRecord, ClassificationContext, RecordRef, canonical_json,
    canonical_record_sha256, classification_target_sha256_for,
    context_identity_sha256, freeze_json, json_value, review_content_sha256,
    sha256_bytes,
)
from .storage import (
    BundleEvent, BundleHead, BundleStore, ProfileArtifactAccessRequestV1,
    ProfileArtifactAdmissionV1, ProfileArtifactBudgetV1,
)

if TYPE_CHECKING:
    from .contracts import ArtifactReference


class ReceiptVerifier(Protocol):
    def verify_receipt(self, receipt: Mapping[str, Any]) -> "VerifiedPrincipal": ...
    def admit_current(self, receipt: Mapping[str, Any], expected: Mapping[str, Any], *, permission: str, operation_id: str) -> "CurrentAdmission": ...
    def admit_historical_read(self, expected: Mapping[str, Any], *, operation_id: str, historical_result: Mapping[str, Any]) -> "CurrentAdmission": ...


class OperationLeaseHostProvider(ReceiptVerifier, Protocol):
    """Host fence for one exact non-freeze operation."""

    def acquire_operation_lease(self, receipt, expected, *, operation_id): ...
    def check_operation_lease(self, lease): ...
    def release_operation_lease(self, lease, *, status, event_sha256): ...
    def recover_operation_lease(self, operation_id): ...


class PlanningFreezeHostProvider(ReceiptVerifier, Protocol):
    """Typed boundary for an admitted host authority service.

    A composition may implement this protocol only when it derives peer identity,
    verifies signed host receipts, checks current delegation and revocation, and
    holds the complete dependency lease through the local transaction. This
    protocol is not itself an authority provider.
    """

    def approve_planning_freeze(self, request: "PlanningFreezeApprovalRequest") -> "PreparedPlanningFreezeApproval": ...
    def verify_planning_freeze_approval(self, approval: "PreparedPlanningFreezeApproval") -> bool: ...
    def admit_planning_freeze(self, approval: "PreparedPlanningFreezeApproval",
                              receipt: Mapping[str, Any], operation: Mapping[str, Any],
                              dependencies: Sequence["SourceApprovalDependency"]) -> "PlanningFreezeLease": ...
    def check_planning_freeze_lease(self, lease: "PlanningFreezeLease") -> bool: ...
    def release_planning_freeze_lease(self, lease: "PlanningFreezeLease",
                                      outcome: "PlanningFreezeOutcome") -> None: ...
    def recover_planning_freeze_lease(self, operation_id: str,
                                      request_sha256: str) -> "RecoveredPlanningFreezeLease": ...
    def verify_recovered_planning_freeze_lease(self,
                                               recovered: "RecoveredPlanningFreezeLease") -> bool: ...
    def issue_planning_freeze_receipt(self, approval: "PreparedPlanningFreezeApproval",
                                      expected: Mapping[str, Any], *, operation_id: str,
                                      operation_sha256: str) -> Mapping[str, Any]: ...
    def revoke_receipt(self, receipt_id: str, *, operation_id: str) -> Mapping[str, Any]: ...
    def verify_revocation_audit(self, audit: Mapping[str, Any]) -> bool: ...


_FREEZE_VALIDATION_SEAL = object()


@dataclass(frozen=True)
class SourceApprovalDependency:
    """One exact, prevalidated source approval that a freeze must recheck."""

    source_ref: RecordRef
    raw_artifact_ref: "ArtifactReference"
    policy_sha256: str
    scope: tuple[str, ...]
    independent_review_ref: RecordRef
    classification_target_sha256: str
    receipt_id: str
    grant_id: str
    delegation_id: str
    delegation_version: int
    event_stream: str
    event_revision: int
    event_sha256: str
    proof_sha256: str

    def __post_init__(self):
        _validate_source_dependency_references(self)
        _validate_source_dependency_digests(self)
        _validate_source_dependency_approval(self)

    def to_mapping(self):
        return {
            "source_ref": self.source_ref.to_mapping(),
            "raw_artifact_ref": _artifact_ref_mapping(self.raw_artifact_ref),
            "policy_sha256": self.policy_sha256, "scope": list(self.scope),
            "independent_review_ref": self.independent_review_ref.to_mapping(),
            "classification_target_sha256": self.classification_target_sha256,
            "receipt_id": self.receipt_id, "grant_id": self.grant_id,
            "delegation_id": self.delegation_id, "delegation_version": self.delegation_version,
            "event_stream": self.event_stream, "event_revision": self.event_revision,
            "event_sha256": self.event_sha256, "proof_sha256": self.proof_sha256,
        }

    @classmethod
    def from_mapping(cls, value):
        from .contracts import ArtifactReference

        if not isinstance(value, Mapping) or set(value) != {
            "source_ref", "raw_artifact_ref", "policy_sha256", "scope",
            "independent_review_ref", "classification_target_sha256", "receipt_id",
            "grant_id", "delegation_id", "delegation_version", "event_stream",
            "event_revision", "event_sha256", "proof_sha256",
        }:
            raise AuthorityError("Persisted source dependencies must use the closed schema.")
        return cls(
            RecordRef.from_value(value["source_ref"]),
            ArtifactReference(**dict(value["raw_artifact_ref"])), value["policy_sha256"],
            tuple(value["scope"]), RecordRef.from_value(value["independent_review_ref"]),
            value["classification_target_sha256"], value["receipt_id"], value["grant_id"],
            value["delegation_id"], value["delegation_version"], value["event_stream"],
            value["event_revision"], value["event_sha256"], value["proof_sha256"],
        )


@dataclass(frozen=True, init=False)
class ValidatedPlanningFreeze:
    """Sealed P1 validation output. It is evidence, not an authority capability."""

    review_content_sha256: str
    target_ref: RecordRef
    source_inventory: tuple[SourceApprovalDependency, ...]
    graph_sha256: str
    manifest_sha256: str
    policy_sha256: str
    catalog_sha256: str
    target_inputs_sha256: str
    derivation_policy_sha256: str
    validator_version: str
    validation_result_sha256: str
    _seal: object

    def __init__(self, *args, **kwargs):
        raise AuthorityError("Only the composed planning bundle builder can seal freeze validation.")

    @property
    def dependencies_sha256(self):
        return context_identity_sha256("freeze_dependencies", {
            "dependencies": [item.to_mapping() for item in self.source_inventory],
        })

    def to_mapping(self):
        return {
            "review_content_sha256": self.review_content_sha256,
            "target_ref": self.target_ref.to_mapping(),
            "source_inventory": [item.to_mapping() for item in self.source_inventory],
            "graph_sha256": self.graph_sha256, "manifest_sha256": self.manifest_sha256,
            "policy_sha256": self.policy_sha256, "catalog_sha256": self.catalog_sha256,
            "target_inputs_sha256": self.target_inputs_sha256,
            "derivation_policy_sha256": self.derivation_policy_sha256,
            "validator_version": self.validator_version,
            "validation_result_sha256": self.validation_result_sha256,
        }


def _seal_validated_planning_freeze(*, review_content_sha256, target_ref, source_inventory,
                                    graph_sha256, manifest_sha256, policy_sha256,
                                    catalog_sha256, target_inputs_sha256,
                                    derivation_policy_sha256, validator_version,
                                    validation_result_sha256):
    """P1-only composition seam. MCP data must never call this function."""
    refs = tuple(source_inventory)
    _validate_sealed_freeze_dependencies(refs)
    _validate_sealed_freeze_target(target_ref)
    digests = (review_content_sha256, graph_sha256, manifest_sha256, policy_sha256,
               catalog_sha256, target_inputs_sha256, derivation_policy_sha256,
               validation_result_sha256)
    _validate_sealed_freeze_identities(digests, validator_version)
    instance = object.__new__(ValidatedPlanningFreeze)
    for name, value in (
        ("review_content_sha256", review_content_sha256), ("target_ref", target_ref),
        ("source_inventory", refs), ("graph_sha256", graph_sha256),
        ("manifest_sha256", manifest_sha256), ("policy_sha256", policy_sha256),
        ("catalog_sha256", catalog_sha256), ("target_inputs_sha256", target_inputs_sha256),
        ("derivation_policy_sha256", derivation_policy_sha256),
        ("validator_version", validator_version),
        ("validation_result_sha256", validation_result_sha256),
        ("_seal", _FREEZE_VALIDATION_SEAL),
    ):
        object.__setattr__(instance, name, value)
    return instance


def _validate_sealed_freeze_dependencies(refs):
    if not all(isinstance(item, SourceApprovalDependency) for item in refs):
        raise AuthorityError("The planning builder must provide typed source dependencies.")
    pairs = [(item.source_ref.id, item.source_ref.revision, item.source_ref.content_sha256,
              item.raw_artifact_ref.digest) for item in refs]
    if pairs != sorted(pairs):
        raise AuthorityError("Freeze source dependencies must be unique and sorted by exact identity.")
    if len(pairs) != len(set(pairs)):
        raise AuthorityError("Freeze source dependencies must be unique and sorted by exact identity.")


def _validate_sealed_freeze_target(target_ref):
    if not isinstance(target_ref, RecordRef) or target_ref.kind != "bundle":
        raise AuthorityError("Freeze validation must pin one exact bundle revision.")


def _validate_sealed_freeze_identities(digests, validator_version):
    if not all(_is_sha256(value) for value in digests):
        raise AuthorityError("Freeze validation identities are incomplete.")
    if not _nonempty_text(validator_version):
        raise AuthorityError("Freeze validation identities are incomplete.")


@dataclass(frozen=True)
class PlanningFreezeApprovalRequest:
    """Closed request sent to the already authorized host approval channel."""

    operation_id: str
    review_content_sha256: str
    target_ref: RecordRef
    authority_target_sha256: str
    final_delegation_id: str
    final_delegation_version: int
    report_set_sha256: str
    policy_sha256: str
    scope: tuple[str, ...]
    source_inventory: tuple[SourceApprovalDependency, ...]
    dependencies_sha256: str
    preparatory_parent_revision: int
    preparatory_state_head_sha256: str | None
    graph_sha256: str
    manifest_sha256: str
    validator_version: str

    def __post_init__(self):
        if not _is_sha256(self.authority_target_sha256):
            raise AuthorityError("Planning freeze approval needs the digest of the exact authority target.")

    def to_mapping(self):
        return dict([
            ("operation_id", self.operation_id),
            ("review_content_sha256", self.review_content_sha256),
            ("target_ref", self.target_ref.to_mapping()),
            ("authority_target_sha256", self.authority_target_sha256),
            ("report_set_sha256", self.report_set_sha256),
            ("final_delegation_id", self.final_delegation_id),
            ("final_delegation_version", self.final_delegation_version),
            ("policy_sha256", self.policy_sha256), ("scope", list(self.scope)),
            ("source_inventory", [item.to_mapping() for item in self.source_inventory]),
            ("dependencies_sha256", self.dependencies_sha256),
            ("preparatory_parent_revision", self.preparatory_parent_revision),
            ("preparatory_state_head_sha256", self.preparatory_state_head_sha256),
            ("graph_sha256", self.graph_sha256), ("manifest_sha256", self.manifest_sha256),
            ("validator_version", self.validator_version),
        ])

    @property
    def request_sha256(self):
        return context_identity_sha256("planning_freeze_request", self.to_mapping())


@dataclass(frozen=True)
class PreparedPlanningFreezeApproval:
    request_sha256: str
    approval_content_record: CanonicalRecord
    authenticated_actor_id: str
    authenticated_issuer: str
    signed_approval_proof: Mapping[str, Any]

    def __post_init__(self):
        if not _is_sha256(self.request_sha256):
            raise AuthorityError("Prepared approval needs a full request digest.")
        object.__setattr__(self, "signed_approval_proof", freeze_json(self.signed_approval_proof))


@dataclass(frozen=True)
class PlanningFreezeLease:
    lease_id: str
    provider_epoch: str
    fencing_token: str
    request_sha256: str
    operation_id: str
    dependency_set_sha256: str
    final_operation_sha256: str
    principal_id: str
    issuer: str
    expires_at: float
    lease_guarantee: str = "through_commit"
    delegation_refs: tuple[tuple[str, str, str, int], ...] = ()


@dataclass(frozen=True)
class RecoveredPlanningFreezeLease:
    status: str
    operation_id: str
    request_sha256: str
    lease: PlanningFreezeLease | None
    committed_event_sha256: str | None = None
    outcome_sha256: str | None = None

    def __post_init__(self):
        _validate_recovered_freeze_status(self)
        _validate_recovered_freeze_digests(self)
        _validate_recovered_freeze_lease_presence(self)


@dataclass(frozen=True)
class PlanningFreezeOutcome:
    """Exact durable result recorded when the provider releases one held fence."""

    status: str
    operation_id: str
    request_sha256: str
    event_sha256: str | None

    def __post_init__(self):
        _validate_freeze_outcome_status(self)
        _validate_freeze_outcome_identity(self)
        if self.status == "committed" and not _is_sha256(self.event_sha256):
            raise AuthorityError("A committed freeze outcome needs its exact event SHA.")
        if self.status == "aborted" and self.event_sha256 is not None:
            raise AuthorityError("A freeze lease outcome must bind the exact operation and result.")


@dataclass(frozen=True)
class VerifiedPrincipal:
    """Identity returned by the trusted verifier after receipt authentication."""

    principal_id: str
    issuer: str

    def __post_init__(self):
        if not _nonempty_text(self.principal_id) or not _nonempty_text(self.issuer):
            raise AuthorityError("The authenticated receipt identity is incomplete.")


def _validate_source_dependency_references(dependency):
    _validate_dependency_source_ref(dependency.source_ref)
    _validate_dependency_raw_artifact(dependency.raw_artifact_ref)
    _validate_dependency_review_ref(dependency.independent_review_ref)


def _validate_dependency_source_ref(reference):
    if not isinstance(reference, RecordRef) or reference.kind != "source":
        raise AuthorityError("A freeze dependency needs an exact source record reference.")


def _validate_dependency_raw_artifact(reference):
    from .contracts import ArtifactReference

    if not isinstance(reference, ArtifactReference):
        raise AuthorityError("A freeze dependency needs an immutable raw artifact reference.")


def _validate_dependency_review_ref(reference):
    if not isinstance(reference, RecordRef) or reference.kind != "review":
        raise AuthorityError("A freeze dependency needs an exact independent review reference.")


def _validate_source_dependency_digests(dependency):
    digests = (
        dependency.policy_sha256, dependency.classification_target_sha256,
        dependency.event_sha256, dependency.proof_sha256,
    )
    if not all(_is_sha256(value) for value in digests):
        raise AuthorityError("Freeze dependency identities must be full SHA-256 values.")


def _validate_source_dependency_approval(dependency):
    text_fields = (
        dependency.receipt_id, dependency.grant_id,
        dependency.event_stream, dependency.delegation_id,
    )
    _validate_dependency_scope(dependency.scope)
    _validate_dependency_approval_text(text_fields)
    _validate_dependency_version(dependency.delegation_version)
    _validate_dependency_revision(dependency.event_revision)


def _validate_dependency_scope(scope):
    if scope != ("source:approve",):
        raise AuthorityError("Freeze dependency approval fields are incomplete.")


def _validate_dependency_approval_text(values):
    if not all(_nonempty_text(value) for value in values):
        raise AuthorityError("Freeze dependency approval fields are incomplete.")


def _validate_dependency_version(version):
    if type(version) is not int or version < 1:
        raise AuthorityError("Freeze dependency approval fields are incomplete.")


def _validate_dependency_revision(revision):
    if type(revision) is not int or revision < 1:
        raise AuthorityError("Freeze dependency approval fields are incomplete.")


def _validate_recovered_freeze_status(result):
    statuses = {"held_same_fence", "committed", "aborted", "not_admitted_aborted", "pending", "conflict"}
    if result.status not in statuses:
        raise AuthorityError("Provider recovery returned an invalid operation result.")
    _validate_recovered_freeze_operation_id(result.operation_id)
    _validate_recovered_freeze_request_sha(result.request_sha256)
    _validate_recovered_event_status(result.status, result.committed_event_sha256)


def _validate_recovered_freeze_operation_id(operation_id):
    if not _nonempty_text(operation_id):
        raise AuthorityError("Provider recovery returned an invalid operation result.")


def _validate_recovered_freeze_request_sha(request_sha256):
    if not _is_sha256(request_sha256):
        raise AuthorityError("Provider recovery returned an invalid operation result.")


def _validate_recovered_event_status(status, event_sha256):
    if status == "committed" and event_sha256 is None:
        raise AuthorityError("Only a committed provider outcome may carry its exact event SHA.")
    if status != "committed" and event_sha256 is not None:
        raise AuthorityError("Only a committed provider outcome may carry its exact event SHA.")


def _validate_recovered_freeze_digests(result):
    if result.committed_event_sha256 is not None and not _is_sha256(result.committed_event_sha256):
        raise AuthorityError("Provider recovery returned an invalid committed event digest.")
    if result.outcome_sha256 is not None and not _is_sha256(result.outcome_sha256):
        raise AuthorityError("Provider recovery returned an invalid outcome digest.")


def _validate_recovered_freeze_lease_presence(result):
    requires_lease = result.status in {"held_same_fence", "committed", "aborted"}
    if requires_lease and not isinstance(result.lease, PlanningFreezeLease):
        raise AuthorityError("Provider recovery must retain the original admitted lease.")
    if result.status == "not_admitted_aborted" and result.lease is not None:
        raise AuthorityError("An unadmitted closed operation cannot contain a lease.")


def _validate_freeze_outcome_status(outcome):
    if outcome.status not in {"committed", "aborted"}:
        raise AuthorityError("A freeze lease outcome must bind the exact operation and result.")


def _validate_freeze_outcome_identity(outcome):
    if not _nonempty_text(outcome.operation_id) or not _is_sha256(outcome.request_sha256):
        raise AuthorityError("A freeze lease outcome must bind the exact operation and result.")


@dataclass(frozen=True)
class CurrentAdmission:
    """Provider-attested current delegation held through one local commit."""

    principal_id: str
    issuer: str
    receipt_id: str
    delegation_id: str
    delegation_version: int
    delegation_status: str
    action: str
    scope: tuple[str, ...]
    policy_sha256: str
    expected_parent_revision: int
    expected_state_head_sha256: str | None
    exact_target_sha256: str
    permission: str
    operation_id: str
    lease_id: str
    lease_guarantee: str
    expires_at: float

    def __post_init__(self):
        if not _valid_current_admission_shape(self):
            raise AuthorityError("The current authority admission has invalid immutable fields.")
        object.__setattr__(self, "scope", tuple(self.scope))


@dataclass(frozen=True)
class StateWrite:
    namespace: str
    key: str
    record_ref: RecordRef
    artifact_ref: "ArtifactReference"

    def __post_init__(self):
        if not _nonempty_text(self.namespace) or not _nonempty_text(self.key):
            raise AuthorityError("Context state writes need a namespace and key.")
        from .contracts import ArtifactReference

        object.__setattr__(self, "record_ref", RecordRef.from_value(self.record_ref))
        if not isinstance(self.artifact_ref, ArtifactReference):
            raise AuthorityError("Context state writes must pin an immutable artifact reference.")

    def to_tuple(self):
        return (
            self.namespace,
            self.key,
            {
                "record_ref": self.record_ref.to_mapping(),
                "artifact_ref": {
                    "digest": self.artifact_ref.digest,
                    "media_type": self.artifact_ref.media_type,
                    "byte_length": self.artifact_ref.byte_length,
                },
            },
        )


@dataclass(frozen=True)
class VerifiedAuthorityEvidence:
    """Observed current receipt evidence; it does not grant or persist authority."""

    receipt_id: str
    principal_id: str
    issuer: str
    request_digest: str
    permission: str


@dataclass(frozen=True)
class AuthorityGrant:
    receipt_id: str
    principal_id: str
    request_digest: str
    idempotency_key: str
    permission: str
    replayed: bool


@dataclass(frozen=True)
class AuthorityTarget:
    action: str
    workflow_stream: str
    target_record_ref: RecordRef
    source_record_refs: tuple[RecordRef, ...]
    independent_intent_review_ref: RecordRef
    classification_target_sha256: str
    graph_binding_sha256: str
    prior_manifest_sha256: str | None
    report_set_sha256: str
    policy_sha256: str
    scope: tuple[str, ...]
    expected_parent_revision: int
    expected_state_head_sha256: str | None
    delegation_id: str
    delegation_version: int
    classification_context: ClassificationContext

    def __post_init__(self):
        target_ref = RecordRef.from_value(self.target_record_ref)
        review_ref = RecordRef.from_value(self.independent_intent_review_ref)
        sources = tuple(RecordRef.from_value(item) for item in self.source_record_refs)
        scope = tuple(self.scope)
        if not isinstance(self.classification_context, ClassificationContext):
            raise AuthorityError("Authority targets need complete typed classification context.")
        _validate_authority_target(self, target_ref, review_ref, sources, scope)
        object.__setattr__(self, "target_record_ref", target_ref)
        object.__setattr__(self, "independent_intent_review_ref", review_ref)
        object.__setattr__(self, "source_record_refs", sources)
        object.__setattr__(self, "scope", scope)

    def to_claim(self):
        return dict([
            ("action", self.action), ("workflow_stream", self.workflow_stream),
            ("target_record_ref", self.target_record_ref.to_mapping()),
            ("source_record_refs", [item.to_mapping() for item in self.source_record_refs]),
            ("independent_intent_review_ref", self.independent_intent_review_ref.to_mapping()),
            ("classification_target_sha256", self.classification_target_sha256),
            ("graph_binding_sha256", self.graph_binding_sha256),
            ("prior_manifest_sha256", self.prior_manifest_sha256),
            ("report_set_sha256", self.report_set_sha256),
            ("policy_sha256", self.policy_sha256), ("scope", list(self.scope)),
            ("expected_parent_revision", self.expected_parent_revision),
            ("expected_state_head_sha256", self.expected_state_head_sha256),
            ("delegation_id", self.delegation_id),
            ("delegation_version", self.delegation_version),
            ("classification_context", self.classification_context.to_mapping()),
        ])


@dataclass(frozen=True)
class AuthorityTransitionResult:
    event: BundleEvent
    head: BundleHead
    grant: AuthorityGrant
    replayed: bool


class AuthorityVerifier:
    """Verify receipts and write grants only with durable current-state transitions."""

    def __init__(self, host_verifier: ReceiptVerifier, store: BundleStore):
        if not all(callable(getattr(host_verifier, name, None)) for name in ("verify_receipt", "admit_current", "admit_historical_read")) or not isinstance(store, BundleStore):
            raise AuthorityError("A composed receipt verifier, live admission provider, and durable ledger are required.")
        self._host_verifier = host_verifier
        self._store = store

    def revoke(self, receipt_id: str) -> None:
        if not _nonempty_text(receipt_id):
            raise AuthorityError("Provide a receipt ID to revoke.")
        self._store.revoke_authority_receipt(receipt_id)

    def write_profile_artifact(self, content: bytes, media_type: str,
                               budget: ProfileArtifactBudgetV1, *, operation_id: str):
        raw, reference = self._store._prepare_profile_artifact_write(content, media_type, budget)
        request = _profile_artifact_request("write", reference, budget, operation_id)
        with _profile_artifact_lease(self._host_verifier, request) as admission:
            _validate_profile_artifact_admission(admission, request)
            saved = self._store._write_profile_artifact(
                raw, reference, budget,
                lambda: _validate_profile_artifact_admission(admission, request),
            )
            _validate_profile_artifact_admission(admission, request)
            return saved

    def read_profile_artifact(self, reference, budget: ProfileArtifactBudgetV1, *, operation_id: str) -> bytes:
        request = _profile_artifact_request("read", reference, budget, operation_id)
        with _profile_artifact_lease(self._host_verifier, request) as admission:
            _validate_profile_artifact_admission(admission, request)
            content = self._store._read_profile_artifact(reference, budget)
            _validate_profile_artifact_admission(admission, request)
            return content

    def prepare_planning_freeze(self, validated: ValidatedPlanningFreeze, target: AuthorityTarget,
                                *, operation_id: str) -> PreparedPlanningFreezeApproval:
        """Ask the composed host approval channel to approve one closed freeze request."""
        _require_validated_freeze(validated, target)
        if not _nonempty_text(operation_id):
            raise AuthorityError("Planning freeze preparation needs its final operation ID.")
        request = _planning_freeze_request(validated, target, operation_id)
        approve = getattr(self._host_verifier, "approve_planning_freeze", None)
        verify = getattr(self._host_verifier, "verify_planning_freeze_approval", None)
        if not callable(approve) or not callable(verify):
            raise AuthorityError("The configured host has no authorized planning-freeze approval channel.")
        try:
            prepared = approve(request)
            verified = verify(prepared)
        except Exception as exc:
            raise AuthorityError("The host did not approve this exact planning-freeze request.") from exc
        if not isinstance(prepared, PreparedPlanningFreezeApproval) or verified is not True:
            raise AuthorityError("Planning-freeze approval needs an authenticated provider proof.")
        _validate_prepared_freeze_approval(prepared, request, operation_id)
        return prepared

    def issue_planning_freeze_receipt(self, validated: ValidatedPlanningFreeze,
                                      target: AuthorityTarget,
                                      prepared: PreparedPlanningFreezeApproval,
                                      *, operation_id: str, event_type: str,
                                      payload: Mapping[str, Any],
                                      state_writes: Sequence[StateWrite] = ()) -> Mapping[str, Any]:
        """Request a final signed receipt after the complete freeze operation is known."""
        _require_validated_freeze(validated, target)
        if not isinstance(prepared, PreparedPlanningFreezeApproval):
            raise AuthorityError("Final planning receipt needs the exact prepared approval.")
        request = _planning_freeze_request(validated, target, operation_id)
        _validate_prepared_freeze_approval(prepared, request, operation_id)
        provider = self._host_verifier
        issue = getattr(provider, "issue_planning_freeze_receipt", None)
        verify_approval = getattr(provider, "verify_planning_freeze_approval", None)
        if not callable(issue) or not callable(verify_approval) or verify_approval(prepared) is not True:
            raise AuthorityError("The configured host cannot verify approval and issue a final freeze receipt.")
        writes = _validated_state_writes(tuple(state_writes))
        operation_sha = authority_operation_sha256(target, event_type, payload, writes)
        try:
            receipt = issue(prepared, target.to_claim(), operation_id=operation_id,
                            operation_sha256=operation_sha)
            principal = provider.verify_receipt(receipt)
        except Exception as exc:
            raise AuthorityError("The host did not sign the exact final planning-freeze operation.") from exc
        if (not isinstance(principal, VerifiedPrincipal)
                or receipt.get("target") != target.to_claim()
                or receipt.get("operation_id") != operation_id
                or receipt.get("operation_sha256") != operation_sha):
            raise AuthorityError("The final host receipt does not bind the exact freeze operation.")
        return freeze_json(receipt)

    def revoke_authenticated(self, receipt_id: str, *, operation_id: str) -> None:
        """Admit exact host revocation before writing local revocation history.

        This method is for trusted host composition only. It is not exposed by MCP.
        """
        if not _nonempty_text(receipt_id) or not _nonempty_text(operation_id):
            raise AuthorityError("Receipt revocation needs an exact receipt and operation ID.")
        revoke = getattr(self._host_verifier, "revoke_receipt", None)
        if not callable(revoke):
            raise AuthorityError("The host provider has no authenticated receipt-revocation path.")
        try:
            result = revoke(receipt_id, operation_id=operation_id)
        except Exception as exc:
            raise AuthorityError("The host rejected exact receipt revocation.") from exc
        verify_audit = getattr(self._host_verifier, "verify_revocation_audit", None)
        nested_result = result.get("result") if isinstance(result, Mapping) else None
        if (not isinstance(result, Mapping) or not callable(verify_audit)
                or result.get("action") != "authority_receipt_revoke"
                or result.get("operation_id") != operation_id
                or not isinstance(nested_result, Mapping)
                or nested_result.get("receipt_id") != receipt_id
                or verify_audit(result) is not True):
            raise AuthorityError("The host did not return a durable audit for exact receipt revocation.")
        self._store.revoke_authority_receipt(receipt_id)

    def recover_operation_transition(self, receipt, target, *, idempotency_key, event_type,
                                     payload, state_writes=()):
        """Reconcile one exact held operation without replaying its writes."""
        if not isinstance(target, AuthorityTarget) or target.action == "planning_freeze":
            raise AuthorityError("Generic recovery needs an exact non-freeze target.")
        expected, frozen_receipt, frozen_payload, receipt_id, writes, admission_target = _transition_intent(
            receipt, target, idempotency_key, event_type, payload, state_writes,
        )
        provider = self._host_verifier
        recover = getattr(provider, "recover_operation_lease", None)
        release = getattr(provider, "release_operation_lease", None)
        if not callable(recover) or not callable(release):
            raise AuthorityError("The host cannot recover an operation lease.")
        result = recover(idempotency_key)
        if not isinstance(result, Mapping) or result.get("status") != "held":
            raise AuthorityError("The host has no exact held operation lease to recover.")
        attempt = _AuthorityTransitionAttempt(self, target, idempotency_key, event_type, frozen_payload,
            frozen_receipt, expected, admission_target, receipt_id, writes, None, None)
        lease = result.get("lease")
        attempt._validate_operation_lease(lease)
        verify_recovery = getattr(provider, "verify_operation_recovery_receipt", None)
        principal = (verify_recovery(frozen_receipt, lease) if callable(verify_recovery)
                     else provider.verify_receipt(frozen_receipt))
        if (not isinstance(principal, VerifiedPrincipal) or
                (principal.principal_id, principal.issuer) != (lease.get("principal_id"), lease.get("issuer"))):
            raise AuthorityError("The recovered operation actor differs from the signed receipt.")
        attempt.operation_lease = lease
        local = self._store.reconcile_authority_transition(
            idempotency_key=idempotency_key, stream=target.workflow_stream,
            receipt_payload=json_value(frozen_receipt), target_payload=json_value(expected),
            event_type=event_type, payload=frozen_payload,
            state_writes=tuple(item.to_tuple() for item in writes),
            operation_intent=attempt.operation_intent(), absence_is_safe=True,
        )
        attempt._release(local)
        if local["status"] == "aborted":
            return {"status": "aborted", "event_sha256": None}
        return {"status": "committed", "event_sha256": local["event"]["event_sha256"]}

    def recover_planning_freeze(self, receipt: Mapping[str, Any], target: AuthorityTarget, *,
                                idempotency_key: str, event_type: str, payload: Any,
                                validated_freeze: ValidatedPlanningFreeze,
                                state_writes: Sequence[StateWrite] = ()):
        """Reconcile a freeze by its existing operation key. Never replay its writes."""
        if target.action != "planning_freeze":
            raise AuthorityError("Only planning-freeze operations use freeze lease recovery.")
        _require_validated_freeze(validated_freeze, target)
        expected, frozen_receipt, frozen_payload, receipt_id, writes, _ = _transition_intent(
            receipt, target, idempotency_key, event_type, payload, state_writes,
        )
        _validate_freeze_content(frozen_payload, validated_freeze)
        request = _planning_freeze_request(validated_freeze, target, idempotency_key)
        recovered = _recover_provider_freeze(self._host_verifier, request, idempotency_key)
        operation_sha = frozen_receipt.get("operation_sha256")
        operation_intent = json_value(_operation_intent(
            event_type, frozen_payload, writes, frozen_receipt, validated_freeze.source_inventory,
        ))
        _validate_recovered_freeze_actor(
            self._host_verifier, recovered.lease, request, idempotency_key, operation_sha,
            validated_freeze, target, receipt_id, frozen_receipt,
        )
        local = _reconcile_freeze_transition(
            self._store, recovered, idempotency_key, expected, frozen_receipt, target,
            event_type, frozen_payload, writes, operation_intent,
        )
        _validate_freeze_recovery_outcome(recovered, local)
        return _finish_freeze_recovery(
            self._host_verifier, self._store, recovered.lease, local, idempotency_key,
            request.request_sha256, receipt_id,
        )

    def load_verified_authority_index(self, *, policy_sha256: str):
        """Reload and recheck persisted classification receipts for one policy snapshot."""
        from .contracts import (
            _AUTHORITY_INDEX_SEAL, _authority_index_snapshot_sha256,
            _make_verified_authority_index,
        )

        if not _is_sha256(policy_sha256):
            raise AuthorityError("A full current policy digest is required.")
        proofs = []
        for transition in self._store.authority_transitions():
            proof = _classification_proof(self._store, self._host_verifier, transition, policy_sha256)
            if proof is None:
                continue
            proofs.append(proof)
        snapshot = _authority_index_snapshot_sha256(proofs, policy_sha256)
        return _make_verified_authority_index(proofs, policy_sha256, snapshot, seal=_AUTHORITY_INDEX_SEAL)

    def verify(self, receipt: Mapping[str, Any] | None, expected: AuthorityTarget, *, idempotency_key: str) -> VerifiedAuthorityEvidence:
        if not isinstance(expected, AuthorityTarget):
            raise AuthorityError("Receipt verification requires a typed exact authority target.")
        claim = freeze_json(expected.to_claim())
        if isinstance(receipt, Mapping) and "principal_id" in receipt:
            raise AuthorityError("Principal identity must come from the admitted host verifier.")
        frozen_receipt = freeze_json(receipt) if isinstance(receipt, Mapping) else receipt
        receipt_id = _require_receipt(frozen_receipt, claim, idempotency_key)
        if self._store.authority_receipt_revoked(receipt_id):
            raise AuthorityError("The host receipt is revoked.")
        _require_exact_claims(frozen_receipt, claim)
        admission = _current_admission(self._host_verifier, frozen_receipt, claim, "read", idempotency_key)
        digest = _grant_binding(receipt_id, claim, admission)["request_digest"]
        return VerifiedAuthorityEvidence(receipt_id, admission.principal_id, admission.issuer, digest, admission.permission)

    def commit_transition(
        self, receipt: Mapping[str, Any], target: AuthorityTarget, *, idempotency_key: str,
        event_type: str, payload: Any, state_writes: Sequence[StateWrite] = (),
        validated_freeze: ValidatedPlanningFreeze | None = None,
        prepared_approval: PreparedPlanningFreezeApproval | None = None,
        precommit_check=None, operation_receipts=(),
    ) -> AuthorityTransitionResult:
        """Recheck host admission in the local transaction, then append one CAS event."""
        expected, frozen_receipt, frozen_payload, receipt_id, writes, admission_target = _transition_intent(
            receipt, target, idempotency_key, event_type, payload, state_writes,
        )
        attempt = _AuthorityTransitionAttempt(
            self, target, idempotency_key, event_type, frozen_payload, frozen_receipt,
            expected, admission_target, receipt_id, writes, validated_freeze, prepared_approval, precommit_check,
            operation_receipts,
        )
        operation_intent = attempt.operation_intent()
        try:
            outcome = self._store.resolve_authority_transition(
                idempotency_key=idempotency_key, receipt_id=receipt_id, stream=target.workflow_stream,
                expected_revision=target.expected_parent_revision,
                expected_head_sha256=target.expected_state_head_sha256,
                event_type=event_type, payload=frozen_payload,
                fresh_admission=attempt.fresh_admission,
                receipt_payload=json_value(frozen_receipt), target_payload=json_value(expected),
                state_writes=tuple(item.to_tuple() for item in writes),
                operation_intent=operation_intent,
                validate_dependencies=attempt.validate_dependencies,
                validate_before_commit=(attempt.validate_dependencies
                                        if precommit_check is not None else None),
            )
        except Exception as exc:
            return attempt.reconcile_failure(exc, operation_intent)
        return attempt.finish_success(outcome)


class _AuthorityTransitionAttempt:
    """State for one commit call, including any provider fence acquired in its write callback."""

    def __init__(self, verifier, target, operation_id, event_type, payload, receipt,
                 expected, admission_target, receipt_id, writes, validated_freeze, prepared_approval, precommit_check=None,
                 operation_receipts=()):
        self.verifier = verifier
        self.target = target
        self.operation_id = operation_id
        self.event_type = event_type
        self.payload = payload
        self.receipt = receipt
        self.expected = expected
        self.admission_target = admission_target
        self.receipt_id = receipt_id
        self.writes = writes
        self.validated_freeze = validated_freeze
        self.prepared_approval = prepared_approval
        self.precommit_check = precommit_check
        self.operation_receipts = tuple(operation_receipts)
        if self.operation_receipts and target.action not in {"context_frozen_bundle_publish", "context_run_create"}:
            raise AuthorityError("Receipt dependencies are not supported for this operation.")
        self.freeze_lease = None
        self.operation_lease = None
        self.dependencies = validated_freeze.source_inventory if self._is_planning_freeze(target) and self._has_validated_freeze(validated_freeze) else ()

    @staticmethod
    def _is_planning_freeze(target):
        return target.action == "planning_freeze"

    @staticmethod
    def _has_validated_freeze(validated_freeze):
        return validated_freeze is not None

    def operation_intent(self):
        if self.target.action == "planning_freeze" and self.validated_freeze is None:
            return None
        return json_value(_operation_intent(
            self.event_type, self.payload, self.writes, self.receipt, self.dependencies,
        ))

    def fresh_admission(self, permission, prior=None):
        if prior is not None:
            self._recover_operation_lease(prior)
            return self._historical_admission(prior)
        if self.target.action == "planning_freeze":
            self._admit_planning_freeze()
        else:
            self._admit_operation_lease()
        return self._current_write_admission()

    def _validate_operation_lease(self, lease):
        if (not isinstance(lease, Mapping) or lease.get("operation_id") != self.operation_id
                or lease.get("receipt_id") != self.receipt_id
                or lease.get("operation_sha256") != self.receipt.get("operation_sha256")
                or lease.get("target_sha256") != context_identity_sha256("authority_target", self.expected)
                or not _is_sha256(lease.get("operation_sha256"))
                or not _nonempty_text(lease.get("lease_id"))
                or type(lease.get("expires_at")) not in {int, float}
                or not math.isfinite(lease["expires_at"])):
            raise AuthorityError("The host lease does not bind the exact operation.")

    def _admit_operation_lease(self):
        provider = self.verifier._host_verifier
        acquire = getattr(provider, "acquire_index_lease" if self.operation_receipts else "acquire_operation_lease", None)
        if self.operation_receipts and not callable(acquire):
            raise AuthorityError("Envelope publication needs a host dependency lease.")
        if not callable(acquire):
            return
        options = {"dependencies": list(self.operation_receipts)} if self.operation_receipts else {}
        lease = acquire(self.receipt, self.admission_target, operation_id=self.operation_id, **options)
        self.operation_lease = lease
        self._validate_operation_lease(lease)
        if not provider.check_operation_lease(lease):
            raise AuthorityError("The exact operation lease is not current.")

    def _recover_operation_lease(self, prior):
        if self.target.action == "planning_freeze":
            return
        provider = self.verifier._host_verifier
        recover = getattr(provider, "recover_operation_lease", None)
        if not callable(recover):
            return
        result = recover(self.operation_id)
        if result.get("status") == "held":
            self._validate_operation_lease(result.get("lease"))
            self.operation_lease = result["lease"]
        elif result.get("status") == "committed":
            self._validate_operation_lease(result.get("lease"))
            if result.get("event_sha256") != prior.get("event_sha256"):
                raise AuthorityError("The saved lease outcome differs from the completed transition.")
        elif result.get("status") != "not_admitted":
            raise AuthorityError("The saved operation lease conflicts with the completed transition.")

    def _historical_admission(self, prior):
        current = _historical_read_admission(
            self.verifier._host_verifier, self.admission_target, self.operation_id, prior,
        )
        digest = _transition_request_digest(
            prior["receipt_id"], current.principal_id, current.issuer,
            self.target, self.event_type, self.payload, self.writes,
        )
        return {
            "principal_id": current.principal_id, "issuer": current.issuer,
            "delegation_id": current.delegation_id,
            "delegation_version": current.delegation_version,
            "request_digest": digest, "read_receipt_id": current.receipt_id,
        }

    def _admit_planning_freeze(self):
        request = self._validated_freeze_request()
        provider = self.verifier._host_verifier
        _verify_prepared_freeze_with_provider(provider, self.prepared_approval)
        self.freeze_lease = self._request_freeze_lease(provider, request)
        _validate_freeze_lease(
            self.freeze_lease, self.prepared_approval, self.operation_id,
            self.receipt.get("operation_sha256"), self.validated_freeze,
            self.target, self.receipt_id,
        )

    def _validated_freeze_request(self):
        _require_validated_freeze(self.validated_freeze, self.target)
        if not isinstance(self.prepared_approval, PreparedPlanningFreezeApproval):
            raise AuthorityError("A new planning freeze needs a prepared exact approval.")
        request = _planning_freeze_request(self.validated_freeze, self.target, self.operation_id)
        _validate_prepared_freeze_approval(self.prepared_approval, request, self.operation_id)
        _verify_final_freeze_payload(self.payload, self.prepared_approval, self.validated_freeze)
        return request

    def _request_freeze_lease(self, provider, request):
        admit = getattr(provider, "admit_planning_freeze", None)
        if not callable(admit):
            raise AuthorityError("The configured host cannot lease a planning freeze and its source proofs.")
        try:
            return admit(
                self.prepared_approval, self.receipt, self._freeze_operation(),
                self.validated_freeze.source_inventory,
            )
        except Exception as exc:
            raise AuthorityError("The host did not admit the exact planning freeze and dependencies.") from exc

    def _freeze_operation(self):
        return {
            "operation_id": self.operation_id,
            "operation_sha256": self.receipt.get("operation_sha256"),
            "target": self.expected,
            "event_type": self.event_type,
            "payload_sha256": sha256_bytes(canonical_json(self.payload)),
            "state_writes": [item.to_tuple() for item in self.writes],
        }

    def _current_write_admission(self):
        current = _current_admission(
            self.verifier._host_verifier, self.receipt, self.admission_target,
            "write", self.operation_id,
        )
        if self.operation_lease is not None:
            if ((self.operation_lease.get("principal_id"), self.operation_lease.get("issuer"))
                    != (current.principal_id, current.issuer)
                    or not self.verifier._host_verifier.check_operation_lease(self.operation_lease)):
                raise AuthorityError("The operation lease differs from current admission.")
        if self.freeze_lease is not None:
            _require_freeze_lease_current(
                self.verifier._host_verifier, self.freeze_lease,
                self.prepared_approval, current, self.operation_id,
            )
        digest = _transition_request_digest(
            self.receipt_id, current.principal_id, current.issuer,
            self.target, self.event_type, self.payload, self.writes,
        )
        return {
            "principal_id": current.principal_id, "issuer": current.issuer,
            "delegation_id": current.delegation_id,
            "delegation_version": current.delegation_version, "request_digest": digest,
        }

    def validate_dependencies(self, db):
        if self.operation_lease is not None and not self.verifier._host_verifier.check_operation_lease(self.operation_lease):
            raise AuthorityError("The exact operation lease is not current.")
        if self.dependencies:
            proofs = self.verifier._store.validate_freeze_dependencies(db, self.dependencies)
            for evidence in proofs:
                self._verify_source_principal(evidence)
        if self.precommit_check is not None and self.precommit_check() is not True:
            raise AuthorityError("The current operation dependency is no longer valid.")
        if (self.precommit_check is not None and self.operation_lease is not None
                and not self.verifier._host_verifier.check_operation_lease(self.operation_lease)):
            raise AuthorityError("The exact operation lease expired during dependency validation.")

    def _verify_source_principal(self, evidence):
        try:
            verified = self.verifier._host_verifier.verify_receipt(evidence["receipt"])
        except Exception as exc:
            raise AuthorityError("A required source approval receipt no longer verifies.") from exc
        if (not isinstance(verified, VerifiedPrincipal)
                or (verified.principal_id, verified.issuer)
                != (evidence["principal_id"], evidence["issuer"])):
            raise AuthorityError("A source receipt identity differs from its persisted grant.")

    def reconcile_failure(self, exc, operation_intent):
        if self.freeze_lease is None and self.operation_lease is None:
            raise AuthorityError("The current authority or state parent rejected this transition.") from exc
        try:
            local = self._reconcile_after_failure(operation_intent)
        except Exception as reconciliation_error:
            raise AuthorityError("The freeze outcome is unknown. The provider fence remains held.") from reconciliation_error
        if local["status"] == "committed":
            self._release(local)
            return self._result(local, replayed=False, permission="write")
        self._release(local)
        raise AuthorityError("The current authority or state parent rejected this transition.") from exc

    def _reconcile_after_failure(self, operation_intent):
        return self.verifier._store.reconcile_authority_transition(
            idempotency_key=self.operation_id, stream=self.target.workflow_stream,
            receipt_payload=json_value(self.receipt), target_payload=json_value(self.expected),
            event_type=self.event_type, payload=self.payload,
            state_writes=tuple(item.to_tuple() for item in self.writes),
            operation_intent=operation_intent, absence_is_safe=True,
        )

    def _release(self, local):
        status = local.get("status", "committed")
        event_sha = local["event"]["event_sha256"] if status == "committed" else None
        if self.freeze_lease is not None:
            _release_freeze_lease(self.verifier._host_verifier, self.freeze_lease, status, event_sha)
        if self.operation_lease is not None:
            self.verifier._host_verifier.release_operation_lease(
                self.operation_lease, status=status, event_sha256=event_sha,
            )

    def finish_success(self, outcome):
        if self.freeze_lease is not None or self.operation_lease is not None:
            self._release(outcome)
        permission = "read" if outcome["replayed"] else "write"
        return self._result(outcome, replayed=outcome["replayed"], permission=permission)

    def _result(self, outcome, *, replayed, permission):
        event = BundleEvent(**outcome["event"])
        head = BundleHead(self.target.workflow_stream, event.revision,
                          event.event_sha256, event.parent_sha256)
        admission = outcome.get("admission")
        if admission is None:
            saved = self.verifier._store.authority_grant(self.operation_id)
            principal_id, request_digest = saved["principal_id"], saved["request_digest"]
        else:
            principal_id, request_digest = admission["principal_id"], admission["request_digest"]
        grant = AuthorityGrant(
            self.receipt_id, principal_id, request_digest, self.operation_id,
            "read" if replayed else permission, replayed,
        )
        return AuthorityTransitionResult(event, head, grant, replayed)


def _recover_provider_freeze(provider, request, operation_id):
    recover = getattr(provider, "recover_planning_freeze_lease", None)
    verify = getattr(provider, "verify_recovered_planning_freeze_lease", None)
    _require_provider_freeze_recovery(recover, verify)
    recovered = _read_provider_freeze_recovery(recover, verify, operation_id, request)
    _validate_provider_freeze_recovery(recovered, operation_id, request)
    return recovered


def _require_provider_freeze_recovery(recover, verify):
    if not callable(recover) or not callable(verify):
        raise AuthorityError("The configured host cannot recover its durable planning-freeze lease.")


def _read_provider_freeze_recovery(recover, verify, operation_id, request):
    try:
        recovered = recover(operation_id, request.request_sha256)
        verified = verify(recovered)
    except Exception as exc:
        raise AuthorityError("The host could not recover the exact planning-freeze operation.") from exc
    if not isinstance(recovered, RecoveredPlanningFreezeLease) or verified is not True:
        raise AuthorityError("Provider recovery does not authenticate the exact operation key and request.")
    return recovered


def _validate_provider_freeze_recovery(recovered, operation_id, request):
    if recovered.operation_id != operation_id or recovered.request_sha256 != request.request_sha256:
        raise AuthorityError("Provider recovery does not authenticate the exact operation key and request.")
    if recovered.status in {"pending", "conflict"}:
        raise AuthorityError("Planning-freeze recovery is pending or conflicts with its saved provider record.")


def _validate_recovered_freeze_actor(provider, lease, request, operation_id, operation_sha,
                                     validated, target, receipt_id, receipt):
    if lease is None:
        return
    try:
        principal = provider.verify_receipt(receipt)
    except Exception as exc:
        raise AuthorityError("The final freeze receipt does not verify during recovery.") from exc
    if not isinstance(principal, VerifiedPrincipal) or (principal.principal_id, principal.issuer) != (
            lease.principal_id, lease.issuer):
        raise AuthorityError("The recovered lease actor differs from the authenticated final receipt.")
    _validate_recovered_freeze_lease(lease, request, operation_id, operation_sha,
                                     validated, target, receipt_id)


def _reconcile_freeze_transition(store, recovered, operation_id, expected, receipt, target,
                                 event_type, payload, writes, operation_intent):
    absence_safe = recovered.status in {"held_same_fence", "aborted", "not_admitted_aborted"}
    return store.reconcile_authority_transition(
        idempotency_key=operation_id, stream=target.workflow_stream,
        receipt_payload=json_value(receipt), target_payload=json_value(expected),
        event_type=event_type, payload=payload,
        state_writes=tuple(item.to_tuple() for item in writes),
        operation_intent=operation_intent, absence_is_safe=absence_safe,
        provider_event_sha256=recovered.committed_event_sha256,
    )


def _validate_freeze_recovery_outcome(recovered, local):
    _validate_recovered_commit_presence(recovered, local)
    _validate_recovered_commit_event(recovered, local)
    _validate_recovered_abort_state(recovered, local)


def _validate_recovered_commit_presence(recovered, local):
    if recovered.status == "committed" and local["status"] != "committed":
        raise AuthorityError("Provider reports commit but the exact local transition is absent.")


def _validate_recovered_commit_event(recovered, local):
    if recovered.status == "committed" and recovered.committed_event_sha256 != local["event"]["event_sha256"]:
        raise AuthorityError("Provider's committed event SHA differs from exact local lineage.")


def _validate_recovered_abort_state(recovered, local):
    if recovered.status in {"aborted", "not_admitted_aborted"} and local["status"] != "aborted":
        raise AuthorityError("Provider reports abort but the exact local transition exists.")


def _finish_freeze_recovery(provider, store, lease, local, operation_id, request_sha256, receipt_id):
    outcome = local["status"]
    if lease is not None:
        event_sha = local["event"]["event_sha256"] if outcome == "committed" else None
        _release_freeze_lease(provider, lease, outcome, event_sha)
    if outcome == "aborted":
        return {"status": "aborted", "event": None}
    event = BundleEvent(**local["event"])
    head = store.read_head(event.stream)
    grant_row = store.authority_grant(operation_id)
    grant_permission = "read"
    replayed = True
    grant = AuthorityGrant(
        receipt_id, grant_row["principal_id"], grant_row["request_digest"],
        operation_id, grant_permission, replayed,
    )
    return {"status": "committed", "event": event, "head": head, "grant": grant}


def _transition_intent(receipt, target, key, event_type, payload, state_writes):
    if not isinstance(target, AuthorityTarget):
        raise AuthorityError("A typed exact authority target is required.")
    expected = freeze_json(target.to_claim())
    if isinstance(receipt, Mapping) and "principal_id" in receipt:
        raise AuthorityError("Principal identity must come from the admitted host verifier.")
    frozen_receipt = freeze_json(receipt) if isinstance(receipt, Mapping) else receipt
    frozen_payload = freeze_json(payload)
    receipt_id = _require_receipt(frozen_receipt, expected, key)
    writes = _validated_state_writes(state_writes)
    if target.action == "source_approval" and writes:
        raise AuthorityError("Source approvals must not write canonical state.")
    _require_exact_claims(frozen_receipt, expected)
    intent_sha = authority_operation_sha256(target, event_type, frozen_payload, writes)
    if frozen_receipt.get("operation_sha256") != intent_sha:
        raise AuthorityError("The authenticated receipt does not bind this exact event and state-write intent.")
    _require_classification_payload(target, event_type, frozen_payload, expected)
    return expected, frozen_receipt, frozen_payload, receipt_id, writes, {**expected, "operation_sha256": intent_sha}


def _require_validated_freeze(value, target):
    if not isinstance(value, ValidatedPlanningFreeze) or getattr(value, "_seal", None) is not _FREEZE_VALIDATION_SEAL:
        raise AuthorityError("A new planning freeze needs sealed P1 bundle-validation evidence.")
    _validate_freeze_identity_bindings(value, target)
    _validate_freeze_source_inventory(value, target)


def _validate_freeze_identity_bindings(value, target):
    if value.target_ref != target.target_record_ref or value.policy_sha256 != target.policy_sha256:
        raise AuthorityError("Sealed freeze validation does not match the exact target and policy.")
    if value.graph_sha256 != target.graph_binding_sha256:
        raise AuthorityError("Sealed freeze validation does not match the exact target and policy.")
    if value.manifest_sha256 != target.prior_manifest_sha256:
        raise AuthorityError("Sealed freeze validation does not match the exact target and policy.")


def _validate_freeze_source_inventory(value, target):
    expected = {(ref.id, ref.revision, ref.content_sha256) for ref in target.source_record_refs}
    actual = {(item.source_ref.id, item.source_ref.revision, item.source_ref.content_sha256)
              for item in value.source_inventory}
    context_sources = set()
    for item in target.classification_context.raw_source_artifacts:
        is_source_record = item.source_ref.kind == "source"
        if is_source_record:
            context_sources.add((item.source_ref.id, item.source_ref.revision,
                                 item.source_ref.content_sha256))
    if expected != actual or expected != context_sources:
        raise AuthorityError("Freeze source inventory does not match the exact target and source context.")
    for item in value.source_inventory:
        _validate_freeze_source_dependency(item, target)


def _validate_freeze_source_dependency(item, target):
    raw = None
    for source in target.classification_context.raw_source_artifacts:
        is_exact_source = source.source_ref == item.source_ref
        if is_exact_source:
            raw = source
            break
    if raw is None:
        raise AuthorityError("Sealed freeze dependency differs from the exact source context.")
    raw_identity = (raw.raw_sha256, raw.media_type, raw.byte_length)
    artifact_identity = (item.raw_artifact_ref.digest, item.raw_artifact_ref.media_type,
                         item.raw_artifact_ref.byte_length)
    if raw_identity != artifact_identity or item.policy_sha256 != target.policy_sha256:
        raise AuthorityError("Sealed freeze dependency differs from the exact source context.")


def _planning_freeze_request(validated, target, operation_id):
    return PlanningFreezeApprovalRequest(
        operation_id=operation_id,
        review_content_sha256=validated.review_content_sha256,
        target_ref=validated.target_ref,
        authority_target_sha256=context_identity_sha256("authority_target", target.to_claim()),
        final_delegation_id=target.delegation_id,
        final_delegation_version=target.delegation_version,
        report_set_sha256=target.report_set_sha256,
        policy_sha256=target.policy_sha256,
        scope=target.scope,
        source_inventory=validated.source_inventory,
        dependencies_sha256=validated.dependencies_sha256,
        preparatory_parent_revision=target.classification_context.preparatory_parent_revision,
        preparatory_state_head_sha256=target.classification_context.preparatory_state_head_sha256,
        graph_sha256=validated.graph_sha256,
        manifest_sha256=validated.manifest_sha256,
        validator_version=validated.validator_version,
    )


def _validate_prepared_freeze_approval(prepared, request, operation_id):
    _validate_prepared_freeze_request(prepared, request)
    _validate_prepared_approval_record(prepared.approval_content_record, operation_id)
    _validate_prepared_approval_actor(prepared.authenticated_actor_id, prepared.authenticated_issuer)
    _validate_prepared_approval_proof(prepared.signed_approval_proof)
    record_id = prepared.approval_content_record.id
    revision = 1
    record_kind = "freeze_approval_content"
    schema_version = 1
    record_body = {
        "approval_request": request.to_mapping(),
        "authenticated_actor_id": prepared.authenticated_actor_id,
        "authenticated_issuer": prepared.authenticated_issuer,
    }
    expected_record = CanonicalRecord(record_id, revision, record_kind, schema_version, record_body)
    if canonical_record_sha256(expected_record) != prepared.approval_content_record.content_sha256:
        raise AuthorityError("Approval content does not match its request and authenticated actor.")


def _validate_prepared_freeze_request(prepared, request):
    if prepared.request_sha256 != request.request_sha256:
        raise AuthorityError("Prepared approval does not bind the exact closed request and authenticated actor.")


def _validate_prepared_approval_record(record, operation_id):
    if not isinstance(record, CanonicalRecord) or record.kind != "freeze_approval_content":
        raise AuthorityError("Prepared approval does not bind the exact closed request and authenticated actor.")
    if record.id != f"freeze-approval-content:{operation_id}" or record.revision != 1:
        raise AuthorityError("Prepared approval does not bind the exact closed request and authenticated actor.")


def _validate_prepared_approval_actor(actor_id, issuer):
    if not _nonempty_text(actor_id) or not _nonempty_text(issuer):
        raise AuthorityError("Prepared approval does not bind the exact closed request and authenticated actor.")


def _validate_prepared_approval_proof(proof):
    if not isinstance(proof, Mapping) or not proof:
        raise AuthorityError("Prepared approval does not bind the exact closed request and authenticated actor.")


def _verify_final_freeze_payload(payload, prepared, validated):
    if not isinstance(payload, Mapping) or payload.get("approval_content_sha256") != prepared.approval_content_record.content_sha256:
        raise AuthorityError("The freeze payload must bind the prepared approval content identity.")
    _validate_freeze_content(payload, validated)


def _verify_prepared_freeze_with_provider(provider, prepared):
    verify = getattr(provider, "verify_planning_freeze_approval", None)
    if not callable(verify) or verify(prepared) is not True:
        raise AuthorityError("The host no longer verifies the prepared freeze approval.")


def _validate_freeze_content(payload, validated):
    if not isinstance(payload, Mapping):
        raise AuthorityError("Planning-freeze content must be a closed object.")
    content = {key: value for key, value in payload.items() if key != "approval_content_sha256"}
    if review_content_sha256(content) != validated.review_content_sha256:
        raise AuthorityError("Planning-freeze payload differs from its sealed review content identity.")


def _expected_freeze_delegation_refs(validated, target, receipt_id, operation_id):
    references = [
        (item.receipt_id, item.grant_id, item.delegation_id, item.delegation_version)
        for item in validated.source_inventory
    ]
    references.append((receipt_id, operation_id, target.delegation_id, target.delegation_version))
    return tuple(sorted(references))


def _validate_freeze_lease(lease, prepared, operation_id, operation_sha, validated, target, receipt_id):
    _require_planning_freeze_lease(lease, "The host must return a typed planning-freeze lease.")
    expected = _freeze_lease_binding(
        lease, operation_id, prepared.request_sha256, validated.dependencies_sha256, operation_sha,
    )
    _validate_freeze_lease_binding(lease, expected)
    _validate_freeze_lease_actor(lease, prepared.authenticated_actor_id, prepared.authenticated_issuer)
    _validate_freeze_lease_delegations(
        lease, _expected_freeze_delegation_refs(validated, target, receipt_id, operation_id),
    )
    _validate_freeze_lease_lifetime(lease)


def _validate_recovered_freeze_lease(lease, request, operation_id, operation_sha,
                                     validated, target, receipt_id):
    _require_planning_freeze_lease(lease, "Provider recovery did not return the original planning-freeze lease.")
    expected = _freeze_lease_binding(
        lease, operation_id, request.request_sha256, validated.dependencies_sha256, operation_sha,
    )
    _validate_freeze_lease_binding(lease, expected)
    _validate_freeze_lease_delegations(
        lease, _expected_freeze_delegation_refs(validated, target, receipt_id, operation_id),
    )
    _validate_recovered_lease_guarantee(lease)


def _require_planning_freeze_lease(lease, message):
    if not isinstance(lease, PlanningFreezeLease):
        raise AuthorityError(message)
    if not all(_nonempty_text(value) for value in (lease.lease_id, lease.provider_epoch, lease.fencing_token)):
        raise AuthorityError(message)


def _freeze_lease_binding(lease, operation_id, request_sha256, dependencies_sha256, operation_sha):
    return (operation_id, request_sha256, dependencies_sha256, operation_sha)


def _validate_freeze_lease_binding(lease, expected):
    actual = (lease.operation_id, lease.request_sha256,
              lease.dependency_set_sha256, lease.final_operation_sha256)
    if actual != expected:
        raise AuthorityError("The host lease does not bind the exact freeze request and dependencies.")


def _validate_freeze_lease_actor(lease, principal_id, issuer):
    if (lease.principal_id, lease.issuer) != (principal_id, issuer):
        raise AuthorityError("The host lease does not bind the authenticated freeze actor.")


def _validate_freeze_lease_delegations(lease, expected_refs):
    if tuple(lease.delegation_refs) != expected_refs:
        raise AuthorityError("The host lease does not bind the exact freeze request and dependencies.")


def _validate_freeze_lease_lifetime(lease):
    if lease.lease_guarantee != "through_commit":
        raise AuthorityError("The host lease does not bind the exact freeze request and dependencies.")
    expiry_is_numeric = type(lease.expires_at) in {int, float}
    if not expiry_is_numeric:
        raise AuthorityError("The host lease does not bind the exact freeze request and dependencies.")
    expiry_is_expired = lease.expires_at <= time.time()
    if expiry_is_expired:
        raise AuthorityError("The host lease does not bind the exact freeze request and dependencies.")


def _validate_recovered_lease_guarantee(lease):
    if lease.lease_guarantee != "through_commit":
        raise AuthorityError("Recovered provider lease differs from the exact saved freeze operation.")


def _require_freeze_lease_current(provider, lease, prepared, admission, operation_id):
    checker = getattr(provider, "check_planning_freeze_lease", None)
    if not callable(checker) or checker(lease) is not True:
        raise AuthorityError("The planning-freeze source and operation lease is not current.")
    if ((admission.principal_id, admission.issuer) !=
            (prepared.authenticated_actor_id, prepared.authenticated_issuer)
            or admission.operation_id != operation_id):
        raise AuthorityError("Current operation admission differs from the prepared freeze actor.")


def _release_freeze_lease(provider, lease, status, event_sha256):
    release = getattr(provider, "release_planning_freeze_lease", None)
    if not callable(release):
        raise AuthorityError("The planning-freeze provider cannot release its held fence.")
    outcome = PlanningFreezeOutcome(
        status, lease.operation_id, lease.request_sha256, event_sha256,
    )
    release(lease, outcome)


def _operation_intent(event_type, payload, writes, receipt, dependencies):
    payload_sha = sha256_bytes(canonical_json(payload))
    dependency_values = [item.to_mapping() for item in dependencies]
    dep_sha = context_identity_sha256("freeze_dependencies", {
        "dependencies": dependency_values,
    })
    return {
        "event_type": event_type, "payload_sha256": payload_sha,
        "state_writes": [item.to_tuple() for item in writes],
        "operation_sha256": receipt["operation_sha256"],
        "dependency_set_sha256": dep_sha, "source_dependencies": dependency_values,
    }


def _artifact_ref_mapping(reference):
    return {"digest": reference.digest, "media_type": reference.media_type,
            "byte_length": reference.byte_length}


def _require_classification_payload(target, event_type, payload, expected):
    candidate = {"event_type": event_type, "payload": payload}
    if target.action == "classification_amendment" and not _classification_event_matches(candidate, expected):
        raise AuthorityError("Classification amendments must publish the exact record, target, policy, and report proof.")
    if target.action == "source_approval" and not _source_approval_event_matches(candidate, expected):
        raise AuthorityError("Source approvals must publish the exact source, raw artifact, scope, policy, and review proof.")


def _classification_proof(store, provider, transition, policy_sha256):
    from .contracts import ClassificationProof
    target = transition["target"]
    if not _matching_classification_target(target, policy_sha256):
        return None
    if target.get("action") == "source_approval":
        if not _source_operation_digest_matches(store, transition):
            return None
        raw = _target_raw_source_identity(target)
        if raw is None:
            return None
        try:
            from .contracts import ArtifactReference
            artifact = ArtifactReference(raw["raw_sha256"], raw["media_type"], raw["byte_length"])
            store.read_artifact_reference(artifact)
        except Exception:
            return None
    proof = _verified_classification_proof(store, provider, transition, policy_sha256, ClassificationProof)
    return proof


def _source_operation_digest_matches(store, transition):
    event = _classification_event(store, transition)
    if event is None or event.get("event_type") != "source_approved":
        return False
    intent = transition.get("operation_intent")
    if not _source_operation_intent_matches(intent, event):
        return False
    return _source_signed_operation_matches(transition, event)


def _source_operation_intent_matches(intent, event):
    if intent is None:
        return True
    expected = {
        "event_type": event["event_type"],
        "payload_sha256": sha256_bytes(canonical_json(event["payload"])),
        "state_writes": [], "source_dependencies": [],
        "dependency_set_sha256": context_identity_sha256("freeze_dependencies", {"dependencies": []}),
    }
    return _operation_intent_fields_match(intent, expected)


def _operation_intent_fields_match(intent, expected):
    for key, value in expected.items():
        if intent.get(key) != value:
            return False
    return True


def _source_signed_operation_matches(transition, event):
    digest = context_identity_sha256("authority_operation", {
        "target": transition["target"], "event_type": event["event_type"],
        "payload": event["payload"], "state_writes": [],
    })
    return transition["receipt"].get("operation_sha256") == digest


def _verified_classification_proof(store, provider, transition, policy_sha256, proof_type):
    if store.authority_receipt_revoked(transition["receipt_id"]):
        return None
    admission = _proof_read_admission(provider, transition)
    if store.authority_receipt_revoked(admission.receipt_id):
        return None
    if not _classification_grant_matches(store, transition, admission):
        return None
    return _classification_event_proof(store, transition, policy_sha256, proof_type)


def _classification_event_proof(store, transition, policy_sha256, proof_type):
    target = transition["target"]
    event = _classification_event(store, transition)
    if event is None or not _classification_event_matches(event, target):
        return None
    return _proof_from_event(proof_type, transition, event, policy_sha256)


def _matching_classification_target(target, policy_sha256):
    return target.get("action") in {"classification_amendment", "source_approval"} and target.get("policy_sha256") == policy_sha256


def _proof_read_admission(provider, transition):
    target = transition["target"]
    receipt = transition["receipt"]
    key = transition["idempotency_key"]
    prior = {
        "idempotency_key": key, "receipt_id": transition["receipt_id"],
        "principal_id": transition["principal_id"], "issuer": transition["issuer"],
        "request_digest": transition["request_digest"], "receipt": receipt,
        "target": target, "event_revision": transition["event_revision"],
        "event_sha256": transition["event_sha256"],
    }
    read_target = {**target, "operation_sha256": receipt.get("operation_sha256")}
    return _historical_read_admission(provider, read_target, key, prior)


def _classification_grant_matches(store, transition, admission):
    grant = store.authority_grant(transition["idempotency_key"])
    return grant is not None and (
        grant["receipt_id"], grant["principal_id"], grant["request_digest"]
    ) == (transition["receipt_id"], admission.principal_id, transition["request_digest"])


def _classification_event(store, transition):
    for event in store.events(transition["stream"]):
        if event["revision"] == transition["event_revision"] and event["event_sha256"] == transition["event_sha256"]:
            return event
    return None


def _proof_from_event(proof_type, transition, event, policy_sha256):
    target = transition["target"]
    reference = target.get("target_record_ref", {})
    action = target.get("action", "classification_amendment")
    raw_identity = None
    if action == "source_approval":
        raw_identity = _target_raw_source_identity(target)
    is_source_approval = action == "source_approval"
    approval_scope = "source:approve" if is_source_approval else None
    independent_review_ref = (
        target.get("independent_intent_review_ref") if is_source_approval else None
    )
    proof = proof_type(
        reference.get("id"), reference.get("revision"), reference.get("content_sha256"),
        target.get("classification_target_sha256"), policy_sha256, transition["receipt_id"],
        transition["stream"], event["event_sha256"], action,
        raw_identity.get("raw_sha256") if raw_identity else None,
        raw_identity.get("media_type") if raw_identity else None,
        raw_identity.get("byte_length") if raw_identity else None,
        approval_scope, independent_review_ref,
    )
    return proof if all((proof.record_id, proof.record_revision, proof.record_sha256)) else None


def _validated_state_writes(values):
    if not isinstance(values, tuple) or not all(isinstance(item, StateWrite) for item in values):
        raise AuthorityError("State writes must use immutable typed values.")
    keys = [(item.namespace, item.key) for item in values]
    if len(keys) != len(set(keys)):
        raise AuthorityError("A transition cannot write the same context key twice.")
    return values


def _transition_request_digest(receipt_id, principal_id, issuer, target, event_type, payload, writes):
    return context_identity_sha256("authority_transition_request", {
        "receipt_id": receipt_id, "principal_id": principal_id, "issuer": issuer,
        "delegation_id": target.delegation_id, "delegation_version": target.delegation_version,
        "target": target.to_claim(), "event_type": event_type,
        "payload": payload, "state_writes": [item.to_tuple() for item in writes],
    })


def authority_operation_sha256(target, event_type, payload, state_writes=()):
    """Identity of the complete event and canonical state-write intent."""
    if not isinstance(target, AuthorityTarget) or not _nonempty_text(event_type):
        raise AuthorityError("An operation identity needs a typed target and event type.")
    writes = _validated_state_writes(state_writes)
    return context_identity_sha256("authority_operation", {
        "target": target.to_claim(),
        "event_type": event_type, "payload": payload,
        "state_writes": [item.to_tuple() for item in writes],
    })


def _validate_authority_target(target, target_ref, review_ref, sources, scope):
    _validate_target_labels(target)
    _validate_target_digests(target)
    _validate_target_parent_and_scope(target, scope)
    _validate_target_references(target_ref, review_ref, sources, target.action)
    expected = classification_target_sha256_for(
        target_ref, sources, target.graph_binding_sha256, target.policy_sha256,
        target.prior_manifest_sha256, target.classification_context,
    )
    if target.classification_target_sha256 != expected:
        raise AuthorityError("The preparatory classification target does not match its exact preimage.")


def _validate_target_labels(target):
    if not all(_nonempty_text(value) for value in (target.action, target.workflow_stream, target.delegation_id)):
        raise AuthorityError("Authority action, workflow stream, and delegation ID must be non-empty.")
    if type(target.delegation_version) is not int or target.delegation_version < 1:
        raise AuthorityError("A positive current delegation version is required.")


def _validate_target_digests(target):
    identities = (target.classification_target_sha256, target.graph_binding_sha256, target.report_set_sha256, target.policy_sha256)
    if not all(_is_sha256(value) for value in identities):
        raise AuthorityError("The authority target needs full classification, graph, report, and policy digests.")
    if target.prior_manifest_sha256 is not None and not _is_sha256(target.prior_manifest_sha256):
        raise AuthorityError("A prior manifest identity must be a full SHA-256 digest or null.")


def _validate_target_parent_and_scope(target, scope):
    _validate_expected_parent_revision(target.expected_parent_revision)
    _validate_expected_state_head(target.expected_state_head_sha256)
    _validate_authority_scope(scope)
    if target.action == "source_approval" and "source:approve" not in scope:
        raise AuthorityError("Source approval requires the fixed source:approve scope.")


def _validate_expected_parent_revision(revision):
    if type(revision) is not int or revision < 0:
        raise AuthorityError("The expected parent revision must be non-negative.")


def _validate_expected_state_head(parent):
    if parent is not None and not _is_sha256(parent):
        raise AuthorityError("The expected state head must be a full SHA-256 digest or null.")


def _validate_authority_scope(scope):
    # Classification review is preparatory and non-circular. Its pinned parent
    # is distinct from the live state head checked again by the write admission.
    if not scope or not all(_nonempty_text(item) for item in scope) or len(scope) != len(set(scope)):
        raise AuthorityError("Authority scope must contain unique non-empty identifiers.")


def _validate_target_references(target_ref, review_ref, sources, action):
    if not isinstance(target_ref, RecordRef) or review_ref.kind != "review":
        raise AuthorityError("Authority targets require a pinned target and review record.")
    if (action == "classification_amendment" and not sources) or any(reference.kind != "source" for reference in sources):
        raise AuthorityError("Classification authority needs pinned source records.")
    if action == "source_approval" and target_ref.kind != "source":
        raise AuthorityError("Source approval targets must pin one source record.")
    source_keys = [(item.id, item.revision, item.content_sha256) for item in sources]
    if len(source_keys) != len(set(source_keys)):
        raise AuthorityError("Authority source references must be unique.")


def _require_receipt(receipt, expected, key):
    if not isinstance(receipt, Mapping):
        raise AuthorityError("An admitted host receipt is required.")
    if not _nonempty_text(key):
        raise AuthorityError("An idempotency key is required.")
    receipt_id = receipt.get("receipt_id")
    if not _nonempty_text(receipt_id):
        raise AuthorityError("The host receipt has no stable ID.")
    return receipt_id


def _profile_artifact_request(action, reference, budget, operation_id):
    if not isinstance(budget, ProfileArtifactBudgetV1):
        raise AuthorityError("Profile artifact access needs an explicit typed budget.")
    from .contracts import ArtifactReference

    if not isinstance(reference, ArtifactReference):
        raise AuthorityError("Profile artifact access needs an immutable artifact reference.")
    if reference.byte_length > budget.byte_ceiling:
        raise ValidationError("Profile artifact exceeds its admitted byte ceiling.")
    return ProfileArtifactAccessRequestV1(
        action, reference, budget.budget_id, budget.policy_sha256,
        budget.byte_ceiling, budget.profile_scope, "profile_artifact", operation_id,
    )


@contextmanager
def _profile_artifact_lease(provider, request):
    admit = getattr(provider, "admit_profile_artifact_access", None)
    if not callable(admit):
        raise AuthorityError("The host provider does not admit bounded profile artifact access.")
    try:
        manager = admit(request)
    except Exception as exc:
        raise AuthorityError("The host provider rejected bounded profile artifact access.") from exc
    enter = getattr(manager, "__enter__", None)
    leave = getattr(manager, "__exit__", None)
    if not callable(enter) or not callable(leave):
        raise AuthorityError("The host provider did not hold an artifact lease through the operation.")
    try:
        admission = enter()
    except Exception as exc:
        raise AuthorityError("The host provider could not hold the artifact lease.") from exc
    try:
        yield admission
    except BaseException as operation_error:
        try:
            leave(*sys.exc_info())
        except Exception as cleanup_error:
            operation_error.add_note("The host provider also failed to release the artifact lease.")
            raise operation_error from cleanup_error
        raise
    else:
        try:
            leave(None, None, None)
        except Exception as exc:
            raise AuthorityError("The host provider failed to release the artifact lease.") from exc


def _validate_profile_artifact_admission(admission, request):
    if not isinstance(admission, ProfileArtifactAdmissionV1) or admission.request != request:
        raise AuthorityError("The host admission does not bind the exact artifact request.")
    if not _nonempty_text(admission.lease_id) or admission.lease_guarantee != "through_operation":
        raise AuthorityError("The host admission does not hold the artifact lease through the operation.")
    if type(admission.expires_at) not in {int, float} or not math.isfinite(admission.expires_at):
        raise AuthorityError("The host artifact lease has an invalid expiry.")
    if admission.expires_at <= time.time():
        raise AuthorityError("The host artifact lease has expired.")


def _current_admission(provider, receipt, expected, permission, operation_id):
    try:
        verified = provider.verify_receipt(receipt)
        admission = provider.admit_current(
            receipt, expected, permission=permission, operation_id=operation_id,
        )
    except Exception as exc:
        raise AuthorityError("The current authority provider rejected this operation.") from exc
    if not isinstance(admission, CurrentAdmission):
        raise AuthorityError("The current authority provider returned no admitted context.")
    if not isinstance(verified, VerifiedPrincipal):
        raise AuthorityError("The receipt verifier returned no authenticated principal and issuer.")
    if (admission.principal_id, admission.issuer) != (verified.principal_id, verified.issuer):
        raise AuthorityError("Current delegation admission disagrees with the authenticated receipt identity.")
    _validate_admission_identity(admission, receipt, expected)
    _validate_admission_lease(admission, expected, permission, operation_id)
    return admission


def _historical_read_admission(provider, expected, operation_id, prior):
    try:
        admission = provider.admit_historical_read(
            expected, operation_id=operation_id, historical_result=prior,
        )
    except Exception as exc:
        raise AuthorityError("The current provider rejected this historical read.") from exc
    if not isinstance(admission, CurrentAdmission):
        raise AuthorityError("A historical read needs a current authenticated admission.")
    target = expected.to_claim() if isinstance(expected, AuthorityTarget) else expected
    _validate_historical_identity(admission, target, prior)
    _validate_historical_scope(admission, target)
    _validate_admission_lease(admission, target, "read", operation_id)
    return admission


def _validate_historical_identity(admission, target, prior):
    if (admission.principal_id, admission.issuer) != (prior["principal_id"], prior["issuer"]):
        raise AuthorityError("The historical reader differs from the original authenticated principal or issuer.")
    if admission.action != target["action"] or admission.policy_sha256 != target["policy_sha256"]:
        raise AuthorityError("The historical read admission has a different action or policy.")


def _validate_historical_scope(admission, target):
    if not set(target["scope"]) <= set(admission.scope):
        raise AuthorityError("The current read delegation does not cover the historical operation scope.")
    if admission.exact_target_sha256 != context_identity_sha256("authority_target", dict(target)):
        raise AuthorityError("The current read delegation does not bind the historical target.")
    if admission.expected_parent_revision != target["expected_parent_revision"] or admission.expected_state_head_sha256 != target["expected_state_head_sha256"]:
        raise AuthorityError("The historical read admission does not bind the original parent.")


def _validate_admission_identity(admission, receipt, expected):
    if admission.receipt_id != receipt.get("receipt_id") or admission.action != expected.get("action"):
        raise AuthorityError("The current admission belongs to another receipt or action.")
    _validate_admission_target_fields(admission, expected)
    _validate_admission_parent_fields(admission, expected)
    _validate_admission_delegation_fields(admission, expected)


def _validate_admission_target_fields(admission, expected):
    if admission.policy_sha256 != expected.get("policy_sha256") or tuple(admission.scope) != tuple(expected["scope"]):
        raise AuthorityError("The current admission does not bind the requested scope and policy.")
    if admission.exact_target_sha256 != context_identity_sha256("authority_target", dict(expected)):
        raise AuthorityError("The current admission does not bind the exact operation target.")


def _validate_admission_parent_fields(admission, expected):
    if admission.expected_parent_revision != expected["expected_parent_revision"]:
        raise AuthorityError("The current admission does not bind the expected parent revision.")
    if admission.expected_state_head_sha256 != expected["expected_state_head_sha256"]:
        raise AuthorityError("The current admission does not bind the expected parent head.")


def _validate_admission_delegation_fields(admission, expected):
    if admission.delegation_id != expected["delegation_id"] or admission.delegation_version != expected["delegation_version"]:
        raise AuthorityError("The current delegation identity does not match the exact target.")


def _validate_admission_lease(admission, expected, permission, operation_id):
    if admission.delegation_status != "active":
        raise AuthorityError("The current delegation is not active.")
    if permission not in {"read", "write"} or admission.permission != permission:
        raise AuthorityError("The current delegation does not grant the required permission.")
    expected_guarantees = {"through_commit"} if permission == "write" else {
        "through_operation", "through_commit",
    }
    if admission.operation_id != operation_id or admission.lease_guarantee not in expected_guarantees:
        raise AuthorityError("The provider lease does not cover this exact operation.")
    if type(admission.expires_at) not in {int, float} or admission.expires_at <= time.time():
        raise AuthorityError("The current authority lease has expired.")


def _valid_current_admission_shape(admission):
    return all((
        _admission_labels_valid(admission), _admission_scope_valid(admission.scope),
        _admission_versions_valid(admission), _admission_digests_valid(admission),
        _admission_lease_fields_valid(admission),
    ))


def _admission_labels_valid(admission):
    labels = (admission.principal_id, admission.issuer, admission.receipt_id, admission.delegation_id,
              admission.action, admission.permission, admission.operation_id, admission.lease_id)
    return all(_nonempty_text(item) for item in labels)


def _admission_scope_valid(scope):
    return isinstance(scope, (tuple, list)) and bool(scope) and all(_nonempty_text(item) for item in scope)


def _admission_versions_valid(admission):
    version = admission.delegation_version
    parent_revision = admission.expected_parent_revision
    return type(version) is int and version > 0 and type(parent_revision) is int and parent_revision >= 0


def _admission_digests_valid(admission):
    parent_sha = admission.expected_state_head_sha256
    return (
        _is_sha256(admission.policy_sha256) and _is_sha256(admission.exact_target_sha256)
        and (parent_sha is None or _is_sha256(parent_sha))
    )


def _admission_lease_fields_valid(admission):
    return (
        isinstance(admission.lease_guarantee, str)
        and isinstance(admission.delegation_status, str)
        and type(admission.expires_at) in {int, float}
    )


def _require_exact_claims(receipt, expected):
    if receipt.get("target") != dict(expected) or not _mirrored_claims_match(receipt, expected):
        raise AuthorityError("The receipt does not authorize the exact requested action, target, scope, and parent.")


def _mirrored_claims_match(receipt, expected):
    fields = (
        "action", "workflow_stream", "policy_sha256", "scope", "expected_parent_revision",
        "expected_state_head_sha256", "delegation_id", "delegation_version",
        "classification_target_sha256", "graph_binding_sha256", "report_set_sha256",
        "prior_manifest_sha256", "independent_intent_review_ref", "source_record_refs",
    )
    return all(receipt.get(field) == expected.get(field) for field in fields)


def _grant_binding(receipt_id, expected, admission):
    digest = context_identity_sha256("authority_grant", {
        "receipt_id": receipt_id, "principal_id": admission.principal_id,
        "issuer": admission.issuer, "delegation_id": admission.delegation_id,
        "delegation_version": admission.delegation_version, "expected": dict(expected),
    })
    return {
        "principal_id": admission.principal_id, "issuer": admission.issuer,
        "request_digest": digest,
    }


def _nonempty_text(value):
    return isinstance(value, str) and bool(value.strip())


def _is_sha256(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _classification_event_matches(event, target):
    if target.get("action") == "source_approval":
        return _source_approval_event_matches(event, target)
    if not _is_classification_payload(event):
        return False
    return _classification_claims_match(event["payload"], target)


def _source_approval_event_matches(event, target):
    if event.get("event_type") != "source_approved" or not isinstance(event.get("payload"), Mapping):
        return False
    payload = event["payload"]
    source_reference_matches = payload.get("source_ref") == target.get("target_record_ref")
    raw_source_matches = payload.get("raw_source_sha256") == _target_raw_source_sha(target)
    classification_context_matches = payload.get("classification_target_sha256") == target.get("classification_target_sha256")
    policy_matches = payload.get("policy_sha256") == target.get("policy_sha256")
    scope_matches = payload.get("scope") == "source:approve"
    review_reference_matches = payload.get("independent_review_ref") == target.get("independent_intent_review_ref")
    checks = (source_reference_matches, raw_source_matches, classification_context_matches,
              policy_matches, scope_matches, review_reference_matches)
    return all(checks)


def _target_raw_source_sha(target):
    identity = _target_raw_source_identity(target)
    return identity.get("raw_sha256") if identity else None


def _target_raw_source_identity(target):
    context = target.get("classification_context", {})
    record_ref = target.get("target_record_ref")
    return next((item for item in context.get("raw_source_artifacts", [])
                 if item.get("source_ref") == record_ref), None)


def _is_classification_payload(event):
    return event.get("event_type") == "classification_amended" and isinstance(event.get("payload"), Mapping)


def _classification_claims_match(payload, target):
    fields = (
        ("record_ref", "target_record_ref"), ("classification_target_sha256", "classification_target_sha256"),
        ("graph_binding_sha256", "graph_binding_sha256"), ("policy_sha256", "policy_sha256"),
        ("report_set_sha256", "report_set_sha256"), ("prior_manifest_sha256", "prior_manifest_sha256"),
        ("independent_intent_review_ref", "independent_intent_review_ref"),
    )
    return all(payload.get(left) == target.get(right) for left, right in fields)
