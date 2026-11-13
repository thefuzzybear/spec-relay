"""Durable exact-target authority checks at a composed host boundary."""

from dataclasses import dataclass
import time
from typing import TYPE_CHECKING, Any, Mapping, Protocol, Sequence

from .errors import AuthorityError
from .identity import (
    ClassificationContext, RecordRef, classification_target_sha256_for,
    context_identity_sha256, freeze_json, json_value,
)
from .storage import BundleEvent, BundleHead, BundleStore

if TYPE_CHECKING:
    from .contracts import ArtifactReference


class ReceiptVerifier(Protocol):
    def verify_receipt(self, receipt: Mapping[str, Any]) -> "VerifiedPrincipal": ...
    def admit_current(self, receipt: Mapping[str, Any], expected: Mapping[str, Any], *, permission: str, operation_id: str) -> "CurrentAdmission": ...
    def admit_historical_read(self, expected: Mapping[str, Any], *, operation_id: str, historical_result: Mapping[str, Any]) -> "CurrentAdmission": ...


@dataclass(frozen=True)
class VerifiedPrincipal:
    """Identity returned by the trusted verifier after receipt authentication."""

    principal_id: str
    issuer: str

    def __post_init__(self):
        if not _nonempty_text(self.principal_id) or not _nonempty_text(self.issuer):
            raise AuthorityError("The authenticated receipt identity is incomplete.")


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
        return {
            "action": self.action, "workflow_stream": self.workflow_stream,
            "target_record_ref": self.target_record_ref.to_mapping(),
            "source_record_refs": [item.to_mapping() for item in self.source_record_refs],
            "independent_intent_review_ref": self.independent_intent_review_ref.to_mapping(),
            "classification_target_sha256": self.classification_target_sha256,
            "graph_binding_sha256": self.graph_binding_sha256,
            "prior_manifest_sha256": self.prior_manifest_sha256,
            "report_set_sha256": self.report_set_sha256,
            "policy_sha256": self.policy_sha256, "scope": list(self.scope),
            "expected_parent_revision": self.expected_parent_revision,
            "expected_state_head_sha256": self.expected_state_head_sha256,
            "delegation_id": self.delegation_id, "delegation_version": self.delegation_version,
            "classification_context": self.classification_context.to_mapping(),
        }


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
    ) -> AuthorityTransitionResult:
        """Recheck host admission in the local transaction, then append one CAS event."""
        expected, frozen_receipt, frozen_payload, receipt_id, writes, admission_target = _transition_intent(
            receipt, target, idempotency_key, event_type, payload, state_writes,
        )
        stream = target.workflow_stream
        def fresh_admission(permission, prior=None):
            if prior is not None:
                current = _historical_read_admission(
                    self._host_verifier, admission_target, idempotency_key, prior,
                )
                request_digest = _transition_request_digest(
                    prior["receipt_id"], current.principal_id, current.issuer,
                    target, event_type, frozen_payload, writes,
                )
                return {
                    "principal_id": current.principal_id, "issuer": current.issuer,
                    "delegation_id": current.delegation_id,
                    "delegation_version": current.delegation_version,
                    "request_digest": request_digest,
                    "read_receipt_id": current.receipt_id,
                }
            current = _current_admission(self._host_verifier, frozen_receipt, admission_target, permission, idempotency_key)
            request_digest = _transition_request_digest(
                receipt_id, current.principal_id, current.issuer,
                target, event_type, frozen_payload, writes,
            )
            return {
                "principal_id": current.principal_id, "issuer": current.issuer,
                "delegation_id": current.delegation_id, "delegation_version": current.delegation_version,
                "request_digest": request_digest,
            }
        try:
            outcome = self._store.resolve_authority_transition(
                idempotency_key=idempotency_key, receipt_id=receipt_id, stream=stream,
                expected_revision=target.expected_parent_revision,
                expected_head_sha256=target.expected_state_head_sha256,
                event_type=event_type, payload=frozen_payload, fresh_admission=fresh_admission,
                receipt_payload=json_value(frozen_receipt), target_payload=json_value(expected),
                state_writes=tuple(item.to_tuple() for item in writes),
            )
        except Exception as exc:
            raise AuthorityError("The current authority or state parent rejected this transition.") from exc
        event = BundleEvent(**outcome["event"])
        head = BundleHead(stream, event.revision, event.event_sha256, event.parent_sha256)
        admission = outcome["admission"]
        grant = AuthorityGrant(receipt_id, admission["principal_id"], admission["request_digest"], idempotency_key,
                               "read" if outcome["replayed"] else "write", outcome["replayed"])
        return AuthorityTransitionResult(event, head, grant, outcome["replayed"])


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
    _require_exact_claims(frozen_receipt, expected)
    intent_sha = authority_operation_sha256(target, event_type, frozen_payload, writes)
    if frozen_receipt.get("operation_sha256") != intent_sha:
        raise AuthorityError("The authenticated receipt does not bind this exact event and state-write intent.")
    _require_classification_payload(target, event_type, frozen_payload, expected)
    return expected, frozen_receipt, frozen_payload, receipt_id, writes, {**expected, "operation_sha256": intent_sha}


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
    proof = proof_type(
        reference.get("id"), reference.get("revision"), reference.get("content_sha256"),
        target.get("classification_target_sha256"), policy_sha256, transition["receipt_id"],
        transition["stream"], event["event_sha256"], action,
        raw_identity.get("raw_sha256") if raw_identity else None,
        raw_identity.get("media_type") if raw_identity else None,
        raw_identity.get("byte_length") if raw_identity else None,
        "source:approve" if action == "source_approval" else None,
        target.get("independent_intent_review_ref") if action == "source_approval" else None,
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
    if type(target.expected_parent_revision) is not int or target.expected_parent_revision < 0:
        raise AuthorityError("The expected parent revision must be non-negative.")
    parent = target.expected_state_head_sha256
    if parent is not None and not _is_sha256(parent):
        raise AuthorityError("The expected state head must be a full SHA-256 digest or null.")
    # Classification review is preparatory and non-circular. Its pinned parent
    # is distinct from the live state head checked again by the write admission.
    if not scope or not all(_nonempty_text(item) for item in scope) or len(scope) != len(set(scope)):
        raise AuthorityError("Authority scope must contain unique non-empty identifiers.")
    if target.action == "source_approval" and "source:approve" not in scope:
        raise AuthorityError("Source approval requires the fixed source:approve scope.")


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
    if admission.operation_id != operation_id or admission.lease_guarantee != "through_commit":
        raise AuthorityError("The provider lease does not cover this exact operation through commit.")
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
    checks = (
        payload.get("source_ref") == target.get("target_record_ref"),
        payload.get("raw_source_sha256") == _target_raw_source_sha(target),
        payload.get("classification_target_sha256") == target.get("classification_target_sha256"),
        payload.get("policy_sha256") == target.get("policy_sha256"),
        payload.get("scope") == "source:approve",
        payload.get("independent_review_ref") == target.get("independent_intent_review_ref"),
    )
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
