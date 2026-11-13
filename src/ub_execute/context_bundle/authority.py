"""Durable exact-target authority checks at a composed host boundary."""

from dataclasses import dataclass
import time
from typing import Any, Mapping, Protocol

from .errors import AuthorityError
from .identity import RecordRef, classification_target_sha256_for, freeze_json, sha256_json
from .storage import BundleEvent, BundleHead, BundleStore


class ReceiptVerifier(Protocol):
    def admit_current(self, receipt: Mapping[str, Any], expected: Mapping[str, Any], *, permission: str, operation_id: str) -> "CurrentAdmission": ...


@dataclass(frozen=True)
class VerifiedPrincipal:
    principal_id: str
    issuer: str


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
        object.__setattr__(self, "scope", tuple(self.scope))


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
    target_record_ref: Mapping[str, Any]
    source_record_refs: tuple[Mapping[str, Any], ...]
    independent_intent_review_ref: Mapping[str, Any]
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

    def __post_init__(self):
        for name in ("target_record_ref", "independent_intent_review_ref"):
            object.__setattr__(self, name, freeze_json(getattr(self, name)))
        object.__setattr__(self, "source_record_refs", tuple(freeze_json(item) for item in self.source_record_refs))
        object.__setattr__(self, "scope", tuple(self.scope))

    def to_claim(self):
        return {
            "action": self.action, "workflow_stream": self.workflow_stream,
            "target_record_ref": _plain(self.target_record_ref),
            "source_record_refs": [_plain(item) for item in self.source_record_refs],
            "independent_intent_review_ref": _plain(self.independent_intent_review_ref),
            "classification_target_sha256": self.classification_target_sha256,
            "graph_binding_sha256": self.graph_binding_sha256,
            "prior_manifest_sha256": self.prior_manifest_sha256,
            "report_set_sha256": self.report_set_sha256,
            "policy_sha256": self.policy_sha256, "scope": list(self.scope),
            "expected_parent_revision": self.expected_parent_revision,
            "expected_state_head_sha256": self.expected_state_head_sha256,
            "delegation_id": self.delegation_id, "delegation_version": self.delegation_version,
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
        if not callable(getattr(host_verifier, "admit_current", None)) or not isinstance(store, BundleStore):
            raise AuthorityError("A composed current-admission provider and durable authority ledger are required.")
        self._host_verifier = host_verifier
        self._store = store

    def revoke(self, receipt_id: str) -> None:
        if not _nonempty_text(receipt_id):
            raise AuthorityError("Provide a receipt ID to revoke.")
        self._store.revoke_authority_receipt(receipt_id)

    def load_verified_authority_index(self, *, policy_sha256: str):
        """Reload and recheck persisted classification receipts for one policy snapshot."""
        from .contracts import ClassificationProof, VerifiedAuthorityIndex

        if not _is_sha256(policy_sha256):
            raise AuthorityError("A full current policy digest is required.")
        proofs = {}
        evidence = []
        for transition in self._store.authority_transitions():
            target = transition["target"]
            if target.get("action") != "classification_amendment" or target.get("policy_sha256") != policy_sha256:
                continue
            receipt_id = transition["receipt_id"]
            if self._store.authority_receipt_revoked(receipt_id):
                continue
            receipt = transition["receipt"]
            key = transition["idempotency_key"]
            admission = _current_admission(self._host_verifier, receipt, target, "read", key)
            grant = self._store.authority_grant(key)
            if grant is None or (grant["receipt_id"], grant["principal_id"], grant["request_digest"]) != (
                receipt_id, admission.principal_id, transition["request_digest"],
            ):
                continue
            events = self._store.events(transition["stream"])
            event = next((item for item in events if item["revision"] == transition["event_revision"]), None)
            if event is None or event["event_sha256"] != transition["event_sha256"] or not _classification_event_matches(event, target):
                continue
            reference = target.get("target_record_ref", {})
            proof = ClassificationProof(
                reference.get("id"), reference.get("revision"), reference.get("content_sha256"),
                target.get("classification_target_sha256"), policy_sha256, receipt_id,
                transition["stream"], event["event_sha256"],
            )
            if not all((proof.record_id, proof.record_revision, proof.record_sha256)):
                continue
            proofs[proof.record_id] = proof
            evidence.append({
                "record_id": proof.record_id, "record_revision": proof.record_revision,
                "record_sha256": proof.record_sha256,
                "classification_target_sha256": proof.classification_target_sha256,
                "policy_sha256": proof.policy_sha256, "receipt_id": proof.receipt_id,
                "workflow_stream": proof.workflow_stream, "event_sha256": proof.event_sha256,
            })
        snapshot = sha256_json({"authority_index_version": "verified-authority-index-v1", "policy_sha256": policy_sha256, "proofs": sorted(evidence, key=lambda item: item["record_id"])})
        return VerifiedAuthorityIndex(proofs, policy_sha256, snapshot)

    def verify(self, receipt: Mapping[str, Any] | None, expected: Mapping[str, Any], *, idempotency_key: str) -> AuthorityGrant:
        receipt_id = _require_receipt(receipt, expected, idempotency_key)
        if self._store.authority_receipt_revoked(receipt_id):
            raise AuthorityError("The host receipt is revoked.")
        _require_exact_claims(receipt, expected)
        def current_admission(permission):
            admission = _current_admission(self._host_verifier, receipt, expected, permission, idempotency_key)
            return _grant_binding(receipt_id, expected, admission)
        try:
            stored = self._store.resolve_authority_grant(
                idempotency_key, receipt_id, fresh_admission=current_admission,
            )
        except Exception as exc:
            raise AuthorityError("The authority grant was revoked or changed concurrently.") from exc
        return AuthorityGrant(stored["receipt_id"], stored["principal_id"], stored["request_digest"], idempotency_key, stored["permission"], stored["replayed"])

    def commit_transition(
        self, receipt: Mapping[str, Any], target: AuthorityTarget, *, idempotency_key: str,
        event_type: str, payload: Any, state_writes: tuple[tuple[str, str, Any], ...] = (),
    ) -> AuthorityTransitionResult:
        """Recheck host admission in the local transaction, then append one CAS event."""
        if not isinstance(target, AuthorityTarget):
            raise AuthorityError("A typed exact authority target is required.")
        expected = target.to_claim()
        if isinstance(receipt, Mapping) and "principal_id" in receipt:
            raise AuthorityError("Principal identity must come from the admitted host verifier.")
        receipt_id = _require_receipt(receipt, expected, idempotency_key)
        _require_transition_target(target, event_type, state_writes)
        _require_exact_claims(receipt, expected)
        if target.action == "classification_amendment" and not _classification_event_matches(
            {"event_type": event_type, "payload": payload}, expected,
        ):
            raise AuthorityError("Classification amendments must publish the exact record, target, policy, and report proof.")
        stream = target.workflow_stream
        def fresh_admission(permission):
            current = _current_admission(self._host_verifier, receipt, expected, permission, idempotency_key)
            request_digest = sha256_json({
                "receipt_id": receipt_id, "principal_id": current.principal_id,
                "issuer": current.issuer, "delegation_id": current.delegation_id,
                "delegation_version": current.delegation_version,
                "target": expected, "event_type": event_type,
                "payload": payload, "state_writes": state_writes,
            })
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
                event_type=event_type, payload=payload, fresh_admission=fresh_admission,
                receipt_payload=_plain(freeze_json(receipt)), target_payload=expected,
                state_writes=state_writes,
            )
        except Exception as exc:
            raise AuthorityError("The current authority or state parent rejected this transition.") from exc
        event = BundleEvent(**outcome["event"])
        head = BundleHead(stream, event.revision, event.event_sha256, event.parent_sha256)
        admission = outcome["admission"]
        grant = AuthorityGrant(receipt_id, admission["principal_id"], admission["request_digest"], idempotency_key,
                               "read" if outcome["replayed"] else "write", outcome["replayed"])
        return AuthorityTransitionResult(event, head, grant, outcome["replayed"])


def _require_transition_target(target, event_type, state_writes):
    claim = target.to_claim()
    if not _nonempty_text(target.action) or not _nonempty_text(target.workflow_stream) or not _nonempty_text(event_type):
        raise AuthorityError("The authority action, workflow stream, and event type must be non-empty.")
    if type(target.expected_parent_revision) is not int or target.expected_parent_revision < 0:
        raise AuthorityError("The expected parent revision is invalid.")
    if target.expected_state_head_sha256 is not None and not _is_sha256(target.expected_state_head_sha256):
        raise AuthorityError("The expected state head must be a full SHA-256 digest or null.")
    for field in ("classification_target_sha256", "graph_binding_sha256", "report_set_sha256", "policy_sha256"):
        if not _is_sha256(claim[field]):
            raise AuthorityError("The authority target has an invalid policy or classification identity.")
    if target.prior_manifest_sha256 is not None and not _is_sha256(target.prior_manifest_sha256):
        raise AuthorityError("The prior manifest identity is invalid.")
    if not isinstance(target.scope, tuple) or not target.scope or not all(_nonempty_text(item) for item in target.scope):
        raise AuthorityError("The expected authority scope is invalid.")
    if not _nonempty_text(target.delegation_id) or not isinstance(target.target_record_ref, Mapping):
        raise AuthorityError("The exact authority target is incomplete.")
    if type(target.delegation_version) is not int or target.delegation_version < 1:
        raise AuthorityError("The current delegation version is required.")
    _require_pinned_ref(target.target_record_ref)
    _require_pinned_ref(target.independent_intent_review_ref)
    for ref in target.source_record_refs:
        _require_pinned_ref(ref)
    expected_classification = classification_target_sha256_for(
        target.target_record_ref, target.source_record_refs, target.graph_binding_sha256,
        target.policy_sha256, target.prior_manifest_sha256,
    )
    if target.classification_target_sha256 != expected_classification:
        raise AuthorityError("The preparatory classification target does not match its exact preimage.")
    if not isinstance(state_writes, tuple):
        raise AuthorityError("State writes must use an immutable sequence.")


def _require_pinned_ref(reference):
    if not isinstance(reference, Mapping):
        raise AuthorityError("Authority record references must be pinned objects.")
    required = {"id", "revision", "kind", "schema_version", "content_sha256"}
    if set(reference) != required:
        raise AuthorityError("Authority references must bind ID, revision, kind, schema, and content SHA.")
    try:
        RecordRef(**dict(reference))
    except Exception as exc:
        raise AuthorityError("Authority references must bind a valid exact record identity.") from exc


def _require_receipt(receipt, expected, key):
    if not isinstance(receipt, Mapping):
        raise AuthorityError("An admitted host receipt is required.")
    if not _nonempty_text(key):
        raise AuthorityError("A complete operation target and idempotency key are required.")
    if "target" in expected:
        _require_expected_contract(expected)
    elif not {"workflow_stream", "target_record_ref", "independent_intent_review_ref", "classification_target_sha256", "graph_binding_sha256", "report_set_sha256", "policy_sha256", "scope", "expected_parent_revision", "expected_state_head_sha256", "delegation_id", "delegation_version"} <= set(expected):
        raise AuthorityError("The expected authority target is incomplete.")
    receipt_id = receipt.get("receipt_id")
    if not _nonempty_text(receipt_id):
        raise AuthorityError("The host receipt has no stable ID.")
    return receipt_id


def _require_expected_contract(expected):
    if not isinstance(expected, Mapping):
        raise AuthorityError("The expected authority target must be an object.")
    required = {"action", "target", "policy_sha256", "scope", "expected_parent_revision"}
    if not required <= set(expected):
        raise AuthorityError("The expected authority target is incomplete.")
    if not _nonempty_text(expected.get("action")):
        raise AuthorityError("The expected authority action is invalid.")
    if not _is_sha256(expected.get("policy_sha256")):
        raise AuthorityError("The expected policy identity must be a full SHA-256 digest.")
    target = expected.get("target")
    if not isinstance(target, Mapping) or not all(_is_sha256(target.get(key)) for key in ("content_sha256", "report_set_sha256")):
        raise AuthorityError("The expected content and report identities must be full SHA-256 digests.")
    if not _valid_scope(expected.get("scope")):
        raise AuthorityError("The expected authority scope is invalid.")
    if type(expected.get("expected_parent_revision")) is not int or expected["expected_parent_revision"] < 0:
        raise AuthorityError("The expected parent revision is invalid.")


def _verified_principal(host_verifier, receipt):
    try:
        principal = host_verifier.verify_receipt(receipt)
    except Exception as exc:
        raise AuthorityError("The host receipt verifier rejected the receipt.") from exc
    if not isinstance(principal, VerifiedPrincipal) or not _nonempty_text(principal.principal_id) or not _nonempty_text(principal.issuer):
        raise AuthorityError("The host verifier did not establish a principal.")
    return principal


def _current_admission(provider, receipt, expected, permission, operation_id):
    try:
        admission = provider.admit_current(
            receipt, expected, permission=permission, operation_id=operation_id,
        )
    except Exception as exc:
        raise AuthorityError("The current authority provider rejected this operation.") from exc
    if not isinstance(admission, CurrentAdmission):
        raise AuthorityError("The current authority provider returned no admitted context.")
    fields = (
        admission.principal_id, admission.issuer, admission.receipt_id,
        admission.delegation_id, admission.delegation_status, admission.action, admission.permission,
        admission.operation_id, admission.lease_id,
    )
    if not all(_nonempty_text(item) for item in fields):
        raise AuthorityError("The current authority admission is incomplete.")
    if admission.receipt_id != receipt.get("receipt_id"):
        raise AuthorityError("The current admission is for another receipt.")
    if type(admission.delegation_version) is not int or admission.delegation_version < 1:
        raise AuthorityError("The current delegation version is invalid.")
    if admission.delegation_status != "active":
        raise AuthorityError("The current delegation is not active.")
    if admission.action != expected.get("action") or admission.policy_sha256 != expected.get("policy_sha256"):
        raise AuthorityError("The current admission does not bind the requested action and policy.")
    if tuple(admission.scope) != tuple(expected.get("scope", ())):
        raise AuthorityError("The current admission does not bind the requested scope.")
    if admission.exact_target_sha256 != sha256_json(dict(expected)):
        raise AuthorityError("The current admission does not bind the exact operation target.")
    if admission.expected_parent_revision != expected.get("expected_parent_revision"):
        raise AuthorityError("The current admission does not bind the expected parent revision.")
    if admission.expected_state_head_sha256 != expected.get("expected_state_head_sha256"):
        raise AuthorityError("The current admission does not bind the expected parent head.")
    if "delegation_id" in expected and admission.delegation_id != expected["delegation_id"]:
        raise AuthorityError("The current delegation ID does not match the exact target.")
    if "delegation_version" in expected and admission.delegation_version != expected["delegation_version"]:
        raise AuthorityError("The current delegation version does not match the exact target.")
    if permission not in {"read", "write"} or admission.permission != permission:
        raise AuthorityError("The current delegation does not grant the required permission.")
    if admission.operation_id != operation_id or admission.lease_guarantee != "through_commit":
        raise AuthorityError("The provider lease does not cover this exact operation through commit.")
    if type(admission.expires_at) not in {int, float} or admission.expires_at <= time.time():
        raise AuthorityError("The current authority lease has expired.")
    if not _is_sha256(admission.exact_target_sha256):
        raise AuthorityError("The exact admission target identity is malformed.")
    return admission


def _require_exact_claims(receipt, expected):
    if "target_record_ref" in expected:
        if receipt.get("target") != dict(expected):
            raise AuthorityError("The receipt does not bind the complete exact authority target.")
        mirrored = (
            "action", "workflow_stream", "policy_sha256", "scope", "expected_parent_revision",
            "expected_state_head_sha256", "delegation_id", "delegation_version", "classification_target_sha256", "graph_binding_sha256",
            "report_set_sha256", "prior_manifest_sha256", "independent_intent_review_ref", "source_record_refs",
        )
        if any(receipt.get(key) != expected.get(key) for key in mirrored):
            raise AuthorityError("The receipt does not authorize the exact requested action, target, scope, and parent.")
        return
    if {key: receipt.get(key) for key in expected} != dict(expected):
        raise AuthorityError("The receipt does not authorize the exact requested action, target, scope, and parent.")


def _grant_binding(receipt_id, expected, admission):
    digest = sha256_json({
        "receipt_id": receipt_id, "principal_id": admission.principal_id,
        "issuer": admission.issuer, "delegation_id": admission.delegation_id,
        "delegation_version": admission.delegation_version, "expected": dict(expected),
    })
    return {
        "principal_id": admission.principal_id, "issuer": admission.issuer,
        "request_digest": digest,
    }


def _valid_scope(scope):
    return isinstance(scope, (list, tuple)) and bool(scope) and all(_nonempty_text(item) for item in scope)


def _nonempty_text(value):
    return isinstance(value, str) and bool(value.strip())


def _is_sha256(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _plain(value):
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    return value


def _classification_event_matches(event, target):
    if event.get("event_type") != "classification_amended" or not isinstance(event.get("payload"), Mapping):
        return False
    payload = event["payload"]
    return (
        payload.get("record_ref") == target.get("target_record_ref")
        and payload.get("classification_target_sha256") == target.get("classification_target_sha256")
        and payload.get("graph_binding_sha256") == target.get("graph_binding_sha256")
        and payload.get("policy_sha256") == target.get("policy_sha256")
        and payload.get("report_set_sha256") == target.get("report_set_sha256")
        and payload.get("prior_manifest_sha256") == target.get("prior_manifest_sha256")
        and payload.get("independent_intent_review_ref") == target.get("independent_intent_review_ref")
    )
