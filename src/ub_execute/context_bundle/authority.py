"""Durable exact-target authority checks at a composed host boundary."""

from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from .errors import AuthorityError
from .identity import sha256_json
from .storage import BundleEvent, BundleHead, BundleStore


class ReceiptVerifier(Protocol):
    def verify_receipt(self, receipt: Mapping[str, Any]) -> "VerifiedPrincipal": ...


@dataclass(frozen=True)
class VerifiedPrincipal:
    principal_id: str
    issuer: str


@dataclass(frozen=True)
class AuthorityGrant:
    receipt_id: str
    principal_id: str
    request_digest: str
    idempotency_key: str


@dataclass(frozen=True)
class AuthorityTarget:
    action: str
    target_record_ref: Mapping[str, Any]
    source_record_refs: tuple[Mapping[str, Any], ...]
    independent_intent_review_ref: Mapping[str, Any]
    classification_target_sha256: str
    prior_manifest_sha256: str | None
    policy_sha256: str
    scope: tuple[str, ...]
    expected_parent_revision: int
    expected_state_head_sha256: str | None
    delegation_id: str

    def to_claim(self):
        return {
            "action": self.action, "target_record_ref": dict(self.target_record_ref),
            "source_record_refs": [dict(item) for item in self.source_record_refs],
            "independent_intent_review_ref": dict(self.independent_intent_review_ref),
            "classification_target_sha256": self.classification_target_sha256,
            "prior_manifest_sha256": self.prior_manifest_sha256,
            "policy_sha256": self.policy_sha256, "scope": list(self.scope),
            "expected_parent_revision": self.expected_parent_revision,
            "expected_state_head_sha256": self.expected_state_head_sha256,
            "delegation_id": self.delegation_id,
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
        if not callable(getattr(host_verifier, "verify_receipt", None)) or not isinstance(store, BundleStore):
            raise AuthorityError("An admitted host verifier and durable authority ledger are required.")
        self._host_verifier = host_verifier
        self._store = store

    def revoke(self, receipt_id: str) -> None:
        if not _nonempty_text(receipt_id):
            raise AuthorityError("Provide a receipt ID to revoke.")
        self._store.revoke_authority_receipt(receipt_id)

    def verify(self, receipt: Mapping[str, Any] | None, expected: Mapping[str, Any], *, idempotency_key: str) -> AuthorityGrant:
        receipt_id = _require_receipt(receipt, expected, idempotency_key)
        if self._store.authority_receipt_revoked(receipt_id):
            raise AuthorityError("The host receipt is revoked.")
        principal = _verified_principal(self._host_verifier, receipt)
        _require_exact_claims(receipt, expected)
        request_digest = _request_digest(receipt_id, expected, principal)
        try:
            stored = self._store.resolve_authority_grant(
                idempotency_key, receipt_id, principal.principal_id, request_digest, issuer=principal.issuer,
            )
        except Exception as exc:
            raise AuthorityError("The authority grant was revoked or changed concurrently.") from exc
        return AuthorityGrant(stored["receipt_id"], stored["principal_id"], stored["request_digest"], idempotency_key)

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
        principal = _verified_principal(self._host_verifier, receipt)
        request_digest = sha256_json({
            "receipt_id": receipt_id, "principal_id": principal.principal_id,
            "issuer": principal.issuer, "target": expected, "event_type": event_type,
            "payload": payload, "state_writes": state_writes,
        })
        stream = "authority:" + target.action
        def fresh_admission():
            current = _verified_principal(self._host_verifier, receipt)
            return current.principal_id, current.issuer
        try:
            outcome = self._store.resolve_authority_transition(
                idempotency_key=idempotency_key, receipt_id=receipt_id,
                principal_id=principal.principal_id, issuer=principal.issuer,
                request_digest=request_digest, stream=stream,
                expected_revision=target.expected_parent_revision,
                expected_head_sha256=target.expected_state_head_sha256,
                event_type=event_type, payload=payload, fresh_admission=fresh_admission,
                state_writes=state_writes,
            )
        except Exception as exc:
            raise AuthorityError("The current authority or state parent rejected this transition.") from exc
        event = BundleEvent(**outcome["event"])
        head = BundleHead(stream, event.revision, event.event_sha256, event.parent_sha256)
        grant = AuthorityGrant(receipt_id, principal.principal_id, request_digest, idempotency_key)
        return AuthorityTransitionResult(event, head, grant, outcome["replayed"])


def _require_transition_target(target, event_type, state_writes):
    claim = target.to_claim()
    if not _nonempty_text(target.action) or not _nonempty_text(event_type):
        raise AuthorityError("The authority action and event type must be non-empty.")
    if type(target.expected_parent_revision) is not int or target.expected_parent_revision < 0:
        raise AuthorityError("The expected parent revision is invalid.")
    if target.expected_state_head_sha256 is not None and not _is_sha256(target.expected_state_head_sha256):
        raise AuthorityError("The expected state head must be a full SHA-256 digest or null.")
    for field in ("classification_target_sha256", "policy_sha256"):
        if not _is_sha256(claim[field]):
            raise AuthorityError("The authority target has an invalid policy or classification identity.")
    if target.prior_manifest_sha256 is not None and not _is_sha256(target.prior_manifest_sha256):
        raise AuthorityError("The prior manifest identity is invalid.")
    if not isinstance(target.scope, tuple) or not target.scope or not all(_nonempty_text(item) for item in target.scope):
        raise AuthorityError("The expected authority scope is invalid.")
    if not _nonempty_text(target.delegation_id) or not isinstance(target.target_record_ref, Mapping):
        raise AuthorityError("The exact authority target is incomplete.")
    _require_pinned_ref(target.target_record_ref)
    _require_pinned_ref(target.independent_intent_review_ref)
    for ref in target.source_record_refs:
        _require_pinned_ref(ref)
    if not isinstance(state_writes, tuple):
        raise AuthorityError("State writes must use an immutable sequence.")


def _require_pinned_ref(reference):
    if not isinstance(reference, Mapping):
        raise AuthorityError("Authority record references must be pinned objects.")
    if not _nonempty_text(reference.get("id")) or type(reference.get("revision")) is not int or reference["revision"] < 1:
        raise AuthorityError("Authority record references must bind ID and revision.")
    digest = reference.get("content_sha256", reference.get("digest"))
    if not _is_sha256(digest):
        raise AuthorityError("Authority record references must bind a full content SHA-256.")


def _require_receipt(receipt, expected, key):
    if not isinstance(receipt, Mapping):
        raise AuthorityError("An admitted host receipt is required.")
    if not _nonempty_text(key):
        raise AuthorityError("A complete operation target and idempotency key are required.")
    if "target" in expected:
        _require_expected_contract(expected)
    elif not {"target_record_ref", "independent_intent_review_ref", "classification_target_sha256", "policy_sha256", "scope", "expected_parent_revision", "expected_state_head_sha256", "delegation_id"} <= set(expected):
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


def _require_exact_claims(receipt, expected):
    if "target_record_ref" in expected:
        if receipt.get("target") != dict(expected):
            raise AuthorityError("The receipt does not bind the complete exact authority target.")
        mirrored = (
            "action", "policy_sha256", "scope", "expected_parent_revision",
            "expected_state_head_sha256", "delegation_id", "classification_target_sha256",
            "prior_manifest_sha256", "independent_intent_review_ref", "source_record_refs",
        )
        if any(receipt.get(key) != expected.get(key) for key in mirrored):
            raise AuthorityError("The receipt does not authorize the exact requested action, target, scope, and parent.")
        return
    if {key: receipt.get(key) for key in expected} != dict(expected):
        raise AuthorityError("The receipt does not authorize the exact requested action, target, scope, and parent.")


def _request_digest(receipt_id, expected, principal):
    return sha256_json({"receipt_id": receipt_id, "principal_id": principal.principal_id, "issuer": principal.issuer, "expected": dict(expected)})


def _valid_scope(scope):
    return isinstance(scope, (list, tuple)) and bool(scope) and all(_nonempty_text(item) for item in scope)


def _nonempty_text(value):
    return isinstance(value, str) and bool(value.strip())


def _is_sha256(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)
