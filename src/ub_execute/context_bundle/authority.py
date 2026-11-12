"""Exact-target authority receipt checks at an admitted host boundary.

The host verifier must come from trusted server composition. It must not come
from an MCP argument or caller-writable record. This module has no receipt
issuance or generic operator self-grant operation.
"""

from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from .errors import AuthorityError
from .identity import sha256_json
from .storage import BundleStore


class ReceiptVerifier(Protocol):
    """Host adapter that validates a host-issued receipt and returns its principal."""

    def verify_receipt(self, receipt: Mapping[str, Any]) -> "VerifiedPrincipal": ...


@dataclass(frozen=True)
class VerifiedPrincipal:
    """Principal established by the configured host receipt verifier."""

    principal_id: str
    issuer: str


@dataclass(frozen=True)
class AuthorityGrant:
    receipt_id: str
    principal_id: str
    request_digest: str
    idempotency_key: str


class AuthorityVerifier:
    """Verify exact operation scope and retain local revocation/idempotency state."""

    def __init__(self, host_verifier: ReceiptVerifier, store: BundleStore):
        if not callable(getattr(host_verifier, "verify_receipt", None)):
            raise AuthorityError("An admitted host receipt verifier is required.")
        if not isinstance(store, BundleStore):
            raise AuthorityError("A durable BundleStore authority ledger is required.")
        self._host_verifier = host_verifier
        self._store = store

    def revoke(self, receipt_id: str) -> None:
        if not isinstance(receipt_id, str) or not receipt_id:
            raise AuthorityError("Provide a receipt ID to revoke.")
        self._store.revoke_authority_receipt(receipt_id)

    def verify(
        self, receipt: Mapping[str, Any] | None, expected: Mapping[str, Any],
        *, idempotency_key: str,
    ) -> AuthorityGrant:
        receipt_id = _require_receipt(receipt, expected, idempotency_key)
        if self._store.authority_receipt_revoked(receipt_id):
            raise AuthorityError("The host receipt is revoked.")
        principal = _verified_principal(self._host_verifier, receipt)
        _require_exact_claims(receipt, expected)
        request_digest = _request_digest(receipt_id, expected, principal)
        stored = _resolve_grant(self._store, idempotency_key, receipt_id, principal, request_digest)
        return AuthorityGrant(stored["receipt_id"], stored["principal_id"], stored["request_digest"], idempotency_key)


def _require_receipt(receipt, expected, idempotency_key):
    if not isinstance(receipt, Mapping):
        raise AuthorityError("An admitted host receipt is required.")
    if not isinstance(idempotency_key, str) or not idempotency_key:
        raise AuthorityError("A complete operation target and idempotency key are required.")
    _require_expected_contract(expected)
    receipt_id = receipt.get("receipt_id")
    if not isinstance(receipt_id, str) or not receipt_id:
        raise AuthorityError("The host receipt has no stable ID.")
    return receipt_id


def _require_expected_contract(expected):
    if not isinstance(expected, Mapping):
        raise AuthorityError("The expected authority target must be an object.")
    required = {"action", "target", "policy_sha256", "scope", "expected_parent_revision"}
    if not required <= set(expected):
        raise AuthorityError("The expected authority target is incomplete.")
    _validate_action_and_policy(expected)
    _validate_content_target(expected["target"])
    _validate_scope_and_parent(expected)


def _validate_action_and_policy(expected):
    action = expected.get("action")
    policy_sha = expected.get("policy_sha256")
    if not isinstance(action, str) or not action.strip():
        raise AuthorityError("The expected authority action is invalid.")
    if not _is_sha256(policy_sha):
        raise AuthorityError("The expected policy identity must be a full SHA-256 digest.")


def _validate_content_target(target):
    if not isinstance(target, Mapping):
        raise AuthorityError("The expected content target must be an object.")
    required = ("content_sha256", "report_set_sha256")
    if any(not _is_sha256(target.get(field)) for field in required):
        raise AuthorityError("The expected content and report identities must be full SHA-256 digests.")


def _validate_scope_and_parent(expected):
    scope = expected.get("scope")
    parent = expected.get("expected_parent_revision")
    if not _valid_scope(scope):
        raise AuthorityError("The expected authority scope is invalid.")
    if not _valid_parent_revision(parent):
        raise AuthorityError("The expected parent revision is invalid.")


def _valid_scope(scope):
    return isinstance(scope, (list, tuple)) and bool(scope) and all(
        isinstance(item, str) and item.strip() for item in scope
    )


def _valid_parent_revision(parent):
    return type(parent) is int and parent >= 0


def _is_sha256(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _verified_principal(host_verifier, receipt):
    try:
        principal = host_verifier.verify_receipt(receipt)
    except AuthorityError:
        raise
    except Exception as exc:
        raise AuthorityError("The host receipt verifier rejected the receipt.") from exc
    if not isinstance(principal, VerifiedPrincipal) or not _valid_principal(principal):
        raise AuthorityError("The host verifier did not establish a principal.")
    return principal


def _valid_principal(principal):
    return _nonempty_text(principal.principal_id) and _nonempty_text(principal.issuer)


def _nonempty_text(value):
    return isinstance(value, str) and bool(value.strip())


def _require_exact_claims(receipt, expected):
    claims = {key: receipt.get(key) for key in expected}
    if claims != dict(expected):
        raise AuthorityError("The receipt does not authorize the exact requested action, target, scope, and parent.")


def _resolve_grant(store, idempotency_key, receipt_id, principal, request_digest):
    try:
        return store.resolve_authority_grant(
            idempotency_key, receipt_id, principal.principal_id, request_digest,
        )
    except Exception as exc:
        raise AuthorityError("The authority grant was revoked or changed concurrently.") from exc


def _request_digest(receipt_id, expected, principal):
    return sha256_json({
        "receipt_id": receipt_id,
        "principal_id": principal.principal_id,
        "issuer": principal.issuer,
        "expected": dict(expected),
    })
