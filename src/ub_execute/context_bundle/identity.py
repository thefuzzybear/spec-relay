"""Canonical, non-circular SHA-256 identities for new context bundles."""

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any, Mapping

from .errors import ValidationError


IDENTITY_VERSION = 1
SERIALIZATION_PROFILE = "spec-relay-json-v1"
_ENVELOPE_ONLY_FIELDS = frozenset({
    "envelope", "freeze_approval",
    "frozen_bundle_sha256", "report_set", "report_set_sha256",
    "review_content_sha256", "review_reports",
})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class BundleIdentity:
    """The two identities that bind reviewable content and its frozen envelope."""

    review_content_sha256: str
    frozen_bundle_sha256: str


def canonical_json(value: Any) -> bytes:
    """Return UTF-8 canonical JSON with sorted keys and no non-finite numbers."""
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValidationError("Bundle values must be JSON-compatible and finite.") from exc
    return text.encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    if not isinstance(value, bytes):
        raise TypeError("SHA-256 input must be bytes.")
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_json(value))


def review_content_sha256(payload: Mapping[str, Any]) -> str:
    """Hash payload fields after removing only the closed envelope attachment set.

    Requirements, constraints, policy, source authority, and baseline references
    remain inside the digest. Callers cannot add exclusions.
    """
    if not isinstance(payload, Mapping):
        raise ValidationError("Review content must be an object.")
    clean = {key: value for key, value in payload.items() if key not in _ENVELOPE_ONLY_FIELDS}
    return sha256_json({"identity_version": IDENTITY_VERSION, "review_content": clean})


def frozen_bundle_sha256(
    review_content_sha: str,
    report_set_sha: str,
    approval_sha: str,
    policy_sha: str,
    *,
    metadata: Mapping[str, Any] | None = None,
) -> str:
    """Hash the freeze envelope without including its own future digest."""
    values = (review_content_sha, report_set_sha, approval_sha, policy_sha)
    _require_full_digests(values)
    _validate_metadata(metadata)
    normalized_metadata = _normalize_metadata(metadata)
    envelope = {
        "identity_version": IDENTITY_VERSION,
        "review_content_sha256": review_content_sha,
        "report_set_sha256": report_set_sha,
        "approval_sha256": approval_sha,
        "policy_sha256": policy_sha,
        "metadata": normalized_metadata,
    }
    return sha256_json(envelope)


def _require_full_digests(values):
    if any(not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None for value in values):
        raise ValidationError("Every frozen bundle input must be a full lowercase SHA-256 digest.")


def _validate_metadata(metadata):
    if metadata is not None and not isinstance(metadata, Mapping):
        raise ValidationError("Bundle metadata must be an object.")


def _normalize_metadata(metadata):
    if metadata is None:
        return {}
    return dict(metadata)


def bundle_identity(
    payload: Mapping[str, Any], report_set_sha: str, approval_sha: str,
    policy_sha: str, *, metadata: Mapping[str, Any] | None = None,
) -> BundleIdentity:
    review_sha = review_content_sha256(payload)
    return BundleIdentity(
        review_sha,
        frozen_bundle_sha256(review_sha, report_set_sha, approval_sha, policy_sha, metadata=metadata),
    )
