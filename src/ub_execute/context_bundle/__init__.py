"""Versioned context-bundle contracts, identity, authority, and storage.

This additive package does not change the legacy execution bundle or runtime.
"""

from .authority import AuthorityVerifier, AuthorityGrant, VerifiedPrincipal
from .contracts import (
    CONTEXT_BUNDLE_CONTRACT,
    BundleValidation,
    ContextBundleContract,
    ContextOperation,
    ObligationManifest,
    require_context_operation,
    validate_bundle,
)
from .identity import BundleIdentity, SERIALIZATION_PROFILE, frozen_bundle_sha256, review_content_sha256
from .storage import BundleHead, BundleStore

__all__ = [
    "AuthorityGrant",
    "AuthorityVerifier",
    "BundleIdentity",
    "BundleHead",
    "BundleStore",
    "BundleValidation",
    "CONTEXT_BUNDLE_CONTRACT",
    "ContextBundleContract",
    "ContextOperation",
    "ObligationManifest",
    "SERIALIZATION_PROFILE",
    "VerifiedPrincipal",
    "frozen_bundle_sha256",
    "review_content_sha256",
    "require_context_operation",
    "validate_bundle",
]
