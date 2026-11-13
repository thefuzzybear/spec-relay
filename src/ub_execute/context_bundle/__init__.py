"""Versioned context-bundle contracts, identity, authority, and storage.

This additive package does not change the legacy execution bundle or runtime.
"""

from .authority import (
    AuthorityGrant, AuthorityTarget, AuthorityTransitionResult,
    AuthorityVerifier, VerifiedPrincipal,
)
from .contracts import (
    CONTEXT_BUNDLE_CONTRACT,
    BundleValidation,
    CheckCatalog,
    CheckDefinition,
    ContextBundleContract,
    ContextOperation,
    NormalizedSourceDerivative,
    ObservedCheck,
    ObligationManifest,
    PlannedCoverage,
    SourceArtifact,
    normalized_source_derivative,
    require_context_operation,
    validate_graph_bundle,
    validate_bundle,
)
from .identity import (
    BundleIdentity, CanonicalRecord, GraphEdge, RecordRef, SERIALIZATION_PROFILE,
    canonical_json, canonical_record_sha256, edge_sha256, frozen_bundle_sha256,
    graph_binding_sha256, parse_json_strict, review_content_sha256,
)
from .storage import BundleEvent, BundleHead, BundleStore

__all__ = [
    "AuthorityGrant",
    "AuthorityTarget",
    "AuthorityTransitionResult",
    "AuthorityVerifier",
    "BundleIdentity",
    "BundleHead",
    "BundleEvent",
    "BundleStore",
    "BundleValidation",
    "CanonicalRecord",
    "CheckCatalog",
    "CheckDefinition",
    "CONTEXT_BUNDLE_CONTRACT",
    "ContextBundleContract",
    "ContextOperation",
    "GraphEdge",
    "NormalizedSourceDerivative",
    "ObservedCheck",
    "ObligationManifest",
    "PlannedCoverage",
    "RecordRef",
    "SERIALIZATION_PROFILE",
    "SourceArtifact",
    "VerifiedPrincipal",
    "frozen_bundle_sha256",
    "canonical_json",
    "canonical_record_sha256",
    "edge_sha256",
    "graph_binding_sha256",
    "parse_json_strict",
    "normalized_source_derivative",
    "review_content_sha256",
    "require_context_operation",
    "validate_bundle",
    "validate_graph_bundle",
]
