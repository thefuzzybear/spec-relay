"""Errors for the separate context-bundle contract."""


class BundleError(ValueError):
    """Base error for invalid bundle operations."""


class ValidationError(BundleError):
    """A bundle or record graph does not satisfy its contract."""


class DigestMismatchError(BundleError):
    """Stored or supplied bytes do not match their declared digest."""


class ConcurrentWriteError(BundleError):
    """A write used a stale expected revision."""


class AuthorityError(BundleError):
    """An admitted authority receipt cannot authorize this operation."""


class EmbeddingRequestError(AuthorityError):
    """Report one safe category without server text or credentials."""

    CATEGORIES = frozenset({"permission_denied", "connection_refused", "connection_failed",
        "timeout", "cancelled", "auth_rejected", "rate_limited", "server_unavailable",
        "http_rejected", "response_limit", "invalid_response", "input_limit", "request_failed"})

    def __init__(self, category):
        self.failure_category = category if category in self.CATEGORIES else "request_failed"
        super().__init__("The user-managed embedding request failed.")
