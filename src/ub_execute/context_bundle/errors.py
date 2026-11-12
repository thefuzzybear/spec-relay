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
