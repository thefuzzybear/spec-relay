"""Fence an observed context read with a signed local authority token."""

from contextlib import contextmanager
from dataclasses import dataclass
import uuid

from .errors import AuthorityError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes


@dataclass(frozen=True)
class _ObservedReadLease:
    provider: object
    host_lease: dict
    request_sha256: str
    recipient_principal_id: str
    recipient_issuer: str
    guarantee: str = "logical_token_through_delivery"

    def current(self):
        return self.provider.check_operation_lease(self.host_lease) is True


class LocalObservedReadHost:
    """Use short ledger transactions; hold no authority mutex while delivering.

    Once admitted, the token remains current and fences revocation through
    release. Its deadline is a recovery alert, not automatic expiry. After a
    crash, a trusted operator must fence the old process before recovering and
    releasing its token. Time alone cannot prove exit.
    """

    def __init__(self, provider):
        if not all(callable(getattr(provider, name, None)) for name in (
                "acquire_observed_read", "check_operation_lease", "release_operation_lease", "recover_operation_lease")):
            raise ValidationError("Observed reads need the local host lease provider.")
        self.provider = provider

    @contextmanager
    def admit_observed_read(self, kind, request):
        if kind not in {"page", "source"}:
            raise ValidationError("Observed reads need a page or source kind.")
        request = json_value(request)
        digest = sha256_bytes(canonical_json({"kind": kind, "request": request}))
        operation_id = "observed-read-" + uuid.uuid4().hex
        lease = None
        try:
            lease = self.provider.acquire_observed_read(kind, request, operation_id=operation_id)
            if (not isinstance(lease, dict) or lease.get("operation_id") != operation_id
                    or lease.get("operation_kind") != "context_observed_read"
                    or lease.get("deadline_semantics") != "recovery_alert_only"
                    or not isinstance(lease.get("recipient_principal_id"), str) or not lease["recipient_principal_id"].strip()
                    or not isinstance(lease.get("recipient_issuer"), str) or not lease["recipient_issuer"].strip()
                    or lease.get("request_sha256") != digest or lease.get("operation_sha256") != digest
                    or not self.provider.check_operation_lease(lease)):
                raise AuthorityError("The host did not issue the exact observed-read lease.")
            yield _ObservedReadLease(self.provider, lease, digest, lease["recipient_principal_id"], lease["recipient_issuer"])
        except BaseException:
            if lease is None:
                try:
                    recovered = self.provider.recover_operation_lease(operation_id)
                    if recovered.get("status") == "held":
                        candidate = recovered.get("lease")
                        if (isinstance(candidate, dict) and candidate.get("operation_id") == operation_id
                                and candidate.get("operation_kind") == "context_observed_read"
                                and candidate.get("deadline_semantics") == "recovery_alert_only"
                                and candidate.get("request_sha256") == digest
                                and candidate.get("operation_sha256") == digest):
                            lease = candidate
                except Exception:
                    pass
            raise
        finally:
            if lease is not None:
                self.provider.release_operation_lease(lease, status="released", event_sha256=None)
