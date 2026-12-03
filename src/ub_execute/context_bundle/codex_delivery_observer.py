"""Issue delivery witnesses from a host-owned Codex channel.

Composition is a host security boundary. This module cannot isolate the
signer or establish recipient identity. The host must do both and retain the
recipient lease through signing. It is not a public MCP tool.
"""

import base64
import math
import threading
import time
import uuid

from .codex_host_channel import InjectedContextObservation
from .delivery_witness import _DOMAIN_V2
from .errors import AuthorityError, ValidationError
from .identity import canonical_json, json_value, sha256_bytes


_FIELDS = frozenset({"run_id", "stream", "task_id", "revision_sha256", "packet_sha256",
                     "page_bytes", "principal_id", "issuer", "page_index", "page_sha256"})


class CodexDeliveryObserver:
    """Sign only pages inserted through a host-bound recipient channel.

    The host-owned admission provider must return a context-managed lease with
    the exact identity digest and thread ID. Its ``current`` method must fence
    recipient reassignment, channel replacement, and authority revocation until
    the context manager exits. The host must protect both provider and signer
    from the agent. A same-UID Python object alone does not meet that boundary.
    """

    def __init__(self, channel, recipient_admission, signer, *, lifetime_seconds=300, clock=time.time):
        if (not callable(getattr(channel, "inject_context_for_thread", None))
                or not callable(getattr(recipient_admission, "admit_delivery", None))
                or not callable(getattr(signer, "sign", None))
                or not callable(getattr(signer, "verify", None)) or not callable(clock)
                or type(lifetime_seconds) not in (int, float) or not math.isfinite(lifetime_seconds)
                or not 1 <= lifetime_seconds <= 31 * 24 * 60 * 60):
            raise ValidationError("Delivery observation needs a host channel, recipient lease, and bounded signer.")
        self._channel, self._admission, self._signer = channel, recipient_admission, signer
        self._lifetime, self._clock = lifetime_seconds, clock
        self._lock = threading.Lock()

    def deliver(self, identity, content):
        """Insert an exact page and sign its identity only under a current lease."""
        identity, content = json_value(identity), json_value(content)
        _validate_page(identity, content)
        return self._deliver(identity, content, "spec-relay-injected-page-v1", identity["page_sha256"],
                             self._channel.inject_context_for_thread)

    def deliver_source(self, identity, raw):
        """Insert exact approved source bytes and sign the observed identity."""
        from .codex_source_payload import source_content, validate_source_payload
        identity, content = json_value(identity), source_content(raw)
        digest = validate_source_payload(identity, content)
        inject = getattr(self._channel, "inject_source_for_thread", None)
        if not callable(inject):
            raise AuthorityError("The host channel does not support source delivery.")
        return self._deliver(identity, content, "spec-relay-injected-source-v1", digest, inject)

    def _deliver(self, identity, content, schema, payload_sha, inject):
        identity_sha = sha256_bytes(canonical_json(identity))
        with self._lock, self._admission.admit_delivery(identity_sha) as lease:
            _require_lease(lease, identity_sha)
            thread_id = lease.thread_id
            observation = inject(thread_id, identity, content)
            item = {"type": "message", "role": "user", "content": [{"type": "input_text", "text":
                canonical_json({"schema": schema, "identity": identity,
                                "content": content}).decode("utf-8")}]}
            if (not isinstance(observation, InjectedContextObservation)
                    or observation.thread_id != thread_id
                    or observation.payload_sha256 != payload_sha
                    or observation.item_sha256 != sha256_bytes(canonical_json(item))
                    or not isinstance(observation.request_id, str) or not observation.request_id.strip()):
                raise AuthorityError("The Codex delivery observation does not match the admitted page.")
            _require_lease(lease, identity_sha, thread_id)
            issued = self._clock()
            if type(issued) not in (int, float) or not math.isfinite(issued):
                raise AuthorityError("The host delivery clock is invalid.")
            claims = {"version": 2, "witness_id": uuid.uuid4().hex, "identity": identity,
                      "thread_id": thread_id,
                      "issued_at": issued, "expires_at": issued + self._lifetime}
            message = _DOMAIN_V2 + canonical_json(claims)
            signature = self._signer.sign(message)
            if not isinstance(signature, bytes) or len(signature) != 64 or self._signer.verify(message, signature) is not True:
                raise AuthorityError("The host could not verify its delivery signature.")
            _require_lease(lease, identity_sha, thread_id)
            now = self._clock()
            if (type(now) not in (int, float) or not math.isfinite(now)
                    or now < issued or now >= claims["expires_at"]):
                raise AuthorityError("The host delivery witness expired before issuance.")
            retain = getattr(lease, "record_witness", None)
            if not callable(retain):
                raise AuthorityError("The host cannot retain the delivery witness binding.")
            try:
                retain(claims["witness_id"])
                _require_lease(lease, identity_sha, thread_id)
                checked = self._clock()
                if (type(checked) not in (int, float) or not math.isfinite(checked)
                        or checked < issued or checked >= claims["expires_at"]):
                    raise AuthorityError("The host delivery witness expired before issuance.")
            except BaseException:
                lease.discard_witness(claims["witness_id"])
                raise
            return {**claims, "signature": base64.b64encode(signature).decode("ascii")}


def _require_lease(lease, identity_sha, expected_thread=None):
    if (getattr(lease, "guarantee", None) != "through_signature"
            or getattr(lease, "identity_sha256", None) != identity_sha
            or not isinstance(getattr(lease, "thread_id", None), str)
            or not lease.thread_id.strip() or len(lease.thread_id) > 256
            or expected_thread is not None and lease.thread_id != expected_thread
            or not callable(getattr(lease, "record_witness", None))
            or not callable(getattr(lease, "discard_witness", None))
            or not callable(getattr(lease, "current", None)) or lease.current() is not True):
        raise AuthorityError("The host did not hold the exact recipient delivery lease.")


def _validate_page(identity, content):
    if not isinstance(identity, dict) or set(identity) != _FIELDS or not isinstance(content, dict):
        raise ValidationError("Delivery observation needs an exact page identity and content.")
    for name in ("run_id", "stream", "task_id", "principal_id", "issuer"):
        if not isinstance(identity[name], str) or not identity[name].strip() or len(identity[name]) > 256:
            raise ValidationError("Delivery observation needs bounded recipient and task identities.")
    for name in ("revision_sha256", "packet_sha256", "page_sha256"):
        value = identity[name]
        if not isinstance(value, str) or len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
            raise ValidationError("Delivery observation needs exact page and packet digests.")
    if (type(identity["page_index"]) is not int or not 0 <= identity["page_index"] < 1024
            or type(identity["page_bytes"]) is not int or not 1024 <= identity["page_bytes"] <= 65536):
        raise ValidationError("Delivery observation needs bounded page coordinates.")
    encoded = canonical_json(content)
    if len(encoded) > identity["page_bytes"] or sha256_bytes(encoded) != identity["page_sha256"]:
        raise AuthorityError("The delivered page differs from its identity.")
