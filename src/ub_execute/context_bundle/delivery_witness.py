"""Verify delivery records signed by an independently configured host."""

import base64
import binascii
import hashlib
import math
import time
from contextlib import contextmanager

from .authority import VerifiedPrincipal
from .errors import AuthorityError, ValidationError
from .identity import canonical_json, sha256_bytes


_DOMAIN = b"spec-relay/host-delivery-witness/v1\0"
_DOMAIN_V2 = b"spec-relay/host-delivery-witness/v2\0"


def delivery_public_key_sha256(pem):
    """Identify canonical Ed25519 key bytes without reopening a pinned file."""
    if not isinstance(pem, bytes) or len(pem) > 4096:
        raise ValidationError("Delivery witness key must be a bounded Ed25519 public key.")
    lines = pem.strip().splitlines()
    if len(lines) < 3 or lines[0] != b"-----BEGIN PUBLIC KEY-----" or lines[-1] != b"-----END PUBLIC KEY-----":
        raise ValidationError("Delivery witness key must be an Ed25519 public key.")
    try:
        der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise ValidationError("Delivery witness public key encoding is invalid.") from exc
    if len(der) != 44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise ValidationError("Delivery witness key must be an Ed25519 public key.")
    return hashlib.sha256(der).hexdigest()


class SignedHostDeliveryWitnessVerifier:
    """Check a host's exact delivery record, not a caller's unsigned claim.

    The configured host must sign only records of delivery it observed. This
    verifier cannot establish that an arbitrary signing service follows that rule.
    """

    def __init__(self, signature_verifier, *, max_age_seconds, clock=time.time):
        if (not callable(getattr(signature_verifier, "verify", None)) or not callable(clock)
                or type(max_age_seconds) not in (int, float) or not math.isfinite(max_age_seconds)
                or not 1 <= max_age_seconds <= 31 * 24 * 60 * 60):
            raise ValidationError("Delivery witness verification needs a bounded host policy.")
        self.signature_verifier = signature_verifier
        self.max_age_seconds = max_age_seconds
        self.clock = clock

    def verify_delivery(self, witness, identity):
        return self._verify(witness, identity, historical=False)

    def verify_historical_delivery(self, witness, identity):
        """Verify a previously admitted record without renewing its lifetime."""
        return self._verify(witness, identity, historical=True)

    def _verify(self, witness, identity, *, historical):
        fields = {"version", "witness_id", "identity", "issued_at", "expires_at", "signature"}
        if not isinstance(witness, dict) or set(witness) != fields or type(witness["version"]) is not int or witness["version"] != 1:
            raise AuthorityError("The host delivery record has an invalid schema.")
        if (not isinstance(witness["witness_id"], str) or not witness["witness_id"].strip()
                or len(witness["witness_id"]) > 256 or not isinstance(witness["identity"], dict)
                or not isinstance(identity, dict)):
            raise AuthorityError("The host delivery record needs an exact identity.")
        if canonical_json(witness["identity"]) != canonical_json(identity):
            raise AuthorityError("The host delivery record names a different packet or recipient.")
        principal, issuer = identity.get("principal_id"), identity.get("issuer")
        if not all(isinstance(value, str) and value.strip() for value in (principal, issuer)):
            raise AuthorityError("The host delivery record needs an authenticated recipient.")
        issued, expires, now = witness["issued_at"], witness["expires_at"], self.clock()
        if (any(type(value) not in (int, float) or not math.isfinite(value) for value in (issued, expires, now))
                or issued > now or (not historical and expires <= now) or expires <= issued
                or expires - issued > self.max_age_seconds):
            raise AuthorityError("The host delivery record is expired or outside its permitted lifetime.")
        try:
            signature = base64.b64decode(witness["signature"], validate=True)
        except (ValueError, TypeError, binascii.Error) as exc:
            raise AuthorityError("The host delivery signature is invalid.") from exc
        claims = {key: witness[key] for key in fields if key != "signature"}
        if len(signature) != 64 or self.signature_verifier.verify(_DOMAIN + canonical_json(claims), signature) is not True:
            raise AuthorityError("The host delivery signature is invalid.")
        if not historical:
            verified_at = self.clock()
            if (type(verified_at) not in (int, float) or not math.isfinite(verified_at)
                    or verified_at < issued or verified_at >= expires):
                raise AuthorityError("The host delivery record expired during signature verification.")
        return VerifiedPrincipal(principal, issuer)


class HostBoundDeliveryWitnessVerifier(SignedHostDeliveryWitnessVerifier):
    """Verify version 2 records against a host-owned recipient binding.

    The recipient verifier must authenticate the current intended recipient
    and its exact thread for the supplied identity. For historical reads it
    must also verify the retained delivery binding. Reassignment must make an
    old thread's record invalid for the replacement recipient. The host must
    fence binding changes through any authority transition that uses this
    verification; a point-in-time lookup alone is not sufficient.
    """

    def __init__(self, signature_verifier, recipient_verifier, *, max_age_seconds, clock=time.time):
        super().__init__(signature_verifier, max_age_seconds=max_age_seconds, clock=clock)
        if (not callable(getattr(recipient_verifier, "verify_delivery_recipient", None))
                or not callable(getattr(recipient_verifier, "verify_delivery_witness", None))
                or not callable(getattr(recipient_verifier, "admit_delivery_verification", None))):
            raise ValidationError("Delivery witness verification needs a host recipient binding.")
        self.recipient_verifier = recipient_verifier

    @contextmanager
    def delivery_verification_lease(self, witness, identity):
        if not isinstance(witness, dict) or not isinstance(witness.get("thread_id"), str):
            raise AuthorityError("The host delivery record needs an exact recipient thread.")
        identity_sha = sha256_bytes(canonical_json(identity))
        thread_id = witness["thread_id"]
        with self.recipient_verifier.admit_delivery_verification(identity_sha, thread_id) as lease:
            self.check_delivery_verification_lease(lease, identity_sha, thread_id)
            yield lease

    @staticmethod
    def check_delivery_verification_lease(lease, identity_sha, thread_id):
        if (getattr(lease, "guarantee", None) != "through_commit"
                or getattr(lease, "identity_sha256", None) != identity_sha
                or getattr(lease, "thread_id", None) != thread_id
                or not callable(getattr(lease, "current", None)) or lease.current() is not True):
            raise AuthorityError("The host did not hold the recipient binding through delivery commit.")

    def _verify(self, witness, identity, *, historical):
        fields = {"version", "witness_id", "identity", "thread_id", "issued_at", "expires_at", "signature"}
        if (not isinstance(witness, dict) or set(witness) != fields or type(witness["version"]) is not int
                or witness["version"] != 2 or not isinstance(identity, dict)
                or not isinstance(witness["identity"], dict)
                or canonical_json(witness["identity"]) != canonical_json(identity)):
            raise AuthorityError("The host delivery record has an invalid identity or schema.")
        if any(not isinstance(value, str) or not value.strip() or len(value) > 256 for value in
               (witness["witness_id"], witness["thread_id"], identity.get("principal_id"), identity.get("issuer"))):
            raise AuthorityError("The host delivery record needs an exact recipient and thread.")
        issued, expires, now = witness["issued_at"], witness["expires_at"], self.clock()
        if (any(type(value) not in (int, float) or not math.isfinite(value) for value in (issued, expires, now))
                or issued > now or (not historical and expires <= now) or expires <= issued
                or expires - issued > self.max_age_seconds):
            raise AuthorityError("The host delivery record is expired or outside its permitted lifetime.")
        try:
            signature = base64.b64decode(witness["signature"], validate=True)
        except (ValueError, TypeError, binascii.Error) as exc:
            raise AuthorityError("The host delivery signature is invalid.") from exc
        claims = {key: witness[key] for key in fields if key != "signature"}
        if len(signature) != 64 or self.signature_verifier.verify(_DOMAIN_V2 + canonical_json(claims), signature) is not True:
            raise AuthorityError("The host delivery signature is invalid.")
        admitted = self.recipient_verifier.verify_delivery_witness(
            identity, witness["thread_id"], witness["witness_id"], historical=historical)
        if admitted is not True:
            raise AuthorityError("The host delivery record does not match the current recipient thread.")
        verified_at = self.clock()
        if (type(verified_at) not in (int, float) or not math.isfinite(verified_at)
                or verified_at < issued or (not historical and verified_at >= expires)):
            raise AuthorityError("The host delivery record expired during verification.")
        return VerifiedPrincipal(identity["principal_id"], identity["issuer"])
