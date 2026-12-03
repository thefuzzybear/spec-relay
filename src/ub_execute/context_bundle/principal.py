"""Bootstrap-signed local key principals for the optional authority mode.

Keys identify credentials, not Codex agents or humans. Processes sharing a UID
can use one another's private files unless a separate host isolates the keys.
"""
from dataclasses import dataclass
import base64
import hashlib
import math
from pathlib import Path

from .errors import AuthorityError, ValidationError
from .identity import canonical_json


def principal_public_key_sha256(public_key_path):
    """Hash the canonical Ed25519 public key, independent of PEM formatting."""
    with Path(public_key_path).open("rb") as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValidationError("Principal public key exceeds its size limit.")
    lines = raw.strip().splitlines()
    if len(lines) < 3 or lines[0] != b"-----BEGIN PUBLIC KEY-----" or lines[-1] != b"-----END PUBLIC KEY-----":
        raise ValidationError("Principal public key must use an Ed25519 public-key PEM.")
    try:
        der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    except Exception as exc:
        raise ValidationError("Principal public key encoding is invalid.") from exc
    if len(der) != 44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise ValidationError("Principal public key must be an Ed25519 key.")
    return hashlib.sha256(der).hexdigest()


@dataclass(frozen=True)
class PrincipalKeyGrantV1:
    key_sha256: str
    principal_uid: int
    parent_policy_sha256: str
    allowed_actions: tuple[str, ...]
    allowed_scopes: tuple[str, ...]
    expires_at: float
    signature: str

    def __post_init__(self):
        for value in (self.key_sha256, self.parent_policy_sha256):
            if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise ValidationError("Principal grants require exact SHA-256 identities.")
        if (type(self.principal_uid) is not int or self.principal_uid < 0
                or not isinstance(self.allowed_actions, tuple) or not self.allowed_actions
                or not isinstance(self.allowed_scopes, tuple) or not self.allowed_scopes
                or tuple(sorted(set(self.allowed_actions))) != self.allowed_actions
                or tuple(sorted(set(self.allowed_scopes))) != self.allowed_scopes
                or any(not isinstance(item, str) or not item.strip() for item in (*self.allowed_actions, *self.allowed_scopes))
                or type(self.expires_at) not in {int, float} or not math.isfinite(self.expires_at)
                or self.expires_at <= 0 or not isinstance(self.signature, str) or not self.signature):
            raise ValidationError("Principal grant claims are invalid.")

    @property
    def principal_id(self):
        return "local-key:" + self.key_sha256

    def claims(self):
        return {"version": 1, "key_sha256": self.key_sha256, "principal_uid": self.principal_uid,
                "parent_policy_sha256": self.parent_policy_sha256, "allowed_actions": list(self.allowed_actions),
                "allowed_scopes": list(self.allowed_scopes), "expires_at": self.expires_at}

    @classmethod
    def issue(cls, *, public_key_path, principal_uid, parent_policy_sha256, allowed_actions,
              allowed_scopes, expires_at, bootstrap_signer):
        claims = {"version": 1, "key_sha256": principal_public_key_sha256(public_key_path), "principal_uid": principal_uid,
                  "parent_policy_sha256": parent_policy_sha256, "allowed_actions": list(sorted(set(allowed_actions))),
                  "allowed_scopes": list(sorted(set(allowed_scopes))), "expires_at": expires_at}
        signature = base64.b64encode(bootstrap_signer.sign(canonical_json(claims))).decode("ascii")
        return cls(claims["key_sha256"], principal_uid, parent_policy_sha256,
                   tuple(claims["allowed_actions"]), tuple(claims["allowed_scopes"]), expires_at, signature)

    def verify(self, public_key_path, bootstrap_verifier, policy, *, allow_cross_uid=False):
        if (principal_public_key_sha256(public_key_path) != self.key_sha256
                or self.parent_policy_sha256 != policy.policy_sha256
                or (self.principal_uid != policy.principal_uid and allow_cross_uid is not True)
                or not set(self.allowed_actions) <= set(policy.allowed_actions)
                or not set(self.allowed_scopes) <= set(policy.allowed_scopes)
                or self.expires_at > policy.expires_at):
            raise AuthorityError("The principal grant differs from its pinned key or parent policy.")
        try:
            signature = base64.b64decode(self.signature, validate=True)
        except Exception as exc:
            raise AuthorityError("The principal grant signature is invalid.") from exc
        if not bootstrap_verifier.verify(canonical_json(self.claims()), signature):
            raise AuthorityError("The principal grant is not signed by the bootstrap authority.")
