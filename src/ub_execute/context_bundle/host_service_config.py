"""Explicit composition of a pre-provisioned local authority service."""

from pathlib import Path

from .errors import AuthorityError, ValidationError
from .host_config import _pinned, _read_file
from .identity import parse_json_strict
from .local_authority import DelegationPolicyV1, OpenSSLEd25519Key, UnixAuthorityService
from .principal import PrincipalKeyGrantV1, principal_public_key_sha256


def compose_authority_service(*, config_path, config_sha256):
    """Validate externally signed policy and provisioned keys, then open its ledger."""
    config = parse_json_strict(_pinned(config_path, config_sha256, 256 * 1024, private=True))
    fields = {"version", "socket_path", "database_path", "openssl_path", "openssl_sha256",
              "host_public_key_path", "host_public_key_sha256", "host_private_key_path",
              "bootstrap_public_key_path", "bootstrap_public_key_sha256", "policy", "identity_mode", "principal_grants"}
    if (not isinstance(config, dict) or set(config) != fields
            or type(config["version"]) is not int or config["version"] != 1):
        raise ValidationError("Authority service configuration must use the exact version 1 fields.")
    for field in ("socket_path", "database_path", "host_private_key_path", "openssl_path"):
        if not isinstance(config[field], str) or not Path(config[field]).is_absolute():
            raise ValidationError("Authority service paths must be absolute.")
    if Path(config["socket_path"]).is_symlink() or Path(config["database_path"]).is_symlink():
        raise AuthorityError("Authority socket and ledger paths cannot be symbolic links.")
    _pinned(config["openssl_path"], config["openssl_sha256"], 64 * 1024 * 1024)
    _pinned(config["host_public_key_path"], config["host_public_key_sha256"], 16384)
    _pinned(config["bootstrap_public_key_path"], config["bootstrap_public_key_sha256"], 16384)
    _read_file(config["host_private_key_path"], maximum=16384, private=True)
    if principal_public_key_sha256(config["host_public_key_path"]) == principal_public_key_sha256(config["bootstrap_public_key_path"]):
        raise AuthorityError("Host and bootstrap authorities need distinct public keys.")
    host = OpenSSLEd25519Key(public_key_path=config["host_public_key_path"],
                             private_key_path=config["host_private_key_path"], openssl=config["openssl_path"])
    bootstrap = OpenSSLEd25519Key(public_key_path=config["bootstrap_public_key_path"], openssl=config["openssl_path"])
    check = b"spec-relay/authority-key-match/v1"
    if not host.verify(check, host.sign(check)):
        raise AuthorityError("The host private key does not match its pinned public key.")
    policy = config["policy"]
    if not isinstance(policy, dict) or not isinstance(policy.get("allowed_actions"), list) or not isinstance(policy.get("allowed_scopes"), list):
        raise ValidationError("Authority policy must contain explicit action and scope arrays.")
    try:
        policy = DelegationPolicyV1(**{**policy, "allowed_actions": tuple(policy["allowed_actions"]),
                                      "allowed_scopes": tuple(policy["allowed_scopes"])})
    except TypeError as exc:
        raise ValidationError("Authority policy fields are invalid.") from exc
    rows = config["principal_grants"]
    if (config["identity_mode"] not in {"uid", "keys"} or not isinstance(rows, list)
            or len(rows) > 256 or (config["identity_mode"] == "keys") != bool(rows)):
        raise ValidationError("Authority identity mode must match its explicit principal grants.")
    reserved_keys = {principal_public_key_sha256(config["host_public_key_path"]),
                     principal_public_key_sha256(config["bootstrap_public_key_path"])}
    grants = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"grant", "public_key_path", "public_key_sha256"}:
            raise ValidationError("Principal configuration needs an exact grant and public key pin.")
        _pinned(row["public_key_path"], row["public_key_sha256"], 16384)
        values = row["grant"]
        if (not isinstance(values, dict) or not isinstance(values.get("allowed_actions"), list)
                or not isinstance(values.get("allowed_scopes"), list)):
            raise ValidationError("Principal grant fields are invalid.")
        try:
            grant = PrincipalKeyGrantV1(**{**values, "allowed_actions": tuple(values["allowed_actions"]),
                                           "allowed_scopes": tuple(values["allowed_scopes"])})
        except TypeError as exc:
            raise ValidationError("Principal grant fields are invalid.") from exc
        if grant.key_sha256 in reserved_keys:
            raise AuthorityError("Principal credentials must be distinct from host and bootstrap keys.")
        grants.append((grant, OpenSSLEd25519Key(public_key_path=row["public_key_path"], openssl=config["openssl_path"])))
    return UnixAuthorityService(config["socket_path"], config["database_path"], signer=host,
        bootstrap_verifier=bootstrap, bootstrap_policy=policy, principal_grants=tuple(grants))
