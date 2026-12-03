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
    v2_fields = (fields - {"openssl_path", "openssl_sha256"}) | {"cross_uid_socket_gid", "cryptokit"}
    if (not isinstance(config, dict) or type(config.get("version")) is not int
            or not ((config["version"] == 1 and set(config) == fields)
                    or (config["version"] == 2 and set(config) == v2_fields))):
        raise ValidationError("Authority service configuration must use the exact version 1 fields.")
    for field in ("socket_path", "database_path", "host_private_key_path") + (("openssl_path",) if config["version"] == 1 else ()):
        if not isinstance(config[field], str) or not Path(config[field]).is_absolute():
            raise ValidationError("Authority service paths must be absolute.")
    if Path(config["socket_path"]).is_symlink() or Path(config["database_path"]).is_symlink():
        raise AuthorityError("Authority socket and ledger paths cannot be symbolic links.")
    if config["version"] == 1:
        _pinned(config["openssl_path"], config["openssl_sha256"], 64 * 1024 * 1024)
    _pinned(config["host_public_key_path"], config["host_public_key_sha256"], 16384)
    _pinned(config["bootstrap_public_key_path"], config["bootstrap_public_key_sha256"], 16384)
    if config["version"] == 1:
        _read_file(config["host_private_key_path"], maximum=16384, private=True)
    if principal_public_key_sha256(config["host_public_key_path"]) == principal_public_key_sha256(config["bootstrap_public_key_path"]):
        raise AuthorityError("Host and bootstrap authorities need distinct public keys.")
    if config["version"] == 1:
        def make_key(public_path, public_sha, private_path=None):
            return OpenSSLEd25519Key(public_key_path=public_path, private_key_path=private_path,
                                    openssl=config["openssl_path"])
    else:
        from .cryptokit_provisioning_verifier import SystemSSHProvisioningVerifier
        from .cryptokit_qualification_authority import LocalCryptoKitQualificationAuthority
        from .cryptokit_signer import QualifiedCryptoKitEd25519Key
        settings = config["cryptokit"]
        required = {"helper_path", "helper_sha256", "qualification_path", "qualification_sha256",
                    "allowed_signers_path", "allowed_signers_sha256", "scratch_directory", "qualification_database_path"}
        if (not isinstance(settings, dict) or set(settings) != required or config["identity_mode"] != "keys"
                or type(config["cross_uid_socket_gid"]) is not int or config["cross_uid_socket_gid"] < 0):
            raise ValidationError("Cross-user authority needs exact qualified signer settings and a socket group.")
        record = parse_json_strict(_pinned(settings["qualification_path"], settings["qualification_sha256"],
                                           256 * 1024, private=True))
        provisioning = SystemSSHProvisioningVerifier(allowed_signers_path=settings["allowed_signers_path"],
            allowed_signers_sha256=settings["allowed_signers_sha256"], scratch_directory=settings["scratch_directory"])
        qualification = LocalCryptoKitQualificationAuthority(settings["qualification_database_path"],
            qualification_record=record, executable=settings["helper_path"], verifier=provisioning)
        def make_key(public_path, public_sha, private_path=None):
            return QualifiedCryptoKitEd25519Key(public_key_path=public_path, public_key_sha256=public_sha,
                private_key_path=private_path, executable=settings["helper_path"], executable_sha256=settings["helper_sha256"],
                qualification_record=record, qualification_verifier=provisioning, admit_qualification=qualification.admit)
    host = make_key(config["host_public_key_path"], config["host_public_key_sha256"], config["host_private_key_path"])
    bootstrap = make_key(config["bootstrap_public_key_path"], config["bootstrap_public_key_sha256"])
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
        grants.append((grant, make_key(row["public_key_path"], row["public_key_sha256"])))
    service = UnixAuthorityService(config["socket_path"], config["database_path"], signer=host,
        bootstrap_verifier=bootstrap, bootstrap_policy=policy, principal_grants=tuple(grants),
        cross_uid_socket_gid=config.get("cross_uid_socket_gid"))
    if config["version"] == 2:
        service.qualification_authority = qualification
    return service
