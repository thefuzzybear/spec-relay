"""Compose the independently qualified CryptoKit helper for a trusted host."""

from .cryptokit_provisioning_verifier import SystemSSHProvisioningVerifier
from .cryptokit_qualification_authority import LocalCryptoKitQualificationAuthority
from .cryptokit_signer import QualifiedCryptoKitEd25519Key
from .errors import ValidationError
from .identity import parse_json_strict


def compose_qualified_host_crypto(settings):
    """Return a host key factory and the durable qualification authority."""
    from .host_config import _pinned

    required = {"helper_path", "helper_sha256", "qualification_path", "qualification_sha256",
                "allowed_signers_path", "allowed_signers_sha256", "scratch_directory", "qualification_database_path"}
    if not isinstance(settings, dict) or set(settings) != required:
        raise ValidationError("The host signer needs exact qualified helper settings.")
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

    return make_key, qualification
