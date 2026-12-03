"""Exercise the independent system SSH provisioning verifier."""

import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.cryptokit_provisioning_verifier import SystemSSHProvisioningVerifier
from ub_execute.context_bundle.errors import AuthorityError


class ProvisioningVerifierTests(unittest.TestCase):
    def test_real_ssh_signature_is_bound_to_message_and_pinned_key(self):
        with tempfile.TemporaryDirectory(prefix="provisioning-", dir=Path.cwd().parents[2]) as directory:
            root = Path(directory)
            root.chmod(0o700)
            key, message = root / "key", root / "message"
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            parts = Path(str(key) + ".pub").read_text().split()
            allowed = root / "allowed-signers"
            allowed.write_text("spec-relay-qualification " + " ".join(parts[:2]) + "\n")
            message.write_bytes(b"qualified image")
            subprocess.run(["/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(key), "-n",
                            "spec-relay-cryptokit", str(message)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            signature = Path(str(message) + ".sig").read_bytes()
            digest = hashlib.sha256(allowed.read_bytes()).hexdigest()
            with patch("ub_execute.context_bundle.host_planning_runtime._require_no_acl"):
                verifier = SystemSSHProvisioningVerifier(allowed_signers_path=allowed,
                    allowed_signers_sha256=digest, scratch_directory=root)
                self.assertTrue(verifier.verify(b"qualified image", signature))
                self.assertFalse(verifier.verify(b"altered image", signature))
                allowed.write_text("spec-relay-qualification " + " ".join(parts[:2]) + " changed\n")
                with self.assertRaises(AuthorityError):
                    SystemSSHProvisioningVerifier(allowed_signers_path=allowed,
                        allowed_signers_sha256=digest, scratch_directory=root)


if __name__ == "__main__":
    unittest.main()
