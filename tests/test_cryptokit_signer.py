"""Exercise the native CryptoKit adapter with disposable host keys."""

import hashlib
import base64
import hmac
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.cryptokit_signer import CryptoKitEd25519Key, QualifiedCryptoKitEd25519Key
from ub_execute.context_bundle.cryptokit_qualification import (
    _DOMAIN, current_platform, inspect_helper_image, verify_qualification,
)
from ub_execute.context_bundle.cryptokit_qualification_authority import LocalCryptoKitQualificationAuthority
from ub_execute.context_bundle.cryptokit_provisioning_verifier import SystemSSHProvisioningVerifier
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import canonical_json
from ub_execute.context_bundle.local_authority import OpenSSLEd25519Key


class CryptoKitSignerTests(unittest.TestCase):
    def test_platform_requires_a_sealed_read_only_snapshot(self):
        volume = {"Sealed": "Broken", "APFSSnapshot": True, "WritableVolume": False,
                  "APFSSnapshotUUID": "snapshot-1"}
        snapshot_seal = {"value": "Yes"}

        def run(args, **_kwargs):
            if args[0] == "/usr/sbin/diskutil":
                if args[1:] == ("apfs", "list"):
                    output = ("| Snapshot: snapshot-1\n| Snapshot Disk: disk1s1s1\n"
                              "| Snapshot Mount Point: /\n| Snapshot Sealed: "
                              + snapshot_seal["value"] + "\n").encode()
                else:
                    output = plistlib.dumps(volume)
            elif args[1:] == ("-productVersion",):
                output = b"26.0\n"
            elif args[1:] == ("-buildVersion",):
                output = b"25A1\n"
            elif args[1:] == ("status",):
                output = b"System Integrity Protection status: enabled.\n"
            else:
                output = b"Authenticated Root status: enabled\n"
            return subprocess.CompletedProcess(args, 0, stdout=output)

        with patch("ub_execute.context_bundle.cryptokit_qualification.platform.system", return_value="Darwin"), \
                patch("ub_execute.context_bundle.cryptokit_qualification.platform.machine", return_value="arm64"), \
                patch("ub_execute.context_bundle.cryptokit_qualification.subprocess.run", side_effect=run):
            self.assertEqual("snapshot-1", current_platform()["snapshot_uuid"])
            snapshot_seal["value"] = "Broken"
            with self.assertRaises(AuthorityError):
                current_platform()

    def test_native_signatures_interoperate_and_reject_changed_helper(self):
        swiftc, openssl, otool = (shutil.which(name) for name in ("swiftc", "openssl", "otool"))
        if not all((swiftc, openssl, otool)):
            self.skipTest("The macOS Swift, OpenSSL, and otool tools are required.")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix="cryptokit-test-", dir=root.parents[2]) as directory:
            work = Path(directory)
            work.chmod(0o700)
            executable, private, public = work / "signer", work / "private.pem", work / "public.pem"
            env = {**os.environ, "CLANG_MODULE_CACHE_PATH": str(work / "module-cache")}
            subprocess.run([swiftc, "-o", str(executable), str(root / "native/authority/cryptokit_signer.swift")],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env, timeout=120)
            dependencies = subprocess.check_output([otool, "-L", str(executable)], text=True).splitlines()[1:]
            for dependency in dependencies:
                path = dependency.strip().split(" (", 1)[0]
                self.assertTrue(path.startswith(("/usr/lib/", "/System/Library/")), path)
            image = inspect_helper_image(executable.read_bytes())
            platform_identity = {"product_version": "test", "build_version": "test", "snapshot_uuid": "test"}
            platform_patch = patch("ub_execute.context_bundle.cryptokit_qualification.current_platform",
                                   return_value=platform_identity)
            platform_patch.start()
            self.addCleanup(platform_patch.stop)
            claims = {"version": 1, "status": "passed", "image": image, "platform": platform_identity,
                      "issued_at": time.time() - 10, "expires_at": time.time() + 3600}
            qualification_key = b"independent-test-provisioning-key"
            signature = hmac.new(qualification_key, _DOMAIN + canonical_json(claims), hashlib.sha256).digest()
            record = {"claims": claims, "signature": base64.b64encode(signature).decode()}

            class TestProvisioningVerifier:
                def verify(self, message, signature):
                    return hmac.compare_digest(signature, hmac.new(qualification_key, message, hashlib.sha256).digest())

            self.assertEqual(claims, verify_qualification(record, executable=executable,
                                                           verifier=TestProvisioningVerifier()))
            with self.assertRaises(AuthorityError):
                verify_qualification({**record, "claims": {**claims, "status": "failed"}},
                                     executable=executable, verifier=TestProvisioningVerifier())
            with self.assertRaises(AuthorityError):
                verify_qualification({**record, "claims": {**claims, "platform": {**platform_identity, "build_version": "other"}}},
                                     executable=executable, verifier=TestProvisioningVerifier())
            with self.assertRaises(AuthorityError):
                verify_qualification(record, executable=executable, verifier=TestProvisioningVerifier(),
                                     now=claims["expires_at"])
            with self.assertRaises(AuthorityError):
                inspect_helper_image(executable.read_bytes()[:100])
            bad_image = executable.read_bytes().replace(b"/usr/lib/libobjc.A.dylib", b"/tmp/lib/libobjc.A.dylib", 1)
            with self.assertRaises(AuthorityError):
                inspect_helper_image(bad_image)
            provisioning_key = work / "provisioning-key"
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(provisioning_key)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ssh_parts = Path(str(provisioning_key) + ".pub").read_text().split()
            allowed = work / "allowed-signers"
            allowed.write_text("spec-relay-qualification " + " ".join(ssh_parts[:2]) + "\n")
            qualification_message = work / "qualification-message"
            qualification_message.write_bytes(_DOMAIN + canonical_json(claims))
            subprocess.run(["/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(provisioning_key),
                            "-n", "spec-relay-cryptokit", str(qualification_message)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            provisioned_record = {"claims": claims, "signature": base64.b64encode(
                Path(str(qualification_message) + ".sig").read_bytes()).decode()}
            subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            private.chmod(0o600)
            subprocess.run([openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            original = OpenSSLEd25519Key(public_key_path=public, private_key_path=private, openssl=openssl)
            with patch("ub_execute.context_bundle.host_planning_runtime._require_no_acl"), \
                    patch("ub_execute.context_bundle.cryptokit_signer._require_no_acl"), \
                    patch("ub_execute.context_bundle.cryptokit_qualification.current_build",
                          return_value={"product_version": "test", "build_version": "test"}):
                provisioning_verifier = SystemSSHProvisioningVerifier(allowed_signers_path=allowed,
                    allowed_signers_sha256=hashlib.sha256(allowed.read_bytes()).hexdigest(), scratch_directory=work)
                authority = LocalCryptoKitQualificationAuthority(work / "qualification.sqlite3",
                    qualification_record=provisioned_record, executable=executable, verifier=provisioning_verifier)
                key = CryptoKitEd25519Key(public_key_path=public, public_key_sha256=hashlib.sha256(public.read_bytes()).hexdigest(), private_key_path=private,
                    executable=executable, executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
                with patch.object(provisioning_verifier, "public_key", key.public_key):
                    with self.assertRaises(AuthorityError):
                        QualifiedCryptoKitEd25519Key(qualification_record=provisioned_record,
                            qualification_verifier=provisioning_verifier, admit_qualification=authority.admit,
                            public_key_path=public, public_key_sha256=hashlib.sha256(public.read_bytes()).hexdigest(),
                            private_key_path=private, executable=executable,
                            executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
                qualified = QualifiedCryptoKitEd25519Key(qualification_record=provisioned_record,
                    qualification_verifier=provisioning_verifier, admit_qualification=authority.admit,
                    public_key_path=public,
                    public_key_sha256=hashlib.sha256(public.read_bytes()).hexdigest(), private_key_path=private,
                    executable=executable, executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
                signature = key.sign(b"exact signed data")
                self.assertTrue(original.verify(b"exact signed data", signature))
                self.assertTrue(key.verify(b"exact signed data", original.sign(b"exact signed data")))
                self.assertTrue(original.verify(b"qualified data", qualified.sign(b"qualified data")))
                with patch("ub_execute.context_bundle.cryptokit_signer.time.time", return_value=claims["expires_at"]):
                    with self.assertRaises(AuthorityError):
                        qualified.sign(b"expired qualification")
                authority.revoke()
                with self.assertRaises(AuthorityError):
                    qualified.sign(b"revoked qualification")
                self.assertFalse(key.verify(b"different data", signature))
                with self.assertRaises(AuthorityError):
                    CryptoKitEd25519Key(public_key_path=public, public_key_sha256="0" * 64,
                        executable=executable, executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
                other = work / "other.pem"
                subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(other)],
                               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                other.chmod(0o600)
                with self.assertRaises(AuthorityError):
                    CryptoKitEd25519Key(public_key_path=public,
                        public_key_sha256=hashlib.sha256(public.read_bytes()).hexdigest(), private_key_path=other,
                        executable=executable, executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
                os.link(executable, work / "signer-alias")
                with self.assertRaises(AuthorityError):
                    key.sign(b"exact signed data")


if __name__ == "__main__":
    unittest.main()
