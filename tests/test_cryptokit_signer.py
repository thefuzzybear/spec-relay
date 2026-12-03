"""Exercise the native CryptoKit adapter with disposable host keys."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.cryptokit_signer import CryptoKitEd25519Key
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.local_authority import OpenSSLEd25519Key


class CryptoKitSignerTests(unittest.TestCase):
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
            subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            private.chmod(0o600)
            subprocess.run([openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            original = OpenSSLEd25519Key(public_key_path=public, private_key_path=private, openssl=openssl)
            with patch("ub_execute.context_bundle.host_planning_runtime._require_no_acl"), \
                    patch("ub_execute.context_bundle.cryptokit_signer._require_no_acl"):
                key = CryptoKitEd25519Key(public_key_path=public, public_key_sha256=hashlib.sha256(public.read_bytes()).hexdigest(), private_key_path=private,
                    executable=executable, executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest())
                signature = key.sign(b"exact signed data")
                self.assertTrue(original.verify(b"exact signed data", signature))
                self.assertTrue(key.verify(b"exact signed data", original.sign(b"exact signed data")))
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
