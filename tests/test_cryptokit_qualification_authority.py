"""Test the qualification ledger's durable revocation fence."""

from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.cryptokit_qualification_authority import LocalCryptoKitQualificationAuthority
from ub_execute.context_bundle.errors import AuthorityError


class CryptoKitQualificationAuthorityTests(unittest.TestCase):
    def test_revocation_waits_for_held_operation_and_survives_restart(self):
        with tempfile.TemporaryDirectory(prefix="qualification-", dir=Path.cwd().parents[2]) as directory:
            state = Path(directory) / "state"
            state.mkdir(mode=0o700)
            record = {"claims": {"record": "fixture"}, "signature": "fixture"}
            claims = {"expires_at": time.time() + 60}
            with patch("ub_execute.context_bundle.host_planning_runtime._require_no_acl"), \
                    patch("ub_execute.context_bundle.cryptokit_qualification_authority.verify_qualification",
                          return_value=claims):
                authority = LocalCryptoKitQualificationAuthority(state / "qualifications.sqlite3",
                    qualification_record=record, executable="/fixture", verifier=object())
                started, finished, errors = threading.Event(), threading.Event(), []

                def revoke():
                    started.set()
                    try:
                        authority.revoke()
                    except Exception as exc:
                        errors.append(exc)
                    finally:
                        finished.set()

                with authority.admit(authority.digest) as lease:
                    thread = threading.Thread(target=revoke)
                    thread.start()
                    self.assertTrue(started.wait(2))
                    self.assertFalse(finished.wait(0.1))
                    self.assertTrue(lease.current())
                self.assertTrue(finished.wait(5))
                thread.join()
                self.assertEqual([], errors)
                self.assertFalse(lease.current())
                with self.assertRaises(AuthorityError):
                    with authority.admit(authority.digest):
                        self.fail("A revoked qualification cannot be admitted.")
                restarted = LocalCryptoKitQualificationAuthority(state / "qualifications.sqlite3",
                    qualification_record=record, executable="/fixture", verifier=object())
                with self.assertRaises(AuthorityError):
                    with restarted.admit(restarted.digest):
                        self.fail("Restart cannot restore a revoked qualification.")


if __name__ == "__main__":
    unittest.main()
