"""Opt-in static build check for the unlaunched D-18B listener canary."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest


@unittest.skipUnless(sys.platform == "darwin" and os.environ.get("SPEC_RELAY_D18B_BUILD_TEST") == "1",
                     "The ad-hoc canary build test is opt-in on macOS.")
class D18BCanaryBuildTest(unittest.TestCase):
    def test_build_is_signed_without_launching_or_including_an_engine(self):
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run([sys.executable, str(root / "native/knowledge/app_sandbox_canary/build.py")],
                                cwd=root, capture_output=True, text=True, check=True, timeout=90)
        summary = json.loads(result.stdout)
        build = Path(summary["build"])
        receipt_path = build / (summary["receipt_sha256"] + ".json")
        raw = receipt_path.read_bytes()
        self.assertEqual(summary["receipt_sha256"], hashlib.sha256(raw).hexdigest())
        receipt = json.loads(raw)
        self.assertEqual("ad-hoc", receipt["signing"])
        self.assertEqual({"com.apple.security.app-sandbox": True}, receipt["entitlements"])
        self.assertFalse(receipt["launched"])
        self.assertFalse(receipt["engine_included"])
        self.assertEqual("not_admitted", receipt["qualification"])
        self.assertTrue(receipt["unsigned"])
        self.assertTrue(receipt["signed"])


if __name__ == "__main__":
    unittest.main()
