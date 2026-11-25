"""Opt-in tests for a second staged app in the isolated browser."""
import copy
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_bundle_core as _context_test_bootstrap  # noqa: F401
from test_docker_dashboard_browser import _Signer
from ub_execute.context_bundle.docker_dashboard_browser import fixture_manifest
from ub_execute.context_bundle.errors import ValidationError
from ub_execute.context_bundle.acceptance import WalkthroughProfileV1, make_walkthrough_start
from ub_execute.context_bundle.identity import canonical_json, sha256_bytes

_APP = '''import http.server, sys
class Handler(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  body = b"""<!doctype html><html><body><input id='name'><button id='show' onclick=\"document.querySelector('#result').textContent='Hello '+document.querySelector('#name').value\">Show</button><p id='result'></p></body></html>"""
  self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
http.server.HTTPServer(('127.0.0.1', int(sys.argv[-1])), Handler).serve_forever()
'''

@unittest.skipUnless(os.environ.get("UB_DOCKER_FIXTURE_TEST") == "1", "needs the pinned Docker image")
class StagedBrowserTest(unittest.TestCase):
    def test_staged_app_capture_and_tamper(self):
        root = Path(tempfile.mkdtemp(prefix="docker-staged-test-", dir=os.environ["UB_NATIVE_TEST_ROOT"]))
        source = root / "source"; source.mkdir(); (source / "app.py").write_text(_APP)
        docker = Path(os.environ["UB_DOCKER_PATH"]).resolve(strict=True)
        build = fixture_manifest(source, ("app.py",))
        from ub_execute.context_bundle.host_config import _compose_walkthrough
        config = {"artifact_directory": str(root / "artifacts"), "fixture_directory": str(root),
            "database_path": None, "base_url": "http://127.0.0.1:18090", "timeout": 10,
            "browser": {"backend": "docker-staged-v1", "docker_path": str(docker),
            "docker_sha256": hashlib.sha256(docker.read_bytes()).hexdigest(), "docker_host": os.environ["UB_DOCKER_HOST"],
            "seccomp_path": os.environ["UB_DOCKER_SECCOMP"], "fixture_source": str(source), "fixture_sha256": build,
            "output_directory": str(root / "output"), "source_files": ["app.py"], "script": "app.py", "script_args": [],
            "signing_public_key_path": "unused", "signing_public_key_sha256": "unused",
            "signing_private_key_path": "unused", "timeout": 25,
            "steps": {"greet": {"path": "/", "actions": [{"kind": "fill", "selector": "#name", "value": "Ada"},
                    {"kind": "click", "selector": "#show"}], "observe": {"selector": "#result", "text": "Hello Ada"}}}}}
        with patch("ub_execute.context_bundle.host_config._pinned"), \
             patch("ub_execute.context_bundle.host_config._read_file"), \
             patch("ub_execute.context_bundle.host_config.OpenSSLEd25519Key", return_value=_Signer()):
            adapter = _compose_walkthrough(config, "/unused")
        host = adapter.browser_host
        try:
            builds = {key: build for key in ("frontend_build_id", "backend_build_id", "fixture_build_id")}
            raw = {"profile_id": "staged-test", "criterion_ids": ["CRIT-1A"], "scenarios": [{
                "scenario_id": "SC-01", "criterion_ids": ["CRIT-1A"], "fixture_id": "staged", "role": "editor",
                **builds, "environment_sha256": "1" * 64, "starting_state_sha256": "2" * 64,
                "steps": [{"step_id": "greet", "required_sources": ["browser"], "expected": {"text": "Hello Ada"}}]}]}
            raw["profile_sha256"] = sha256_bytes(canonical_json(raw))
            profile = WalkthroughProfileV1.from_value(raw)
            start = make_walkthrough_start(run_id="run-staged", walkthrough_id="walk-staged", profile=profile,
                scenario_id="SC-01", candidate_commit="candidate-staged", source_fingerprint="3" * 64,
                runtime_sha256="4" * 64, environment_sha256="1" * 64, fixture_id="staged", role="editor",
                starting_state_sha256="2" * 64, build_ids=builds)
            observation = adapter.capture_browser(profile=profile, start=start, step_id="greet")
            proof = adapter.verify_observation(run_id=start["run_id"], walkthrough_id=start["walkthrough_id"],
                                               profile=profile, start=start, observation=observation)
            self.assertTrue(proof.binds(observation, start))
            self.assertEqual({"text": "Hello Ada"}, observation.actual)
            with self.assertRaises(ValidationError): adapter.capture_database()
            context = {"step_id": "greet", "build_sha256": build}
            capture = host.capture_step(context=context, timeout=10)
            self.assertTrue(host.verify_capture(evidence=capture, context=context))
            changed = copy.deepcopy(capture); changed["observation"]["text"] = "Hello Eve"
            self.assertFalse(host.verify_capture(evidence=changed, context=context))
            changed = dict(context, build_sha256="0" * 64)
            self.assertFalse(host.verify_capture(evidence=capture, context=changed))
            probe = host._docker("exec", host.container_id, "/usr/bin/python3", "-c",
                "import socket;s=socket.socket();s.settimeout(2);print(s.connect_ex(('1.1.1.1',443)))")
            self.assertNotEqual(0, int(probe))
            probe6 = host._docker("exec", host.container_id, "/usr/bin/python3", "-c",
                "import socket;s=socket.socket(socket.AF_INET6);s.settimeout(2);print(s.connect_ex(('2001:4860:4860::8888',443)))")
            self.assertNotEqual(0, int(probe6))
            (host.staged / "app.py").chmod(0o600)
            with (host.staged / "app.py").open("a") as output: output.write("\n# modified\n")
            with self.assertRaises(ValidationError): host.verify_capture(evidence=capture, context=context)
        finally:
            host.close()
