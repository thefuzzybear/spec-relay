"""Integration checks for host-captured dashboard walkthrough evidence."""

from dataclasses import replace
import base64
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import sqlite3
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
import threading
import unittest

import test_bundle_core as _context_test_bootstrap  # noqa: F401

from ub_execute.context_bundle.acceptance import (
    WalkthroughProfileV1, app_completion_blockers, finish_walkthrough,
    make_walkthrough_start,
)
from ub_execute.context_bundle.errors import ValidationError
from ub_execute.context_bundle.identity import canonical_json, sha256_bytes
from ub_execute.context_bundle.walkthrough_artifacts import TaskDashboardObservationAdapter


FIXTURE = Path(__file__).parent / "fixtures/context_app/task_status_dashboard"
SERVER_SPEC = importlib.util.spec_from_file_location("task_status_dashboard_fixture", FIXTURE / "server.py")
SERVER = importlib.util.module_from_spec(SERVER_SPEC)
SERVER_SPEC.loader.exec_module(SERVER)


def _sha(value):
    return hashlib.sha256(value).hexdigest()


class BrowserCleanupTests(unittest.TestCase):
    def test_failed_process_termination_keeps_handle_and_closes_proxy(self):
        from unittest.mock import Mock, patch
        from ub_execute.context_bundle.dashboard_browser_host import IsolatedDashboardBrowserHost

        host = object.__new__(IsolatedDashboardBrowserHost)
        host._lock = threading.RLock()
        host._input = host._output = None
        host.process = Mock(pid=12345)
        host.process.poll.return_value = None
        process = host.process
        proxy = host.network_proxy = Mock()
        with patch("ub_execute.context_bundle.dashboard_browser_host.os.killpg", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                host.close()
        self.assertIs(host.process, process)
        self.assertIsNone(host.network_proxy)
        proxy.close.assert_called_once_with()

    def test_failed_group_signal_accepts_only_confirmed_process_exit(self):
        from unittest.mock import Mock, patch
        from ub_execute.context_bundle.dashboard_browser_host import IsolatedDashboardBrowserHost

        host = object.__new__(IsolatedDashboardBrowserHost)
        host._lock = threading.RLock()
        host._input = host._output = None
        host.process = Mock(pid=12345)
        host.process.poll.return_value = None
        proxy = host.network_proxy = Mock()
        with patch("ub_execute.context_bundle.dashboard_browser_host.os.killpg",
                   side_effect=[PermissionError(), ProcessLookupError()]):
            host.close()
        self.assertIsNone(host.process)
        self.assertIsNone(host.network_proxy)
        proxy.close.assert_called_once_with()

    def test_exited_leader_does_not_hide_a_remaining_process_group(self):
        from unittest.mock import Mock, patch
        from ub_execute.context_bundle.dashboard_browser_host import IsolatedDashboardBrowserHost

        for leader_running in (False, True):
            with self.subTest(leader_running=leader_running):
                host = object.__new__(IsolatedDashboardBrowserHost)
                host._lock = threading.RLock()
                host._input = host._output = None
                host.process = Mock(pid=12345)
                host.process.poll.return_value = None if leader_running else 0
                process = host.process
                proxy = host.network_proxy = Mock()
                with patch("ub_execute.context_bundle.dashboard_browser_host.os.killpg"):
                    with self.assertRaisesRegex(ValidationError, "process group is still active"):
                        host.close()
                self.assertIs(host.process, process)
                self.assertIsNone(host.network_proxy)
                proxy.close.assert_called_once_with()

    def test_cleanup_error_preserves_startup_error_as_cause(self):
        from unittest.mock import Mock
        from ub_execute.context_bundle.dashboard_browser_host import IsolatedDashboardBrowserHost
        host = object.__new__(IsolatedDashboardBrowserHost)
        host._start = Mock(side_effect=ValueError("startup failed"))
        host.close = Mock(side_effect=PermissionError("cleanup failed"))
        with self.assertRaises(PermissionError) as caught:
            host.start()
        self.assertIsInstance(caught.exception.__cause__, ValueError)

    def test_timeout_does_not_signal_group_after_leader_exit(self):
        from unittest.mock import Mock, patch
        from ub_execute.context_bundle.dashboard_browser_host import IsolatedDashboardBrowserHost
        host = object.__new__(IsolatedDashboardBrowserHost)
        host._lock = threading.RLock()
        host._input = host._output = None
        host.process = Mock(pid=12345)
        host.process.poll.side_effect = [None, 0]
        host.process.wait.side_effect = [subprocess.TimeoutExpired("browser", 3), 0]
        process = host.process
        host.network_proxy = Mock()
        with patch("ub_execute.context_bundle.dashboard_browser_host.os.killpg",
                   side_effect=[None, ProcessLookupError()]) as signal_group:
            host.close()
        process.kill.assert_not_called()
        self.assertEqual([signal.SIGTERM, 0], [call.args[1] for call in signal_group.call_args_list])


class DashboardWalkthroughArtifactIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="p5-walk-", dir="/private/tmp")
        self.root = Path(self.temp.name)
        self.db_path = self.root / "tasks.sqlite"
        self.server = SERVER.create_server("127.0.0.1", 0, database_path=self.db_path)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.artifact_dir = self.root / "artifacts"
        self.adapter = TaskDashboardObservationAdapter(
            artifact_directory=self.artifact_dir,
            fixture_directory=self.root, database_path=self.db_path,
            base_url=f"http://127.0.0.1:{self.server.server_address[1]}",
        )
        self.profile = self._profile()
        self.start = self._start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.temp.cleanup()

    def test_explicit_host_composition_captures_real_http_and_database(self):
        from ub_execute.context_bundle.host_config import _compose_walkthrough
        config = {"artifact_directory": str(self.artifact_dir), "fixture_directory": str(self.root),
                  "database_path": str(self.db_path), "base_url": self.adapter.base.geturl(),
                  "timeout": 3, "browser": None}
        self.adapter = _compose_walkthrough(config, "/unused/openssl")
        observations, proofs = self._capture()
        self.assertEqual(2, len(observations))
        self.assertEqual(2, len(proofs))
        self.assertIsNone(self.adapter.browser_host)
        with self.assertRaises(ValidationError):
            _compose_walkthrough({**config, "extra": True}, "/unused/openssl")

    def _profile(self, sources=("http", "database")):
        raw = {
            "profile_id": "owned-dashboard-observation-v1",
            "criterion_ids": ["CRIT-1A"],
            "scenarios": [{
                "scenario_id": "SC-01", "criterion_ids": ["CRIT-1A"],
                "fixture_id": "fixture-dashboard-v1", "role": "editor",
                **SERVER.build_info(),
                "environment_sha256": _sha(b"owned fixture environment"),
                "starting_state_sha256": self._starting_state_sha(),
                "steps": [{"step_id": "create-task", "required_sources": list(sources),
                           "expected": {"title": "Create integration task", "status": "open"}}],
            }],
        }
        raw["profile_sha256"] = sha256_bytes(canonical_json(raw))
        return WalkthroughProfileV1.from_value(raw)

    def _starting_state_sha(self):
        with sqlite3.connect(self.db_path) as db:
            db.row_factory = sqlite3.Row
            rows = [dict(row) for row in db.execute(
                "SELECT id,title,status,created_at,updated_at FROM tasks ORDER BY id",
            )]
        return sha256_bytes(canonical_json(rows))

    def _start(self):
        scenario = self.profile.scenario("SC-01")
        return make_walkthrough_start(
            run_id="run-p5-disposable", walkthrough_id="walk-p5-disposable",
            profile=self.profile, scenario_id="SC-01", candidate_commit="candidate-p5",
            source_fingerprint=_sha(b"candidate source"), runtime_sha256=_sha(b"runtime"),
            environment_sha256=scenario.environment_sha256, fixture_id=scenario.fixture_id,
            role=scenario.role, starting_state_sha256=scenario.starting_state_sha256,
            build_ids={key: getattr(scenario, key) for key in (
                "frontend_build_id", "backend_build_id", "fixture_build_id",
            )},
        )

    def _capture(self):
        http_observation = self.adapter.capture_http(
            profile=self.profile, start=self.start, step_id="create-task",
            method="POST", path="/api/tasks", payload={"title": "Create integration task"},
        )
        task_id = http_observation.actual["id"]
        database_observation = self.adapter.capture_database(
            profile=self.profile, start=self.start, step_id="create-task", task_id=task_id,
        )
        proofs = tuple(self.adapter.verify_observation(
            run_id=self.start["run_id"], walkthrough_id=self.start["walkthrough_id"],
            profile=self.profile, start=self.start, observation=item,
        ) for item in (http_observation, database_observation))
        return (http_observation, database_observation), proofs

    def test_live_http_and_read_only_database_artifacts_allow_one_p5_scenario(self):
        observations, proofs = self._capture()
        result = finish_walkthrough(
            self.profile, self.start, observations,
            candidate_commit=self.start["candidate_commit"],
            source_fingerprint=self.start["source_fingerprint"],
            runtime_sha256=self.start["runtime_sha256"],
            environment_sha256=self.start["environment_sha256"],
            fixture_id=self.start["fixture_id"], role=self.start["role"],
            build_ids=self.start["build_ids"], verified_evidence=proofs,
        )
        self.assertEqual("passed", result["status"])
        self.assertEqual((), app_completion_blockers(
            self.profile, (result,), candidate_commit=self.start["candidate_commit"],
            source_fingerprint=self.start["source_fingerprint"],
            runtime_sha256=self.start["runtime_sha256"],
        ))
        self.assertEqual(0o700, self.artifact_dir.stat().st_mode & 0o777)
        for observation in observations:
            self.assertEqual(0o600, (self.artifact_dir / (observation.artifact_sha256 + ".json")).stat().st_mode & 0o777)

    def test_caller_changes_and_artifact_changes_fail_verification(self):
        observations, _ = self._capture()
        original = observations[0]
        forged = replace(original, actual={**dict(original.actual), "title": "Caller claim"})
        with self.assertRaises(ValidationError):
            self.adapter.verify_observation(
                run_id=self.start["run_id"], walkthrough_id=self.start["walkthrough_id"],
                profile=self.profile, start=self.start, observation=forged,
            )

        artifact_path = self.artifact_dir / (original.artifact_sha256 + ".json")
        artifact_path.write_bytes(b"{}")
        with self.assertRaises(ValidationError):
            self.adapter.verify_observation(
                run_id=self.start["run_id"], walkthrough_id=self.start["walkthrough_id"],
                profile=self.profile, start=self.start, observation=original,
            )

    def test_database_change_after_capture_blocks_stale_evidence(self):
        observations, _ = self._capture()
        database_observation = observations[1]
        with sqlite3.connect(self.db_path) as db:
            db.execute("UPDATE tasks SET status='done' WHERE id=?", (database_observation.actual["id"],))
        with self.assertRaisesRegex(ValidationError, "database changed"):
            self.adapter.verify_observation(
                run_id=self.start["run_id"], walkthrough_id=self.start["walkthrough_id"],
                profile=self.profile, start=self.start, observation=database_observation,
            )

    def test_browser_source_is_not_claimed_without_browser_capture(self):
        profile = self._profile(sources=("http", "database", "browser"))
        start = self._start_for(profile)
        observations, proofs = self._capture_for(profile, start)
        result = finish_walkthrough(
            profile, start, observations,
            candidate_commit=start["candidate_commit"],
            source_fingerprint=start["source_fingerprint"], runtime_sha256=start["runtime_sha256"],
            environment_sha256=start["environment_sha256"], fixture_id=start["fixture_id"],
            role=start["role"], build_ids=start["build_ids"], verified_evidence=proofs,
        )
        self.assertEqual("blocked", result["status"])
        self.assertIn("create-task:missing_sources:browser", result["blockers"])

    def test_browser_capture_requires_verified_host_actions_and_exact_context(self):
        key = b"disposable-test-browser-host-key"
        origin = f"http://127.0.0.1:{self.server.server_address[1]}"

        class TestBrowserHost:
            """Test-only host; its evidence is not a real browser capture."""
            def capture_step(inner, *, context, timeout):
                body = {"version": 1, "context": context, "url": origin + "/",
                    "screenshot_base64": base64.b64encode(b"\x89PNG\r\n\x1a\nfixture").decode(),
                    "dom": "<main>Created integration task</main>",
                    "actions": [{"kind": "click", "target": "Create", "observed": "Task appeared"}],
                    "responses": [{"method": "POST", "url": origin + "/api/tasks", "status": 201,
                        "correlation_id": "fixture-correlation", "body_base64": base64.b64encode(b"{}").decode(),
                        "body_sha256": sha256_bytes(b"{}") }],
                    "actual": {"title": "Create integration task", "status": "open"},
                    "served_build_ids": dict(context["build_ids"])}
                body["host_attestation"] = {"signature": hmac.new(key, canonical_json(body), hashlib.sha256).hexdigest()}
                return body

            def verify_capture(inner, *, evidence, context):
                body = {name: value for name, value in evidence.items() if name != "host_attestation"}
                signature = evidence["host_attestation"].get("signature", "")
                return (body.get("context") == context and hmac.compare_digest(
                    signature, hmac.new(key, canonical_json(body), hashlib.sha256).hexdigest()))

        profile = self._profile(sources=("browser",))
        start = self._start_for(profile)
        with self.assertRaisesRegex(ValidationError, "trusted host"):
            self.adapter.capture_browser(profile=profile, start=start, step_id="create-task")
        self.adapter.browser_host = TestBrowserHost()
        observation = self.adapter.capture_browser(profile=profile, start=start, step_id="create-task")
        proof = self.adapter.verify_observation(run_id=start["run_id"], walkthrough_id=start["walkthrough_id"],
                                                 profile=profile, start=start, observation=observation)
        result = finish_walkthrough(profile, start, (observation,), candidate_commit=start["candidate_commit"],
            source_fingerprint=start["source_fingerprint"], runtime_sha256=start["runtime_sha256"],
            environment_sha256=start["environment_sha256"], fixture_id=start["fixture_id"], role=start["role"],
            build_ids=start["build_ids"], verified_evidence=(proof,))
        self.assertEqual("passed", result["status"])
        context = self.adapter._context(profile, start, "create-task", "browser")
        evidence = self.adapter.browser_host.capture_step(context=context, timeout=3)
        evidence["actions"][0]["observed"] = "Forged result"
        with self.assertRaisesRegex(ValidationError, "did not verify"):
            self.adapter._verify_browser_artifact(evidence, context)
        evidence = self.adapter.browser_host.capture_step(context=context, timeout=3)
        evidence["url"] = "http://127.0.0.1:1/"
        with self.assertRaisesRegex(ValidationError, "fixture origin"):
            self.adapter._verify_browser_artifact(evidence, context)
        from unittest.mock import patch
        with patch.object(self.adapter, "_read_build_info", return_value={key: "0" * 64 for key in start["build_ids"]}):
            with self.assertRaisesRegex(ValidationError, "build IDs changed"):
                self.adapter.verify_observation(run_id=start["run_id"], walkthrough_id=start["walkthrough_id"],
                                                profile=profile, start=start, observation=observation)
        self.adapter.browser_host = None
        with self.assertRaisesRegex(ValidationError, "trusted host"):
            self.adapter.verify_observation(run_id=start["run_id"], walkthrough_id=start["walkthrough_id"],
                                            profile=profile, start=start, observation=observation)

    @unittest.skipUnless(sys.platform == "darwin", "The isolated browser host requires macOS.")
    def test_real_isolated_chrome_captures_actions_response_dom_and_screenshot(self):
        from ub_execute.context_bundle.host_config import _compose_walkthrough
        chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        openssl = shutil.which("openssl")
        if not chrome.is_file() or not openssl:
            self.skipTest("The disposable browser test needs local Chrome and OpenSSL.")
        owned = Path(tempfile.mkdtemp(prefix="dashboard-browser-test-", dir="/private/tmp"))
        owned.chmod(0o700)
        private, public = owned / "test-key.pem", owned / "test-key.pub"
        subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private)],
                       check=True, capture_output=True)
        private.chmod(0o600)
        subprocess.run([openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                       check=True, capture_output=True)
        adapter = _compose_walkthrough({"artifact_directory": str(owned / "artifacts"),
            "fixture_directory": str(self.root), "database_path": str(self.db_path),
            "base_url": f"http://127.0.0.1:{self.server.server_address[1]}", "timeout": 10,
            "browser": {"executable_path": str(chrome), "executable_sha256": _sha(chrome.read_bytes()),
                "step_titles": {"create-task": "Create integration task"}, "signing_public_key_path": str(public),
                "signing_public_key_sha256": _sha(public.read_bytes()), "signing_private_key_path": str(private),
                "timeout": 20}}, openssl)
        host = adapter.browser_host
        self.assertIsNone(host.process)
        self.addCleanup(host.close)
        profile = self._profile(sources=("browser",))
        start = self._start_for(profile)
        try:
            observation = adapter.capture_browser(profile=profile, start=start, step_id="create-task")
        except ValidationError:
            log = host.profile_directory / "browser.stderr" if host.profile_directory else None
            if log is not None and log.exists() and "sandbox initialization failed: Operation not permitted" in log.read_text(errors="replace"):
                self.assertIsNone(host.process)
                self.assertIsNone(host.network_proxy)
                self.skipTest("Chrome cannot initialize its renderer sandbox under the required network sandbox.")
            raise
        proof = adapter.verify_observation(run_id=start["run_id"], walkthrough_id=start["walkthrough_id"],
                                                 profile=profile, start=start, observation=observation)
        self.assertEqual("Create integration task", observation.actual["title"])
        self.assertEqual("open", observation.actual["status"])
        self.assertTrue(proof.binds(observation, start))
        artifact = json.loads((owned / "artifacts" / (observation.artifact_sha256 + ".json")).read_text())
        evidence = artifact["source_evidence"]
        self.assertIn("Create integration task", evidence["dom"])
        self.assertEqual(201, evidence["responses"][0]["status"])
        self.assertTrue(base64.b64decode(evidence["screenshot_base64"]).startswith(b"\x89PNG"))
        evidence["actions"][0]["observed"] = "forged"
        self.assertFalse(host.verify_capture(evidence=evidence, context=evidence["context"]))
        session = next(iter(host._issued.values()))
        host._evaluate(session, "(document.querySelector('#tasks').replaceChildren(), true)")
        with self.assertRaisesRegex(ValidationError, "did not verify"):
            adapter.verify_observation(run_id=start["run_id"], walkthrough_id=start["walkthrough_id"],
                                            profile=profile, start=start, observation=observation)
        browser_pid = host.process.pid
        host.close()
        with self.assertRaises(ProcessLookupError):
            os.kill(browser_pid, 0)
        self.assertTrue(host.profile_directory.is_dir())
        with self.assertRaisesRegex(ValidationError, "not running"):
            adapter.verify_observation(run_id=start["run_id"], walkthrough_id=start["walkthrough_id"],
                                            profile=profile, start=start, observation=observation)

    @unittest.skipUnless(sys.platform == "darwin", "The network fence requires macOS.")
    def test_fixture_proxy_and_os_sandbox_block_other_local_services(self):
        from ub_execute.context_bundle.dashboard_browser_network import FixtureOnlyProxy
        received = []
        class OtherService(BaseHTTPRequestHandler):
            def do_GET(inner):
                received.append(inner.path)
                inner.send_response(200)
                inner.end_headers()
            def log_message(inner, *args): pass
        other = ThreadingHTTPServer(("127.0.0.1", 0), OtherService)
        thread = threading.Thread(target=other.serve_forever, daemon=True)
        thread.start()
        proxy = FixtureOnlyProxy("127.0.0.1", self.server.server_address[1]).start()
        try:
            for family, address in ((socket.AF_INET, "127.0.0.2"), (socket.AF_INET6, "::1")):
                with socket.socket(family, socket.SOCK_STREAM) as contender:
                    with self.assertRaises(OSError):
                        contender.bind((address, proxy.port))
            interface = subprocess.run(["/usr/sbin/ipconfig", "getifaddr", "en0"],
                                       capture_output=True, text=True, timeout=3).stdout.strip()
            if interface and not interface.startswith("127."):
                outsider = http.client.HTTPConnection(interface, proxy.port, timeout=2)
                try:
                    outsider.request("GET", f"http://127.0.0.1:{self.server.server_address[1]}/api/build-info")
                    self.assertEqual(403, outsider.getresponse().status)
                except OSError:
                    pass
                finally:
                    outsider.close()
            connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=3)
            connection.request("GET", f"http://127.0.0.1:{self.server.server_address[1]}/api/build-info")
            self.assertEqual(200, connection.getresponse().status)
            connection.close()
            connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=3)
            connection.request("GET", f"http://127.0.0.1:{other.server_address[1]}/private")
            self.assertEqual(403, connection.getresponse().status)
            connection.close()
            connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=3)
            connection.request("CONNECT", f"127.0.0.1:{other.server_address[1]}")
            self.assertEqual(403, connection.getresponse().status)
            connection.close()
            policy = ("(version 1)(allow default)(deny network-outbound)"
                      f"(allow network-outbound (remote ip \"localhost:{proxy.port}\"))")
            code = ("import http.client,socket,sys\n"
                    "for port in map(int,sys.argv[1:]):\n"
                    " try:\n  s=socket.create_connection(('127.0.0.1',port),timeout=2);s.close();print('allowed')\n"
                    " except OSError: print('denied')\n"
                    "c=http.client.HTTPConnection('127.0.0.1',int(sys.argv[1]),timeout=2)\n"
                    "c.request('GET','http://127.0.0.1:'+sys.argv[2]+'/private')\n"
                    "print('proxy='+str(c.getresponse().status));c.close()\n")
            result = subprocess.run(["/usr/bin/sandbox-exec", "-p", policy, sys.executable, "-c", code,
                str(proxy.port), str(other.server_address[1])], text=True, capture_output=True, timeout=10, check=True)
            self.assertEqual(["allowed", "denied", "proxy=403"], result.stdout.splitlines())
            self.assertEqual([], received)
        finally:
            proxy.close()
            other.shutdown()
            other.server_close()
            thread.join(timeout=3)

    def _start_for(self, profile):
        scenario = profile.scenario("SC-01")
        return make_walkthrough_start(
            run_id="run-p5-disposable", walkthrough_id="walk-p5-disposable",
            profile=profile, scenario_id="SC-01", candidate_commit="candidate-p5",
            source_fingerprint=_sha(b"candidate source"), runtime_sha256=_sha(b"runtime"),
            environment_sha256=scenario.environment_sha256, fixture_id=scenario.fixture_id,
            role=scenario.role, starting_state_sha256=scenario.starting_state_sha256,
            build_ids={key: getattr(scenario, key) for key in (
                "frontend_build_id", "backend_build_id", "fixture_build_id",
            )},
        )

    def _capture_for(self, profile, start):
        http_observation = self.adapter.capture_http(
            profile=profile, start=start, step_id="create-task", method="POST",
            path="/api/tasks", payload={"title": "Create integration task"},
        )
        database_observation = self.adapter.capture_database(
            profile=profile, start=start, step_id="create-task", task_id=http_observation.actual["id"],
        )
        observations = (http_observation, database_observation)
        proofs = tuple(self.adapter.verify_observation(
            run_id=start["run_id"], walkthrough_id=start["walkthrough_id"],
            profile=profile, start=start, observation=item,
        ) for item in observations)
        return observations, proofs


if __name__ == "__main__":
    unittest.main()
