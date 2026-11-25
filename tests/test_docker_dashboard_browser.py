"""Opt-in integration test for the isolated dashboard fixture."""
import copy
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import test_bundle_core as _context_test_bootstrap  # noqa: F401

from ub_execute.context_bundle.docker_dashboard_browser import (
    DockerDashboardBrowserHost, DockerDashboardObservationAdapter, fixture_manifest,
)

FIXTURE = Path(__file__).parent / "fixtures/context_app/task_status_dashboard"
SPEC = importlib.util.spec_from_file_location("docker_test_dashboard", FIXTURE / "server.py")
SERVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SERVER)


class _Signer:
    def sign(self, value):
        return hmac.new(b"synthetic-fixture-key", value, hashlib.sha256).digest()

    def verify(self, value, signature):
        return hmac.compare_digest(self.sign(value), signature)


@unittest.skipUnless(os.environ.get("UB_DOCKER_FIXTURE_TEST") == "1", "needs the pinned Docker fixture")
class DockerDashboardIntegrationTests(unittest.TestCase):
    def test_capture_update_and_reject_tampering(self):
        root = Path(tempfile.mkdtemp(prefix="docker-dashboard-test-", dir=os.environ["UB_NATIVE_TEST_ROOT"]))
        docker = Path(os.environ["UB_DOCKER_PATH"]).resolve(strict=True)
        host = DockerDashboardBrowserHost(docker=docker,
            docker_sha256=hashlib.sha256(docker.read_bytes()).hexdigest(), docker_host=os.environ["UB_DOCKER_HOST"],
            seccomp=os.environ["UB_DOCKER_SECCOMP"], fixture_source=FIXTURE,
            fixture_sha256=fixture_manifest(FIXTURE), fixture_directory=root,
            database_path=root / "database" / "tasks.sqlite", base_url="http://127.0.0.1:18089",
            step_titles={"create": "Synthetic isolated task"}, step_statuses={"create": "done"},
            signer=_Signer(), timeout=25)
        try:
            host.start()
            from ub_execute.context_bundle.host_config import _compose_walkthrough
            config = {"artifact_directory": str(root / "artifacts"), "fixture_directory": str(root),
                "database_path": str(host.database_path), "base_url": "http://127.0.0.1:18089", "timeout": 5,
                "browser": {"backend": "docker-fixture-v1", "docker_path": str(docker),
                    "docker_sha256": host.executable_sha256, "docker_host": host.docker_host,
                    "seccomp_path": str(host.seccomp), "fixture_source": str(FIXTURE),
                    "fixture_sha256": host.fixture_sha256, "step_titles": host.step_titles,
                    "step_statuses": host.step_statuses, "signing_public_key_path": "unused-public",
                    "signing_public_key_sha256": "unused-pin", "signing_private_key_path": "unused-private", "timeout": 25}}
            with patch("ub_execute.context_bundle.host_config._pinned"), \
                 patch("ub_execute.context_bundle.host_config._read_file"), \
                 patch("ub_execute.context_bundle.host_config.OpenSSLEd25519Key", return_value=_Signer()), \
                 patch("ub_execute.context_bundle.docker_dashboard_browser.DockerDashboardBrowserHost", return_value=host):
                adapter = _compose_walkthrough(config, "/unused/openssl")
            self.assertIsInstance(adapter, DockerDashboardObservationAdapter)
            self.assertEqual(SERVER.build_info(), adapter._read_build_info())
            context = {"step_id": "create", "role": "editor", "build_ids": SERVER.build_info()}
            capture = host.capture_step(context=context, timeout=10)
            self.assertEqual({"title": "Synthetic isolated task", "status": "done"}, capture["actual"])
            self.assertEqual(["POST", "PATCH"], [item["method"] for item in capture["responses"]])
            self.assertTrue(host.verify_capture(evidence=capture, context=context))
            self.assertEqual(capture["actual"], adapter._verify_browser_artifact(capture, context)[2])
            with sqlite3.connect(host.database_path) as database:
                row = database.execute("SELECT title, status FROM tasks WHERE title = ?", ("Synthetic isolated task",)).fetchone()
            self.assertEqual(("Synthetic isolated task", "done"), row)
            changed = copy.deepcopy(capture)
            changed["actual"]["status"] = "open"
            self.assertFalse(host.verify_capture(evidence=changed, context=context))
            changed = copy.deepcopy(capture)
            changed["host_attestation"]["container_id"] = "0" * 64
            self.assertFalse(host.verify_capture(evidence=changed, context=context))
            changed = copy.deepcopy(context)
            changed["build_ids"]["fixture_build_id"] = "0" * 64
            self.assertFalse(host.verify_capture(evidence=capture, context=changed))
            probe = host._docker("exec", host.container_id, "/usr/bin/python3", "-c",
                "import socket; s=socket.socket(); s.settimeout(2); "
                "r=s.connect_ex(('1.1.1.1',443)); print(r); s.close()")
            self.assertNotEqual(0, int(probe))
            probe6 = host._docker("exec", host.container_id, "/usr/bin/python3", "-c",
                "import socket; s=socket.socket(socket.AF_INET6); s.settimeout(2); "
                "r=s.connect_ex(('2001:4860:4860::8888',443)); print(r); s.close()")
            self.assertNotEqual(0, int(probe6))
            with sqlite3.connect(host.database_path) as database:
                database.execute("UPDATE tasks SET status = 'open' WHERE title = ?", ("Synthetic isolated task",))
            self.assertFalse(host.verify_capture(evidence=capture, context=context))
            staged = host.staged / "seed.json"
            staged.chmod(0o600)
            with staged.open("ab") as stream: stream.write(b" ")
            from ub_execute.context_bundle.errors import ValidationError
            with self.assertRaises(ValidationError):
                host.verify_capture(evidence=capture, context=context)
            container_id = host.container_id
            real_docker = host._docker
            def fail_stop(*args, **kwargs):
                if args[0] == "stop": raise ValidationError("Synthetic stop failure.")
                return real_docker(*args, **kwargs)
            with patch.object(host, "_docker", side_effect=fail_stop):
                with self.assertRaises(ValidationError): host.close()
            host.container_id = None
            host.close()
            info = json.loads(real_docker("inspect", container_id))[0]
            self.assertFalse(info["State"]["Running"])
        finally:
            host.close()

    def test_lost_create_result_stops_owned_container_by_name(self):
        from ub_execute.context_bundle.errors import ValidationError
        root = Path(tempfile.mkdtemp(prefix="docker-dashboard-fail-", dir=os.environ["UB_NATIVE_TEST_ROOT"]))
        docker = Path(os.environ["UB_DOCKER_PATH"]).resolve(strict=True)
        host = DockerDashboardBrowserHost(docker=docker,
            docker_sha256=hashlib.sha256(docker.read_bytes()).hexdigest(), docker_host=os.environ["UB_DOCKER_HOST"],
            seccomp=os.environ["UB_DOCKER_SECCOMP"], fixture_source=FIXTURE,
            fixture_sha256=fixture_manifest(FIXTURE), fixture_directory=root,
            database_path=root / "database" / "tasks.sqlite", base_url="http://127.0.0.1:18089",
            step_titles={"create": "Synthetic isolated task"}, signer=_Signer(), timeout=25)
        with patch.object(host, "_executable_hash", side_effect=[host.executable_sha256, "0" * 64]), \
             patch.object(host, "_docker", return_value=b'[{"Architecture":"arm64","Id":"fixture"}]') as command:
            with self.assertRaises(ValidationError): host._start()
            self.assertEqual(1, command.call_count)
        self.assertFalse(host._launch_attempted)
        real_docker = host._docker
        def lost_result(*args, **kwargs):
            result = real_docker(*args, **kwargs)
            if args[0] == "create":
                container_id = result.decode().strip()
                real_docker("start", container_id)
                state = json.loads(real_docker("inspect", container_id))[0]["State"]
                self.assertTrue(state["Running"])
                raise ValidationError("Synthetic lost create result.")
            return result
        with patch.object(host, "_docker", side_effect=lost_result):
            with self.assertRaises(ValidationError): host.start()
        self.assertIsNone(host.container_id)
        info = json.loads(real_docker("inspect", host.container_name))[0]
        self.assertFalse(info["State"]["Running"])
        self.assertEqual(host.instance_id, info["Config"]["Labels"]["ub.spec-relay.instance"])
