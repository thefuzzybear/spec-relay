"""Fail-closed tests for Docker result cleanup recovery."""

import os
from pathlib import Path
import tempfile
import unittest
import json
import socket
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.host_check_runner import HostIsolatedCheckRunner


class HostCheckRunnerRecoveryTests(unittest.TestCase):
    def test_socket_acl_inspection_fails_closed_if_platform_api_is_missing(self):
        from ub_execute.context_bundle.host_check_runner import _require_socket_no_acl

        with self.assertRaisesRegex(AuthorityError, "cannot inspect Docker socket ACLs"):
            _require_socket_no_acl(SimpleNamespace(), Path("/tmp/socket"))

    @unittest.skipUnless(sys.platform == "darwin", "Requires Darwin Unix peer credentials.")
    def test_socket_peer_uses_supported_darwin_credentials(self):
        from ub_execute.context_bundle.host_check_runner import _verify_docker_socket

        parent = next((item for item in (Path.cwd(), *Path.cwd().parents)
                       if len(str(item)) <= 40 and os.access(item, os.W_OK)), None)
        if parent is None:
            self.skipTest("A short writable socket directory is unavailable.")
        with tempfile.TemporaryDirectory(prefix="peer-", dir=parent) as directory:
            path = Path(directory) / "daemon.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(server.close)
            try:
                server.bind(str(path))
            except PermissionError:
                self.skipTest("The sandbox does not allow local Unix sockets.")
            os.chmod(path, 0o600)
            server.listen(2)
            # This test covers peer credentials; production ACL checks remain separate.
            with patch("ub_execute.context_bundle.protected_workspace._require_no_acl"):
                identity = _verify_docker_socket(path, os.geteuid())
                with patch("ub_execute.context_bundle.local_authority._peer_uid", return_value=os.geteuid() + 1):
                    with self.assertRaises(AuthorityError):
                        _verify_docker_socket(path, os.geteuid())
                result = subprocess.run(["/bin/chmod", "+a", "everyone allow read", str(path)],
                                        capture_output=True, check=False)
                self.assertEqual(0, result.returncode)
                with self.assertRaisesRegex(AuthorityError, "socket cannot have an extended ACL"):
                    _verify_docker_socket(path, os.geteuid())
            self.assertEqual(os.geteuid(), identity[2])

    def test_runner_does_not_execute_or_sign_without_host_daemon_admission(self):
        runner = object.__new__(HostIsolatedCheckRunner)
        runner.daemon_lease_client = None
        runner.runtime_identity = None
        with self.assertRaisesRegex(AuthorityError, "Qualified runtime and supervisor leases"):
            runner.run(None, None, "CHECK-1")
        runner._active_runtime_lease = None
        with self.assertRaisesRegex(AuthorityError, "bounded, protected runtime identity"):
            runner._save_result({"outcome": "passed"})
        with self.assertRaisesRegex(AuthorityError, "bounded, protected runtime identity"):
            runner.read_result("a" * 64)

    def test_result_read_requires_durable_supervisor_completion_receipt(self):
        runner = object.__new__(HostIsolatedCheckRunner)
        runner._check_runner_identity = lambda: None
        with self.assertRaisesRegex(AuthorityError, "completion receipt verifier"):
            runner.read_result("b" * 64)

    def test_lost_create_with_no_observed_container_keeps_durable_intent(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = object.__new__(HostIsolatedCheckRunner)
            runner.result_directory = Path(directory)
            name = "context-check-" + "a" * 32

            def docker_call(args, **_kwargs):
                if args[0] == "create":
                    raise TimeoutError("response lost")
                if args[:2] == ["ps", "-aq"]:
                    return b""
                raise AssertionError(args)

            runner._docker_call = docker_call
            with self.assertRaisesRegex(AuthorityError, "remains unresolved"):
                runner._create_named_container(name, ["create", "--name", name], timeout=1)
            intent = runner.result_directory / (".container-intent-" + name + ".json")
            self.assertTrue(intent.is_file())

    def test_cleanup_does_not_accept_daemon_error_as_absence(self):
        runner = object.__new__(HostIsolatedCheckRunner)
        runner._docker_raw = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=1, stderr=b"Cannot connect to Docker daemon", stdout=b"")
        with self.assertRaisesRegex(AuthorityError, "could not prove"):
            runner._assert_container_absent("a" * 64)

    def test_cleanup_accepts_only_explicit_missing_container_response(self):
        runner = object.__new__(HostIsolatedCheckRunner)
        runner._docker_raw = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=1, stderr=b"Error: No such container: " + b"a" * 64, stdout=b"")
        runner._assert_container_absent("a" * 64)
        runner._docker_raw = lambda *_args, **_kwargs: SimpleNamespace(
            returncode=1, stderr=b"error: no such object: " + b"a" * 64 + b"\n", stdout=b"[]\n")
        runner._assert_container_absent("a" * 64)
        for stderr, stdout in ((b"error: no such object: " + b"b" * 64, b"[]"),
                               (b"error: no such object: " + b"a" * 64, b"unexpected"),
                               (b"daemon failure; no such container", b"")):
            runner._docker_raw = lambda *_args, **_kwargs: SimpleNamespace(
                returncode=1, stderr=stderr, stdout=stdout)
            with self.assertRaises(AuthorityError):
                runner._assert_container_absent("a" * 64)

    def test_container_inspection_rejects_added_capability_and_persistent_log_driver(self):
        runner = object.__new__(HostIsolatedCheckRunner)
        image = "semgrep/semgrep@sha256:" + "a" * 64
        snapshot = Path("/Users/service/state/candidate")
        environment = {"HOME": "/tmp", "PATH": "/usr/bin", "TMPDIR": "/tmp"}
        config = {"runtime": {"image_ref": image, "executable": "/bin/sh"},
                  "argv": ["-c", "true"], "working_directory": "."}
        item = {
            "Image": "sha256:" + "b" * 64,
            "Config": {"Image": image, "User": "65532:65532", "Entrypoint": ["/bin/sh"],
                       "Cmd": ["-c", "true"], "WorkingDir": "/workspace",
                       "Healthcheck": {"Test": ["NONE"]},
                       "Env": [key + "=" + value for key, value in environment.items()],
                       "Volumes": None},
            "State": {"Status": "created"},
            "Mounts": [{"Type": "bind", "Source": str(snapshot), "Destination": "/workspace", "RW": False}],
            "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False,
                           "CapDrop": ["ALL"], "CapAdd": None, "SecurityOpt": ["no-new-privileges:true"],
                           "PidsLimit": 64, "Memory": 2 * 1024 * 1024 * 1024,
                           "NanoCpus": 2_000_000_000,
                           "Mounts": [{"Type": "bind", "Source": str(snapshot),
                                       "Target": "/workspace", "ReadOnly": True}],
                           "Binds": None, "Tmpfs": {"/tmp": "rw,nosuid,nodev,noexec,size=256m,mode=1777"},
                           "LogConfig": {"Type": "none"}, "PidMode": "", "IpcMode": "private",
                           "Devices": [], "DeviceRequests": None},
        }

        def set_response(value):
            def docker_call(args, **_kwargs):
                if args[0] == "inspect":
                    return json.dumps([value]).encode()
                return b'["name=seccomp,profile=builtin"] 29.6.2'
            runner._docker_call = docker_call

        set_response(item)
        observed = runner._verify_container_configuration("c" * 64, config, snapshot, environment,
                                                          "sha256:" + "b" * 64)
        self.assertEqual("builtin", observed["seccomp_profile"])
        for mutation in ("cap", "logs"):
            changed = json.loads(json.dumps(item))
            if mutation == "cap":
                changed["HostConfig"]["CapAdd"] = ["SYS_ADMIN"]
            else:
                changed["HostConfig"]["LogConfig"]["Type"] = "json-file"
            set_response(changed)
            with self.subTest(mutation=mutation), self.assertRaises(AuthorityError):
                runner._verify_container_configuration("c" * 64, config, snapshot, environment,
                                                       "sha256:" + "b" * 64)


if __name__ == "__main__":
    unittest.main()
