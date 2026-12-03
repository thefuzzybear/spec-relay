"""Real-process tests for supervisor-owned Unix daemon leases."""

import hashlib
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import threading
import unittest
import sys
from unittest.mock import patch
import fcntl
import base64
import shutil

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.host_daemon_lease import (
    HostDaemonLeaseClient, HostDaemonSupervisor, _DaemonLeaseBase, _RemoteDaemonLease,
    _check_group_socket_parent,
    _receive, _send, _socket_node_identity,
)
from ub_execute.context_bundle.identity import canonical_json, sha256_bytes
from ub_execute.context_bundle.local_authority import OpenSSLEd25519Key


class HostDaemonLeaseTests(unittest.TestCase):
    def setUp(self):
        # The workspace is inherited from the user's ACL-protected home. This
        # test qualifies real process/socket identity, not filesystem ACL policy.
        self.enterContext(patch(
            "ub_execute.context_bundle.host_planning_runtime._check_private_directory",
            return_value=(),
        ))
        self.enterContext(patch("ub_execute.context_bundle.protected_workspace._require_no_acl"))
        self.enterContext(patch("ub_execute.context_bundle.host_check_runner._require_socket_no_acl"))
        def socket_node_only(path, uid, *, socket_owner_uid=None, socket_group_gid=None,
                             expected_peer_uid=None, expected_peer_pid=None):
            info = Path(path).lstat()
            owner = uid if socket_owner_uid is None else socket_owner_uid
            if not info.st_mode & 0o170000 == 0o140000 or info.st_uid != owner:
                raise AuthorityError("The test child did not create the expected Unix socket.")
            peer_uid = owner if expected_peer_uid is None else expected_peer_uid
            peer_pid = os.getpid() if expected_peer_pid is None else expected_peer_pid
            return (info.st_dev, info.st_ino, info.st_uid, info.st_gid,
                    stat.S_IMODE(info.st_mode), str(info.st_ctime_ns), peer_uid, peer_pid)
        self.enterContext(patch(
            "ub_execute.context_bundle.host_check_runner._verify_docker_socket",
            side_effect=socket_node_only,
        ))

    def test_unqualified_production_admission_does_not_create_a_durable_marker(self):
        from threading import RLock

        with tempfile.TemporaryDirectory(prefix="dlu-", dir="/private/tmp") as directory:
            supervisor = object.__new__(HostDaemonSupervisor)
            supervisor._state_lock = RLock()
            supervisor._closing = False
            supervisor._test_only_same_uid = False
            supervisor.service_uid = os.geteuid()
            supervisor.host_service_uid = os.geteuid() + 101
            supervisor.agent_uid = os.geteuid() + 202
            supervisor._marker = Path(directory) / "lease.json"
            self.assertFalse(supervisor.production_qualified)
            with self.assertRaisesRegex(AuthorityError, "not production-qualified"):
                supervisor._handle_request(supervisor.host_service_uid, 10001, {
                    "operation": "acquire", "operation_id": "operation",
                    "request_sha256": "a" * 64,
                })
            self.assertFalse(os.path.lexists(supervisor._marker))

    def test_malformed_stage_success_marks_lease_uncertain_and_retains_fence(self):
        class MalformedResponseSocket:
            def __init__(self):
                self.closed = False

            def sendall(self, _value):
                pass

            def recv(self, _count):
                return b'{"ok":true,"result":null}\n'

            def close(self):
                self.closed = True

        lease = object.__new__(_DaemonLeaseBase)
        lease._token = "a" * 64
        lease._active = True
        lease._uncertain = False
        lease._stage_attempt = None
        lease.operation_id = "check-" + "a" * 32
        lease._connection = MalformedResponseSocket()
        with self.assertRaisesRegex(AuthorityError, "exact check result"):
            lease.stage_result("b" * 64, {"body": {}, "signature": "c" * 64})
        self.assertTrue(lease._uncertain)
        self.assertFalse(lease._active)
        self.assertTrue(lease._connection.closed)

    @unittest.skipUnless(sys.platform == "darwin", "Requires the qualified macOS process identity adapter.")
    def test_signed_result_transfer_is_authenticated_bound_and_idempotent(self):
        from ub_execute.context_bundle.cryptokit_signer import QualifiedCryptoKitEd25519Key
        from ub_execute.context_bundle.cryptokit_signer import _PUBLIC_PREFIX, _pem_key

        openssl = shutil.which("openssl")
        if openssl is None:
            self.skipTest("OpenSSL is required for the disposable Ed25519 test key.")
        supervisor = self._new_supervisor("result-transfer-")
        with tempfile.TemporaryDirectory(prefix="result-key-", dir="/private/tmp") as key_directory:
            key_root = Path(key_directory)
            os.chmod(key_root, 0o700)
            private, public = key_root / "private.pem", key_root / "public.pem"
            subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private)],
                           check=True, capture_output=True)
            private.chmod(0o600)
            subprocess.run([openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                           check=True, capture_output=True)
            signer = OpenSSLEd25519Key(public_key_path=public, private_key_path=private, openssl=openssl)
            verifier = OpenSSLEd25519Key(public_key_path=public, openssl=openssl)
            qualified_verifier = object.__new__(QualifiedCryptoKitEd25519Key)
            qualified_verifier.public_key = _pem_key(public.read_bytes(), b"PUBLIC KEY", _PUBLIC_PREFIX)
            qualified_verifier.private_key_path = None
            qualified_verifier.verify = verifier.verify
            pin = hashlib.sha256(_PUBLIC_PREFIX + qualified_verifier.public_key).hexdigest()
            result_directory = supervisor.state_directory / "provisional-check-results"
            # Reconfigure only this disposable test supervisor before any acquisition.
            from ub_execute.context_bundle.host_check_result import HostCheckResultStore
            result_directory.mkdir(mode=0o700)
            supervisor._result_store = HostCheckResultStore(
                result_directory, service_uid=os.geteuid(), verifier=qualified_verifier,
                public_key_sha256=pin)

            operation_id = "check-" + "a" * 32
            binding = {
                "schema": "context-check-daemon-operation-v1", "run_id": "run-1", "task_id": "task-1",
                "candidate_sha256": "1" * 64, "source_snapshot_sha256": "2" * 64,
                "check_id": "check-1", "plan_stream": "plan-1", "plan_sha256": "3" * 64,
                "catalog_sha256": "4" * 64, "check_sha256": "5" * 64,
                "execution_config_sha256": "6" * 64,
                "daemon_socket": str(supervisor.socket_path), "daemon_owner_uid": os.geteuid(),
                "daemon_socket_group_gid": None, "runtime_identity_sha256": "7" * 64,
            }
            request_sha = sha256_bytes(canonical_json(binding))
            lease = supervisor.acquire(operation_id, request_sha, request_binding=binding)
            self.addCleanup(lambda: lease.release() if lease._active else None)
            body = {
                "schema": "context-check-execution-result-v1", "operation_id": "check-" + "b" * 32,
                "run_id": "run-1", "task_id": "task-1", "check_id": "check-1",
                "plan_stream": "plan-1", "plan_sha256": "3" * 64, "catalog_sha256": "4" * 64,
                "check_sha256": "5" * 64, "candidate_sha256": "1" * 64,
                "source_snapshot_sha256": "2" * 64, "candidate_head_commit": "8" * 40,
                "candidate_tree_sha256": "9" * 64, "materialized_snapshot_sha256": "a" * 64,
                "execution_config_sha256": "6" * 64, "isolation_policy_sha256": "b" * 64,
                "image_ref": "image@sha256:" + "c" * 64, "image_digest": "c" * 64,
                "container_executable": "/bin/check", "container_executable_sha256": "d" * 64,
                "host_runtime_identity_sha256": "7" * 64, "daemon_operation_id": operation_id,
                "daemon_request_sha256": request_sha, "daemon_request_binding": binding,
                "daemon_pid": lease.daemon_pid, "daemon_uid": lease.daemon_uid,
                "daemon_config_sha256": lease.daemon_config_sha256,
                "daemon_socket_identity": list(lease.socket_identity),
                "effective_environment_sha256": "e" * 64, "verified_container_configuration": {},
                "exit_code": 0, "timed_out": False, "outcome": "passed",
                "stdout_sha256": "f" * 64, "stdout_bytes": 0,
                "stderr_sha256": "0" * 64, "stderr_bytes": 0,
                "started_at": 1.0, "finished_at": 2.0,
            }
            signature = base64.b64encode(signer.sign(canonical_json(body))).decode("ascii")
            envelope = {"body": body, "signature": signature}
            result_sha = sha256_bytes(canonical_json(body))
            operation_marker = __import__(
                "ub_execute.context_bundle.host_daemon_lease", fromlist=["_read_protected_json"]
            )._read_protected_json(supervisor._marker, os.geteuid())
            operation_record = {key: operation_marker[key] for key in (
                "operation_id", "request_sha256", "request_binding", "daemon_pid", "daemon_uid",
                "daemon_socket", "daemon_config_sha256", "daemon_socket_path", "daemon_socket_group_gid",
            )}
            other_private, other_public = key_root / "other.private.pem", key_root / "other.public.pem"
            subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(other_private)],
                           check=True, capture_output=True)
            other_private.chmod(0o600)
            subprocess.run([openssl, "pkey", "-in", str(other_private), "-pubout", "-out", str(other_public)],
                           check=True, capture_output=True)
            wrong_signer = OpenSSLEd25519Key(public_key_path=other_public,
                                             private_key_path=other_private, openssl=openssl)
            bad_signature = base64.b64encode(wrong_signer.sign(canonical_json(body))).decode("ascii")
            with self.assertRaisesRegex(AuthorityError, "signature does not match"):
                supervisor._result_store.stage(operation_record, result_sha,
                                               {"body": body, "signature": bad_signature})
            with self.assertRaisesRegex(ValidationError, "envelope schema"):
                supervisor._result_store.stage(operation_record, result_sha, {"body": body})
            oversized = dict(body, verified_container_configuration={"extra": "x" * 13_000})
            oversized_signature = base64.b64encode(signer.sign(canonical_json(oversized))).decode("ascii")
            with self.assertRaisesRegex(ValidationError, "size or digest"):
                supervisor._result_store.stage(
                    operation_record, sha256_bytes(canonical_json(oversized)),
                    {"body": oversized, "signature": oversized_signature})

            class DropOneResponse:
                def __init__(self, underlying):
                    self.underlying = underlying
                    self.drop = True

                def sendall(self, value):
                    return self.underlying.sendall(value)

                def recv(self, count):
                    value = self.underlying.recv(count)
                    if self.drop:
                        self.drop = False
                        raise ConnectionResetError("injected lost stage acknowledgement")
                    return value

                def close(self):
                    return self.underlying.close()

            with self.assertRaisesRegex(ValidationError, "frame limit"):
                lease.stage_result(result_sha, {"body": "x" * 20_000, "signature": ""})
            self.assertIsNone(lease._stage_attempt)
            lease._connection = DropOneResponse(lease._connection)
            first = lease.stage_result(result_sha, envelope)
            self.assertTrue(first["replayed"])
            retry = lease.stage_result(result_sha, envelope)
            self.assertTrue(retry["replayed"])

            changed = dict(body, outcome="failed", exit_code=1)
            changed_signature = base64.b64encode(signer.sign(canonical_json(changed))).decode("ascii")
            changed_envelope = {"body": changed, "signature": changed_signature}
            with self.assertRaisesRegex(AuthorityError, "identical signed envelope"):
                lease.stage_result(sha256_bytes(canonical_json(changed)), changed_envelope)
            with self.assertRaisesRegex(AuthorityError, "changed retry"):
                supervisor._result_store.stage(operation_record,
                                               sha256_bytes(canonical_json(changed)), changed_envelope)

            wrong_operation = dict(body, daemon_operation_id="check-" + "c" * 32)
            wrong_signature = base64.b64encode(signer.sign(canonical_json(wrong_operation))).decode("ascii")
            with self.assertRaisesRegex(AuthorityError, "exact supervisor operation"):
                supervisor._result_store.stage(
                    operation_record, sha256_bytes(canonical_json(wrong_operation)),
                    {"body": wrong_operation, "signature": wrong_signature})
            provisional = result_directory / (operation_id + ".json")
            self.assertTrue(provisional.is_file())
            lease.release()

            # If the same operation's endpoint identity changes after a lost
            # response, the client must stop and retain the durable fence.
            operation_id_2 = "check-" + "d" * 32
            lease_2 = supervisor.acquire(operation_id_2, request_sha, request_binding=binding)
            self.addCleanup(lambda: lease_2.release() if lease_2._active else None)
            body_2 = dict(body, operation_id="check-" + "e" * 32,
                          daemon_operation_id=operation_id_2)
            signature_2 = base64.b64encode(signer.sign(canonical_json(body_2))).decode("ascii")
            envelope_2 = {"body": body_2, "signature": signature_2}
            lease_2._connection = DropOneResponse(lease_2._connection)
            lease_2._lease_socket_identity = (0,)
            with self.assertRaisesRegex(AuthorityError, "socket identity changed"):
                lease_2.stage_result(sha256_bytes(canonical_json(body_2)), envelope_2)
            self.assertTrue(lease_2._uncertain)
            self.assertTrue((supervisor.state_directory / ".daemon-operation-lease.json").exists())
            with self.assertRaisesRegex(AuthorityError, "outcome is uncertain"):
                lease_2.release()
            self.assertTrue((supervisor.state_directory / ".daemon-operation-lease.json").exists())
            supervisor._marker.unlink()  # Test-only fixture cleanup after proving the held fence.

            operation_id_3 = "check-" + "f" * 32
            lease_3 = supervisor.acquire(operation_id_3, request_sha, request_binding=binding)
            body_3 = dict(body, operation_id="check-" + "1" * 32,
                          daemon_operation_id=operation_id_3)
            signature_3 = base64.b64encode(signer.sign(canonical_json(body_3))).decode("ascii")
            lease_3._token = "0" * 64  # Simulate a stale or changed lease token.
            with self.assertRaisesRegex(AuthorityError, "does not belong"):
                lease_3.stage_result(sha256_bytes(canonical_json(body_3)),
                                     {"body": body_3, "signature": signature_3})
            self.assertTrue(lease_3._uncertain)
            self.assertTrue((supervisor.state_directory / ".daemon-operation-lease.json").exists())
            supervisor._marker.unlink()  # Test-only fixture cleanup after proving the held fence.

            operation_id_4 = "check-" + "2" * 32
            lease_4 = supervisor.acquire(operation_id_4, request_sha, request_binding=binding)
            self.addCleanup(lambda: lease_4.release() if lease_4._active else None)
            body_4 = dict(body, operation_id="check-" + "3" * 32,
                          daemon_operation_id=operation_id_4)
            signature_4 = base64.b64encode(signer.sign(canonical_json(body_4))).decode("ascii")
            envelope_4 = {"body": body_4, "signature": signature_4}
            lease_4._connection = DropOneResponse(lease_4._connection)
            reconnect = lease_4._reconnect_same_supervisor

            def lose_retry_reply():
                reconnect()
                lease_4._connection = DropOneResponse(lease_4._connection)

            lease_4._reconnect_same_supervisor = lose_retry_reply
            with self.assertRaisesRegex(AuthorityError, "remains uncertain after one exact"):
                lease_4.stage_result(sha256_bytes(canonical_json(body_4)), envelope_4)
            self.assertTrue(lease_4._uncertain)
            self.assertFalse(lease_4._active)
            self.assertTrue((supervisor.state_directory / ".daemon-operation-lease.json").exists())
            supervisor._marker.unlink()  # Test-only fixture cleanup after proving the held fence.

    @unittest.skipUnless(sys.platform == "darwin", "Requires the qualified macOS process identity adapter.")
    def test_real_child_socket_lease_serializes_restart_and_is_not_production_qualification(self):
        executable = Path("/usr/bin/python3")
        executable_sha = hashlib.sha256(executable.read_bytes()).hexdigest()
        child_code = (
            "import os,socket,sys; p=sys.argv[1]; s=socket.socket(socket.AF_UNIX); "
            "s.bind(p); os.chmod(p,0o600); s.listen(8); "
            "exec('held=[]\\nwhile True:\\n c,_=s.accept()\\n held.append(c)')"
        )
        with tempfile.TemporaryDirectory(prefix="dls-", dir="/private/tmp") as directory:
            root = Path(directory)
            os.chmod(root, 0o700)
            supervisor = HostDaemonSupervisor(
                executable=executable,
                executable_sha256=executable_sha,
                socket_path=root / "daemon.sock",
                lease_socket_path=root / "lease.sock",
                state_directory=root,
                service_uid=os.geteuid(),
                host_service_uid=os.geteuid(),  # same-UID test only; not production qualification
                argv=("-c", child_code, "{socket}"),
                test_only_same_uid=True,
            )
            self.addCleanup(lambda: supervisor.close() if supervisor._server is not None else None)
            self.assertIs(supervisor.production_qualified, False)
            identity = supervisor._socket_identity
            self.assertEqual(supervisor._daemon.pid, identity[-1])
            test_lease = supervisor.acquire("test-operation", "f" * 64)
            self.assertNotIsInstance(test_lease, _RemoteDaemonLease)
            self.assertEqual("test_only_unqualified", test_lease.guarantee)
            self.assertTrue(test_lease.current())
            with self.assertRaisesRegex(AuthorityError, "operation lease is held"):
                supervisor.restart_daemon()
            test_lease.release()
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            connection.connect(str(root / "lease.sock"))
            _send(connection, {"operation": "acquire", "operation_id": "op-1",
                               "request_sha256": "a" * 64})
            response = _receive(connection)
            self.assertTrue(response["ok"])
            lease_token = response["result"]["token"]
            self.assertTrue((root / ".daemon-operation-lease.json").is_file())
            with self.assertRaisesRegex(AuthorityError, "operation lease is held"):
                supervisor.restart_daemon()
            _send(connection, {"operation": "current", "token": lease_token})
            self.assertTrue(_receive(connection)["result"]["current"])
            _send(connection, {"operation": "release", "token": lease_token})
            self.assertTrue(_receive(connection)["result"]["released"])
            connection.close()
            self.assertFalse((root / ".daemon-operation-lease.json").exists())
            supervisor.restart_daemon()
            self.assertNotEqual(supervisor._daemon.pid, identity[-1])
            supervisor.close()

    @unittest.skipUnless(sys.platform == "darwin", "Requires the qualified macOS process identity adapter.")
    def test_disconnected_client_leaves_a_durable_lease_and_blocks_restart(self):
        executable = Path("/usr/bin/python3")
        executable_sha = hashlib.sha256(executable.read_bytes()).hexdigest()
        child_code = (
            "import os,socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); "
            "os.chmod(sys.argv[1],0o600); s.listen(8); "
            "exec('held=[]\\nwhile True:\\n c,_=s.accept()\\n held.append(c)')"
        )
        with tempfile.TemporaryDirectory(prefix="dll-", dir="/private/tmp") as directory:
            root = Path(directory)
            os.chmod(root, 0o700)
            supervisor = HostDaemonSupervisor(
                executable=executable, executable_sha256=executable_sha,
                socket_path=root / "daemon.sock", lease_socket_path=root / "lease.sock",
                state_directory=root, service_uid=os.geteuid(), host_service_uid=os.geteuid(),
                argv=("-c", child_code, "{socket}"),
                test_only_same_uid=True,
            )
            try:
                connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                connection.connect(str(root / "lease.sock"))
                _send(connection, {"operation": "acquire", "operation_id": "op-loss",
                                  "request_sha256": "b" * 64})
                self.assertTrue(_receive(connection)["ok"])
                connection.close()  # Simulate lost client; no automatic expiry is allowed.
                self.assertTrue((root / ".daemon-operation-lease.json").is_file())
                with self.assertRaisesRegex(AuthorityError, "operation lease is held"):
                    supervisor.restart_daemon()
            finally:
                # A separate supervisor recovery is intentionally not provided here.
                marker = root / ".daemon-operation-lease.json"
                if marker.exists():
                    marker.unlink()
                supervisor.close()

    @unittest.skipUnless(sys.platform == "darwin", "Requires the qualified macOS process identity adapter.")
    def test_close_and_acquire_are_serialized(self):
        supervisor = self._new_supervisor("close-race-")
        entered_stop = threading.Event()
        release_stop = threading.Event()
        original_stop = supervisor._stop_lease_server

        def paused_stop():
            entered_stop.set()
            if not release_stop.wait(5):
                raise TimeoutError("test did not release close")
            original_stop()

        supervisor._stop_lease_server = paused_stop
        close_error = []

        def close_supervisor():
            try:
                supervisor.close()
            except BaseException as exc:
                close_error.append(exc)

        close_thread = threading.Thread(target=close_supervisor)
        close_thread.start()
        self.assertTrue(entered_stop.wait(5))
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.connect(str(supervisor.lease_socket_path))
        _send(connection, {"operation": "acquire", "operation_id": "op-race",
                           "request_sha256": "c" * 64})
        release_stop.set()
        close_thread.join(10)
        self.assertFalse(close_thread.is_alive())
        self.assertEqual([], close_error)
        try:
            response = _receive(connection)
        except AuthorityError:
            response = {"ok": False}
        finally:
            connection.close()
        self.assertFalse(response.get("ok") is True)
        self.assertFalse((supervisor.state_directory / ".daemon-operation-lease.json").exists())
        self.assertIsNone(supervisor._daemon)

    @unittest.skipUnless(sys.platform == "darwin", "Requires the qualified macOS process identity adapter.")
    def test_lease_server_start_failure_cleans_child_socket_and_lock(self):
        executable = Path("/usr/bin/python3")
        executable_sha = hashlib.sha256(executable.read_bytes()).hexdigest()
        child_code = (
            "import os,socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); "
            "os.chmod(sys.argv[1],0o600); s.listen(8); "
            "exec('held=[]\\nwhile True:\\n c,_=s.accept()\\n held.append(c)')"
        )
        with tempfile.TemporaryDirectory(prefix="dlf-", dir="/private/tmp") as directory:
            root = Path(directory)
            os.chmod(root, 0o700)
            children = []
            real_popen = subprocess.Popen

            def capture_child(*args, **kwargs):
                child = real_popen(*args, **kwargs)
                children.append(child)
                return child

            with patch("ub_execute.context_bundle.host_daemon_lease.subprocess.Popen",
                       side_effect=capture_child), \
                 patch("ub_execute.context_bundle.host_daemon_lease.threading.Thread.start",
                       side_effect=RuntimeError("injected thread startup failure")):
                with self.assertRaisesRegex(RuntimeError, "thread startup failure"):
                    HostDaemonSupervisor(
                        executable=executable, executable_sha256=executable_sha,
                        socket_path=root / "daemon.sock", lease_socket_path=root / "lease.sock",
                        state_directory=root, service_uid=os.geteuid(),
                        host_service_uid=os.geteuid(), test_only_same_uid=True,
                        argv=("-c", child_code, "{socket}"),
                    )
            self.assertEqual(1, len(children))
            self.assertIsNotNone(children[0].poll())
            self.assertFalse((root / "daemon.sock").exists())
            self.assertFalse((root / "lease.sock").exists())
            lock_fd = os.open(root / ".daemon-supervisor.lock", os.O_RDWR)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(lock_fd)

    @unittest.skipUnless(sys.platform == "darwin", "Requires the qualified macOS process identity adapter.")
    def test_partial_bind_failure_unlinks_only_its_lease_socket(self):
        executable = Path("/usr/bin/python3")
        executable_sha = hashlib.sha256(executable.read_bytes()).hexdigest()
        child_code = (
            "import os,socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); "
            "os.chmod(sys.argv[1],0o600); s.listen(8); "
            "exec('held=[]\\nwhile True:\\n c,_=s.accept()\\n held.append(c)')"
        )
        with tempfile.TemporaryDirectory(prefix="dlb-", dir="/private/tmp") as directory:
            root = Path(directory)
            os.chmod(root, 0o700)
            with patch("ub_execute.context_bundle.host_daemon_lease._socket_node_identity",
                       side_effect=AuthorityError("injected post-bind validation failure")):
                with self.assertRaisesRegex(AuthorityError, "post-bind validation"):
                    HostDaemonSupervisor(
                        executable=executable, executable_sha256=executable_sha,
                        socket_path=root / "daemon.sock", lease_socket_path=root / "lease.sock",
                        state_directory=root, service_uid=os.geteuid(), host_service_uid=os.geteuid(),
                        test_only_same_uid=True, argv=("-c", child_code, "{socket}"),
                    )
            self.assertFalse((root / "lease.sock").exists())
            self.assertFalse((root / "daemon.sock").exists())

    def test_host_agent_supervisor_uid_separation_and_unqualified_client_rejection(self):
        supervisor = object.__new__(HostDaemonSupervisor)
        supervisor.host_service_uid = 4101
        supervisor.agent_uid = 4102
        supervisor._test_only_same_uid = False
        self.assertEqual({4101}, supervisor._allowed_worker_uids())
        with self.assertRaisesRegex(AuthorityError, "unauthorized peer"):
            supervisor._handle_request(4102, 9001, {
                "operation": "acquire", "operation_id": "agent", "request_sha256": "d" * 64,
            })
        self.assertIs(supervisor.production_qualified, False)
        client = HostDaemonLeaseClient(
            "/does/not/need/to/exist", service_uid=os.geteuid(),
            host_service_uid=os.geteuid(), expected_supervisor_pid=os.getpid(),
            allow_unqualified_test=False,
        )
        with self.assertRaisesRegex(AuthorityError, "separate trusted host service UID"):
            client.acquire("operation", "e" * 64)
        executable = Path("/usr/bin/python3")
        with self.assertRaisesRegex(AuthorityError, "cannot authorize a cross-UID"):
            HostDaemonSupervisor(
                executable=executable,
                executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest(),
                socket_path="/tmp/daemon.sock", lease_socket_path="/tmp/lease.sock",
                state_directory="/tmp/state", service_uid=os.geteuid(),
                host_service_uid=os.geteuid() + 100, host_service_gid=os.getegid(),
                agent_uid=os.geteuid() + 200, test_only_same_uid=True,
            )
        with self.assertRaisesRegex(AuthorityError, "cannot be used for a cross-UID"):
            HostDaemonLeaseClient(
                "/tmp/lease.sock", service_uid=os.geteuid(),
                host_service_uid=os.geteuid() + 100,
                expected_supervisor_pid=os.getpid(), host_service_gid=os.getegid(),
                allow_unqualified_test=True,
            )

    def test_group_socket_pattern_requires_exact_parent_and_node_permissions(self):
        with tempfile.TemporaryDirectory(prefix="dgp-", dir="/private/tmp") as directory:
            parent = Path(directory)
            os.chown(parent, -1, os.getegid())
            os.chmod(parent, 0o710)
            with patch("ub_execute.context_bundle.protected_workspace._require_no_acl"), \
                 patch("ub_execute.context_bundle.host_event_store_ipc._require_no_acl"):
                _check_group_socket_parent(parent, os.geteuid(), os.getegid())
                with self.assertRaisesRegex(AuthorityError, "service-owned mode 0710"):
                    _check_group_socket_parent(parent, os.geteuid(), os.getegid() + 1)
                os.chmod(parent, 0o700)
                with self.assertRaisesRegex(AuthorityError, "service-owned mode 0710"):
                    _check_group_socket_parent(parent, os.geteuid(), os.getegid())
                os.chmod(parent, 0o710)
                with patch("ub_execute.context_bundle.host_event_store_ipc._require_no_acl",
                           side_effect=AuthorityError("test ACL present")):
                    with self.assertRaisesRegex(AuthorityError, "test ACL present"):
                        _check_group_socket_parent(parent, os.geteuid(), os.getegid())
                path = parent / "lease.sock"
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    server.bind(str(path))
                    os.chown(path, -1, os.getegid(), follow_symlinks=False)
                    os.chmod(path, 0o660, follow_symlinks=False)
                    identity = _socket_node_identity(path, os.geteuid(), os.getegid())
                    self.assertEqual(os.getegid(), identity[3])
                    self.assertEqual(0o660, stat.S_IMODE(identity[4]))
                    os.chmod(path, 0o666, follow_symlinks=False)
                    with self.assertRaisesRegex(AuthorityError, "unsafe owner or mode"):
                        _socket_node_identity(path, os.geteuid(), os.getegid())
                finally:
                    server.close()

    def _new_supervisor(self, prefix):
        executable = Path("/usr/bin/python3")
        executable_sha = hashlib.sha256(executable.read_bytes()).hexdigest()
        child_code = (
            "import os,socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); "
            "os.chmod(sys.argv[1],0o600); s.listen(8); "
            "exec('held=[]\\nwhile True:\\n c,_=s.accept()\\n held.append(c)')"
        )
        temporary = tempfile.TemporaryDirectory(prefix=prefix, dir="/private/tmp")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        os.chmod(root, 0o700)
        supervisor = HostDaemonSupervisor(
            executable=executable, executable_sha256=executable_sha,
            socket_path=root / "daemon.sock", lease_socket_path=root / "lease.sock",
            state_directory=root, service_uid=os.geteuid(), host_service_uid=os.geteuid(),
            test_only_same_uid=True, argv=("-c", child_code, "{socket}"),
        )
        self.addCleanup(lambda: supervisor.close() if supervisor._server is not None else None)
        return supervisor


if __name__ == "__main__":
    unittest.main()
