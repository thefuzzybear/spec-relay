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

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.host_daemon_lease import (
    HostDaemonLeaseClient, HostDaemonSupervisor, _RemoteDaemonLease, _check_group_socket_parent,
    _receive, _send, _socket_node_identity,
)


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
        def socket_node_only(path, uid):
            info = Path(path).lstat()
            if not info.st_mode & 0o170000 == 0o140000 or info.st_uid != uid:
                raise AuthorityError("The test child did not create the expected Unix socket.")
            return info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode), uid
        self.enterContext(patch(
            "ub_execute.context_bundle.host_check_runner._verify_docker_socket",
            side_effect=socket_node_only,
        ))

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
