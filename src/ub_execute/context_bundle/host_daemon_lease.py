"""Supervisor-owned leases for one pinned Unix-socket daemon process.

This module provides lifecycle mechanics for an OS-provisioned host service.
It does not qualify Docker Desktop, a service UID, or a runtime installation.
The check runner remains disabled until deployment supplies those guarantees.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import grp
import pwd
import secrets
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import threading
import time

from .errors import AuthorityError, ValidationError
from .identity import canonical_json, sha256_bytes


_MAX_FRAME = 16 * 1024
_MAX_OPERATION_ID = 128
_LOCAL_SOCKET_TIMEOUT_SECONDS = 5.0


class HostDaemonSupervisor:
    """Launch a pinned helper and serialize its restart against client leases.

    The lease marker is durable and has no TTL. A lost client connection leaves
    the marker held. A supervisor restart that finds a marker fails closed and
    requires external recovery after the prior operation is fenced.
    """

    def __init__(self, *, executable, executable_sha256, socket_path,
                 lease_socket_path, state_directory, service_uid,
                 host_service_uid=None, host_service_gid=None, agent_uid=None, daemon_uid=None,
                 daemon_socket_group_gid=None, result_verifier=None,
                 result_public_key_sha256=None, argv=(), startup_timeout=10.0,
                 test_only_same_uid=False):
        if host_service_uid is None:
            host_service_uid = service_uid
        if daemon_uid is None:
            daemon_uid = service_uid
        if host_service_gid is None and host_service_uid == service_uid:
            host_service_gid = os.getegid()
        if (type(service_uid) is not int or service_uid <= 0
                or type(host_service_uid) is not int or host_service_uid < 0
                or type(host_service_gid) not in (int, type(None))
                or host_service_gid is not None and host_service_gid < 0
                or type(daemon_socket_group_gid) not in (int, type(None))
                or daemon_socket_group_gid is not None and daemon_socket_group_gid < 0
                or type(agent_uid) not in (int, type(None)) or agent_uid is not None and agent_uid < 0
                or type(daemon_uid) is not int or daemon_uid < 0
                or type(test_only_same_uid) is not bool
                or not isinstance(executable_sha256, str)
                or len(executable_sha256) != 64
                or any(char not in "0123456789abcdef" for char in executable_sha256)
                or not isinstance(argv, (tuple, list))
                or any(not isinstance(item, str) or "\0" in item for item in argv)
                or not isinstance(startup_timeout, (int, float)) or startup_timeout <= 0):
            raise ValidationError("The daemon supervisor configuration is invalid.")
        if os.geteuid() != service_uid or service_uid == 0:
            raise AuthorityError("The daemon supervisor must run as its non-root service UID.")
        if host_service_uid == service_uid and test_only_same_uid is not True:
            raise AuthorityError("Same-UID daemon leases are permitted only in explicit local tests.")
        if test_only_same_uid and host_service_uid != service_uid:
            raise AuthorityError("The same-UID test flag cannot authorize a cross-UID host client.")
        if agent_uid is None and test_only_same_uid is not True:
            raise AuthorityError("Production daemon supervision needs a configured untrusted agent UID.")
        if (agent_uid in {service_uid, host_service_uid}
                and test_only_same_uid is not True):
            raise AuthorityError("Supervisor, host client, and untrusted agent need separate UIDs.")
        if host_service_uid != service_uid and host_service_gid is None:
            raise AuthorityError("A cross-UID host client needs its provisioned socket group.")
        if daemon_uid != service_uid:
            raise AuthorityError("A separate daemon UID needs a qualified OS launcher adapter.")
        if host_service_uid != service_uid:
            _verify_host_service_group(host_service_uid, host_service_gid)
            try:
                pwd.getpwuid(agent_uid)
            except KeyError as exc:
                raise AuthorityError("The untrusted agent UID is not provisioned on this host.") from exc
        self.executable = Path(executable)
        self.executable_sha256 = executable_sha256
        self.socket_path = Path(socket_path)
        self.lease_socket_path = Path(lease_socket_path)
        self.state_directory = Path(state_directory)
        self.service_uid = service_uid
        self.host_service_uid = host_service_uid
        self.host_service_gid = host_service_gid
        self.daemon_socket_group_gid = daemon_socket_group_gid
        self._result_store = None
        self.agent_uid = agent_uid
        self.daemon_uid = daemon_uid
        self._test_only_same_uid = test_only_same_uid
        self.argv = tuple(argv)
        self.startup_timeout = float(startup_timeout)
        self._daemon = None
        self._server = None
        self._server_thread = None
        self._server_thread_started = False
        self._state_lock = threading.RLock()
        self._started = False
        self._closing = False
        self._marker = self.state_directory / ".daemon-operation-lease.json"
        self._lock_path = self.state_directory / ".daemon-supervisor.lock"
        self._lock_fd = None
        self._socket_identity = None
        self._daemon_socket_created_identity = None
        self._executable_identity = None
        self._client_socket_identity = None
        self._lease_socket_created_identity = None

        self._check_state_directory()
        if result_verifier is not None or result_public_key_sha256 is not None:
            if result_verifier is None or result_public_key_sha256 is None:
                raise ValidationError("Result verification needs both a verifier and its operator pin.")
            from .host_check_result import HostCheckResultStore
            result_directory = self.state_directory / "provisional-check-results"
            if not os.path.lexists(result_directory):
                result_directory.mkdir(mode=0o700)
            self._result_store = HostCheckResultStore(
                result_directory, service_uid=self.service_uid, verifier=result_verifier,
                public_key_sha256=result_public_key_sha256)
        self._acquire_supervisor_lock()
        if os.path.lexists(self._marker):
            self._release_supervisor_lock()
            raise AuthorityError("A prior daemon operation lease needs supervisor recovery.")
        try:
            self._start_daemon()
            self._start_lease_server()
        except BaseException:
            try:
                self._stop_lease_server()
            finally:
                try:
                    self._stop_daemon()
                finally:
                    self._release_supervisor_lock()
            raise

    @property
    def production_qualified(self):
        """No provisioned cross-UID launcher or qualified runtime exists here."""
        return False

    def _check_state_directory(self):
        from .host_planning_runtime import _check_private_directory

        if not self.state_directory.is_absolute() or not self.state_directory.is_dir():
            raise AuthorityError("Daemon supervisor state must be a pre-provisioned directory.")
        info = self.state_directory.lstat()
        if (stat.S_ISLNK(info.st_mode) or info.st_uid != self.service_uid
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise AuthorityError("Daemon supervisor state is not private to the service UID.")
        self._state_directory_identity = _check_private_directory(self.state_directory)

    def _acquire_supervisor_lock(self):
        import fcntl

        fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            current = self._lock_path.lstat()
            if ((info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)
                    or not stat.S_ISREG(info.st_mode) or info.st_uid != self.service_uid
                    or stat.S_IMODE(info.st_mode) & 0o077):
                raise AuthorityError("The daemon supervisor lock is not protected.")
            from .protected_workspace import _libc, _require_no_acl
            _require_no_acl(_libc(), fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise AuthorityError("Another daemon supervisor already owns this state.") from exc
            self._lock_fd = fd
        except BaseException:
            os.close(fd)
            raise

    def _release_supervisor_lock(self):
        if self._lock_fd is not None:
            os.close(self._lock_fd)
            self._lock_fd = None

    def _start_daemon(self):
        from .check_execution import _inspect_executable

        if self._daemon is not None:
            raise AuthorityError("The supervised daemon is already configured.")
        if os.path.lexists(self.socket_path):
            raise AuthorityError("The daemon socket path already exists before launch.")
        identity = _inspect_executable(str(self.executable), self.executable_sha256)
        command = [str(self.executable), *[
            item.replace("{socket}", str(self.socket_path)) for item in self.argv
        ]]
        self._daemon_config_sha256 = sha256_bytes(canonical_json({
            "executable": str(self.executable), "executable_sha256": self.executable_sha256,
            "argv": command[1:], "service_uid": self.service_uid,
            "daemon_uid": self.daemon_uid, "socket_path": str(self.socket_path),
            "daemon_socket_group_gid": self.daemon_socket_group_gid,
        }))
        environment = {"PATH": "/usr/bin:/bin", "HOME": str(self.state_directory), "LANG": "C"}
        try:
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     env=environment, close_fds=True, start_new_session=True)
        except OSError as exc:
            raise AuthorityError("The host could not launch the pinned daemon helper.") from exc
        self._daemon = child
        self._executable_identity = identity
        deadline = time.monotonic() + self.startup_timeout
        try:
            while time.monotonic() < deadline:
                if child.poll() is not None:
                    raise AuthorityError("The supervised daemon exited during startup.")
                try:
                    self._record_daemon_socket_identity()
                    identity = _verify_socket_owner(
                        self.socket_path, self.service_uid, expected_pid=child.pid,
                        socket_group_gid=self.daemon_socket_group_gid)
                    socket_info = self.socket_path.lstat()
                    verified_node = (socket_info.st_dev, socket_info.st_ino, socket_info.st_uid,
                                     socket_info.st_gid, stat.S_IMODE(socket_info.st_mode))
                    if identity[:5] != verified_node:
                        raise AuthorityError("The supervised daemon socket changed during peer verification.")
                    break
                except (FileNotFoundError, ConnectionRefusedError, AuthorityError):
                    time.sleep(0.05)
            else:
                raise AuthorityError("The supervised daemon did not expose its socket in time.")
            if child.poll() is not None:
                raise AuthorityError("The supervised daemon exited during socket verification.")
            self._socket_identity = identity
        except BaseException:
            self._stop_daemon()
            raise

    def _stop_daemon(self):
        child = self._daemon
        if child is None:
            return
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        self._daemon = None
        try:
            info = self.socket_path.lstat()
        except FileNotFoundError:
            self._daemon_socket_created_identity = None
            return
        observed = (info.st_dev, info.st_ino, info.st_uid, stat.S_IFMT(info.st_mode))
        if (stat.S_ISSOCK(info.st_mode) and observed == self._daemon_socket_created_identity):
            self.socket_path.unlink()
            self._daemon_socket_created_identity = None
        else:
            raise AuthorityError("The supervised daemon socket changed during shutdown.")

    def _record_daemon_socket_identity(self):
        try:
            info = self.socket_path.lstat()
        except FileNotFoundError:
            return
        if self.daemon_socket_group_gid is not None:
            try:
                os.chown(self.socket_path, self.service_uid, self.daemon_socket_group_gid,
                         follow_symlinks=False)
                os.chmod(self.socket_path, 0o660, follow_symlinks=False)
            except OSError as exc:
                raise AuthorityError("The daemon socket cannot be placed in its protected client group.") from exc
            info = self.socket_path.lstat()
        observed = (info.st_dev, info.st_ino, info.st_uid, stat.S_IFMT(info.st_mode))
        expected_mode = 0o600 if self.daemon_socket_group_gid is None else 0o660
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != self.service_uid
                or self.daemon_socket_group_gid is not None and info.st_gid != self.daemon_socket_group_gid
                or stat.S_IMODE(info.st_mode) != expected_mode):
            raise AuthorityError("The daemon created an unsafe socket node.")
        if self._daemon_socket_created_identity is None:
            self._daemon_socket_created_identity = observed
        elif self._daemon_socket_created_identity != observed:
            raise AuthorityError("The daemon socket node changed during startup.")

    def _start_lease_server(self):
        if self._server is not None:
            raise AuthorityError("The daemon lease endpoint is already active.")
        path = self.lease_socket_path
        if not path.is_absolute() or os.path.normpath(str(path)) != str(path):
            raise ValidationError("The daemon lease socket path must be normalized and absolute.")
        if len(os.fsencode(path)) > 100:
            raise ValidationError("The daemon lease socket path exceeds the platform limit.")
        if os.path.lexists(path):
            raise AuthorityError("The daemon lease socket path already exists.")
        parent = path.parent
        if self.host_service_uid == self.service_uid:
            if parent != self.state_directory:
                raise AuthorityError("A same-UID test socket must be inside protected supervisor state.")
        else:
            _check_group_socket_parent(parent, self.service_uid, self.host_service_gid)
        outer = self

        class Server(socketserver.ThreadingUnixStreamServer):
            allow_reuse_address = False
            daemon_threads = True

            def server_bind(self):
                super().server_bind()
                info = path.lstat()
                outer._lease_socket_created_identity = (info.st_dev, info.st_ino, info.st_uid,
                                                        stat.S_IFMT(info.st_mode))
                if outer.host_service_uid == outer.service_uid:
                    os.chown(path, -1, os.getegid(), follow_symlinks=False)
                    os.chmod(path, 0o600, follow_symlinks=False)
                    outer._client_socket_identity = _socket_node_identity(path, outer.service_uid)
                else:
                    os.chown(path, -1, outer.host_service_gid, follow_symlinks=False)
                    os.chmod(path, 0o660, follow_symlinks=False)
                    outer._client_socket_identity = _socket_node_identity(
                        path, outer.service_uid, outer.host_service_gid)

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                peer_uid, peer_pid = _peer_identity(self.connection)
                while True:
                    raw = self.rfile.readline(_MAX_FRAME + 1)
                    if not raw:
                        return
                    if len(raw) > _MAX_FRAME or not raw.endswith(b"\n"):
                        return
                    try:
                        request = json.loads(raw)
                        result = outer._handle_request(peer_uid, peer_pid, request)
                        response = {"ok": True, "result": result}
                    except (AuthorityError, ValidationError, ValueError, TypeError, KeyError) as exc:
                        response = {"ok": False, "error": str(exc)}
                    encoded = canonical_json(response) + b"\n"
                    if len(encoded) > _MAX_FRAME:
                        return
                    self.wfile.write(encoded)
                    self.wfile.flush()
                    if response.get("ok") is not True or request.get("operation") == "release":
                        return

        server = None
        try:
            server = Server(str(path), Handler, bind_and_activate=False)
            server.server_bind()
            server.server_activate()
            self._server = server
            self._server_thread = threading.Thread(target=server.serve_forever,
                                                   name="daemon-lease-server", daemon=True)
            self._server_thread.start()
            self._server_thread_started = True
        except BaseException:
            if server is not None:
                server.server_close()
            self._unlink_owned_lease_socket()
            raise

    def _stop_lease_server(self):
        if self._server is not None:
            started = self._server_thread_started
            server = self._server
            if started:
                self._server.shutdown()
            server.server_close()
            if started and self._server_thread is not None:
                self._server_thread.join(timeout=5)
                if self._server_thread.is_alive():
                    raise AuthorityError("The daemon lease server did not stop cleanly.")
            self._server = None
            self._server_thread_started = False
        self._unlink_owned_lease_socket()

    def _unlink_owned_lease_socket(self):
        try:
            info = self.lease_socket_path.lstat()
        except FileNotFoundError:
            self._lease_socket_created_identity = None
            self._client_socket_identity = None
            return
        expected = self._lease_socket_created_identity
        observed = (info.st_dev, info.st_ino, info.st_uid, stat.S_IFMT(info.st_mode))
        if expected is None or observed != expected or not stat.S_ISSOCK(info.st_mode):
            raise AuthorityError("The daemon lease socket changed during cleanup.")
        self.lease_socket_path.unlink()
        self._lease_socket_created_identity = None
        self._client_socket_identity = None

    def _handle_request(self, peer_uid, peer_pid, request):
        acquire_schemas = ({"operation", "operation_id", "request_sha256"},
                           {"operation", "operation_id", "request_sha256", "request_binding"})
        if (not isinstance(request, dict) or peer_pid <= 0
                or peer_uid not in self._allowed_worker_uids()):
            raise AuthorityError("The daemon lease request has an unauthorized peer or schema.")
        operation = request["operation"]
        if operation == "acquire":
            if set(request) not in acquire_schemas:
                raise AuthorityError("The daemon lease request has an unauthorized peer or schema.")
            operation_id = request["operation_id"]
            request_sha = request["request_sha256"]
            request_binding = request.get("request_binding")
            if (not isinstance(operation_id, str) or not operation_id or len(operation_id) > _MAX_OPERATION_ID
                    or not isinstance(request_sha, str) or len(request_sha) != 64
                    or any(char not in "0123456789abcdef" for char in request_sha)
                    or request_binding is not None and (
                        not isinstance(request_binding, dict)
                        or sha256_bytes(canonical_json(request_binding)) != request_sha)):
                raise ValidationError("The daemon lease operation binding is invalid.")
            with self._state_lock:
                if self._closing:
                    raise AuthorityError("The daemon supervisor is closing.")
                # Do not create a durable lease that this deliberately
                # unqualified supervisor cannot issue to production callers.
                if not self.production_qualified and not self._test_only_same_uid:
                    raise AuthorityError("The daemon supervisor is not production-qualified.")
                self._assert_daemon_current()
                if os.path.lexists(self._marker):
                    raise AuthorityError("A daemon operation lease is already held.")
                token = secrets.token_hex(32)
                record = {"schema": "host-daemon-operation-v1", "token_sha256": sha256_bytes(token.encode()),
                          "operation_id": operation_id, "request_sha256": request_sha,
                          "request_binding": request_binding,
                          "peer_uid": peer_uid, "peer_pid": peer_pid,
                          "daemon_pid": self._daemon.pid, "daemon_uid": self.daemon_uid,
                          "daemon_socket": list(self._socket_identity),
                          "daemon_config_sha256": self._daemon_config_sha256,
                          "daemon_socket_path": str(self.socket_path),
                          "daemon_socket_group_gid": self.daemon_socket_group_gid}
                _write_exclusive_json(self._marker, record, self.service_uid)
                return {"token": token, "daemon_pid": self._daemon.pid,
                        "daemon_uid": self.daemon_uid,
                        "socket_identity": list(self._socket_identity),
                        "operation_id": operation_id, "request_sha256": request_sha,
                        "daemon_config_sha256": self._daemon_config_sha256,
                        "production_qualified": self.production_qualified}
        if operation == "stage_result":
            if set(request) != {"operation", "token", "result_sha256", "envelope"}:
                raise ValidationError("The provisional check result request has an invalid schema.")
        elif operation not in {"current", "release"} or set(request) != {"operation", "token"}:
            raise ValidationError("The daemon lease operation is unsupported.")
        token = request["token"]
        if not isinstance(token, str) or len(token) != 64:
            raise AuthorityError("The daemon lease token is invalid.")
        with self._state_lock:
            record = _read_protected_json(self._marker, self.service_uid)
            if (record.get("token_sha256") != sha256_bytes(token.encode())
                    or record.get("peer_uid") != peer_uid or record.get("peer_pid") != peer_pid):
                raise AuthorityError("The daemon lease does not belong to this peer.")
            if operation == "release":
                self._marker.unlink()
                _fsync_directory(self.state_directory)
                return {"released": True}
            if operation == "stage_result":
                if self._result_store is None:
                    raise AuthorityError("The operator-pinned host result verifier is not configured.")
                self._assert_daemon_current()
                operation_record = {key: record[key] for key in (
                    "operation_id", "request_sha256", "request_binding", "daemon_pid", "daemon_socket",
                    "daemon_uid", "daemon_config_sha256", "daemon_socket_path", "daemon_socket_group_gid",
                )}
                staged = self._result_store.stage(
                    operation_record, request["result_sha256"], request["envelope"])
                self._assert_daemon_current()
                return staged
            try:
                self._assert_daemon_current()
            except AuthorityError:
                return {"current": False}
            return {"current": True}

    def _allowed_worker_uids(self):
        if self.host_service_uid == self.agent_uid and not self._test_only_same_uid:
            return set()
        return {self.host_service_uid}

    def _assert_daemon_current(self):
        from .check_execution import _inspect_executable

        if (self._daemon is None or self._daemon.poll() is not None
                or _inspect_executable(str(self.executable), self.executable_sha256) != self._executable_identity
                or _verify_socket_owner(self.socket_path, self.service_uid,
                                        expected_pid=self._daemon.pid,
                                        socket_group_gid=self.daemon_socket_group_gid) != self._socket_identity
                or _socket_node_identity(self.lease_socket_path, self.service_uid, self.host_service_gid
                                          if self.host_service_uid != self.service_uid else None)
                   != self._client_socket_identity):
            raise AuthorityError("The supervised daemon, executable, or lease endpoint changed.")

    def acquire(self, operation_id, request_sha256, *, request_binding=None):
        """Acquire a bounded lease over the real supervisor IPC socket."""
        client = HostDaemonLeaseClient(self.lease_socket_path, service_uid=self.service_uid,
                                       host_service_uid=self.host_service_uid,
                                       host_service_gid=self.host_service_gid,
                                       expected_supervisor_pid=os.getpid(),
                                       socket_identity=self._client_socket_identity,
                                       allow_unqualified_test=self._test_only_same_uid)
        return client.acquire(operation_id, request_sha256, request_binding=request_binding)

    def restart_daemon(self):
        """Restart only when no durable operation lease is present."""
        with self._state_lock:
            if os.path.lexists(self._marker):
                raise AuthorityError("The daemon cannot restart while an operation lease is held.")
            self._stop_daemon()
            self._start_daemon()

    def close(self):
        with self._state_lock:
            if os.path.lexists(self._marker):
                raise AuthorityError("The supervisor cannot stop while a daemon operation lease is held.")
            self._closing = True
            self._stop_lease_server()
            self._stop_daemon()
            self._release_supervisor_lock()


class _DaemonLeaseBase:
    def __init__(self, connection, token, operation_id, request_sha256, daemon_pid, daemon_uid,
                 socket_identity, daemon_config_sha256, *, lease_socket_path,
                 lease_socket_owner_uid, lease_socket_group_gid, lease_socket_identity,
                 supervisor_pid):
        self._connection = connection
        self._token = token
        self.operation_id = operation_id
        self.request_sha256 = request_sha256
        self.daemon_pid = daemon_pid
        self.daemon_uid = daemon_uid
        self.socket_identity = socket_identity
        self.daemon_config_sha256 = daemon_config_sha256
        self._lease_socket_path = Path(lease_socket_path)
        self._lease_socket_owner_uid = lease_socket_owner_uid
        self._lease_socket_group_gid = lease_socket_group_gid
        self._lease_socket_identity = lease_socket_identity
        self._supervisor_pid = supervisor_pid
        self._stage_attempt = None
        self._uncertain = False
        self._active = True

    def current(self):
        if not self._active:
            return False
        try:
            _send(self._connection, {"operation": "current", "token": self._token})
            response = _receive(self._connection)
            return response.get("ok") is True and response.get("result", {}).get("current") is True
        except (OSError, AuthorityError, ValueError, KeyError, TypeError):
            return False

    def release(self):
        if not self._active:
            return
        if self._uncertain:
            self.abandon()
            raise AuthorityError("The daemon operation outcome is uncertain; its durable fence remains held.")
        try:
            _send(self._connection, {"operation": "release", "token": self._token})
            response = _receive(self._connection)
            if response.get("ok") is not True or response.get("result", {}).get("released") is not True:
                raise AuthorityError("The daemon supervisor did not release the operation lease.")
            self._active = False
        finally:
            self._connection.close()

    def abandon(self):
        """Close this client while preserving the supervisor's durable fence."""
        if self._active:
            self._active = False
            self._connection.close()

    def stage_result(self, result_sha256, envelope):
        if not self._active:
            raise AuthorityError("The daemon operation lease is no longer active.")
        if (not isinstance(result_sha256, str) or len(result_sha256) != 64
                or not isinstance(envelope, dict)):
            raise ValidationError("The provisional result transfer is invalid.")
        request = {"operation": "stage_result", "token": self._token,
                   "result_sha256": result_sha256, "envelope": envelope}
        encoded_envelope = canonical_json(envelope)
        attempt = (result_sha256, encoded_envelope)
        # Freeze the request payload so a caller mutation cannot change the
        # single permitted transport retry.
        request = json.loads(canonical_json(request))
        if len(canonical_json(request)) + 1 > _MAX_FRAME:
            raise ValidationError("The provisional result transfer exceeds the supervisor frame limit.")
        if self._stage_attempt is None:
            self._stage_attempt = attempt
        elif self._stage_attempt != attempt:
            raise AuthorityError("A stage retry must use the identical signed envelope.")
        try:
            _send(self._connection, request)
            response = _receive(self._connection)
        except (OSError, AuthorityError, ValueError, TypeError) as first_error:
            self._reconnect_same_supervisor()
            try:
                _send(self._connection, request)
                response = _receive(self._connection)
            except (OSError, AuthorityError, ValueError, TypeError) as second_error:
                self._uncertain = True
                self.abandon()
                raise AuthorityError(
                    "The provisional result stage remains uncertain after one exact same-process retry.") from second_error
        if response.get("ok") is not True:
            self._uncertain = True
            self.abandon()
            error = response.get("error")
            if not isinstance(error, str):
                error = "The supervisor rejected the provisional result."
            raise AuthorityError(error)
        result = response.get("result")
        if (not isinstance(result, dict)
                or result.get("result_sha256") != result_sha256
                or result.get("operation_id") != self.operation_id
                or result.get("envelope_sha256")
                   != sha256_bytes(canonical_json(envelope))):
            self._uncertain = True
            self.abandon()
            raise AuthorityError("The supervisor did not stage the exact check result.")
        return result

    def _reconnect_same_supervisor(self):
        old_connection = self._connection
        connection = None
        try:
            old_connection.close()
        except OSError:
            pass
        try:
            before = _socket_node_identity(self._lease_socket_path, self._lease_socket_owner_uid,
                                           self._lease_socket_group_gid)
            if before != self._lease_socket_identity:
                raise AuthorityError("The supervisor lease socket identity changed after stage loss.")
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            connection.settimeout(_LOCAL_SOCKET_TIMEOUT_SECONDS)
            connection.connect(str(self._lease_socket_path))
            peer_uid, peer_pid = _peer_identity(connection)
            after = _socket_node_identity(self._lease_socket_path, self._lease_socket_owner_uid,
                                          self._lease_socket_group_gid)
            if (peer_uid != self._lease_socket_owner_uid or peer_pid != self._supervisor_pid
                    or after != before or after != self._lease_socket_identity):
                raise AuthorityError("The stage retry reached a different supervisor identity.")
            self._connection = connection
        except BaseException:
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass
            self._uncertain = True
            raise

    def __enter__(self):
        if self.current() is not True:
            raise AuthorityError("The supervised daemon lease is not current.")
        return self

    def __exit__(self, *_args):
        self.release()
        return False


class _RemoteDaemonLease(_DaemonLeaseBase):
    """Production lease type returned only by a qualified supervisor."""

    guarantee = "through_operation"


class _UnqualifiedTestDaemonLease(_DaemonLeaseBase):
    """Test-only lease that cannot satisfy production lease-type checks."""

    guarantee = "test_only_unqualified"


class HostDaemonLeaseClient:
    """Client endpoint for a separately provisioned worker UID."""

    def __init__(self, socket_path, *, service_uid, host_service_uid, expected_supervisor_pid,
                 host_service_gid=None, socket_identity=None, allow_unqualified_test=False):
        if (not isinstance(socket_path, (str, os.PathLike)) or type(service_uid) is not int
                or type(host_service_uid) is not int or service_uid <= 0 or host_service_uid < 0
                or type(expected_supervisor_pid) is not int or expected_supervisor_pid <= 0
                or type(host_service_gid) not in (int, type(None))
                or type(allow_unqualified_test) is not bool):
            raise ValidationError("The daemon lease client configuration is invalid.")
        if allow_unqualified_test and host_service_uid != service_uid:
            raise AuthorityError("Unqualified test leases cannot be used for a cross-UID host client.")
        self.socket_path = Path(socket_path)
        self.service_uid = service_uid
        self.host_service_uid = host_service_uid
        self.expected_supervisor_pid = expected_supervisor_pid
        self.host_service_gid = host_service_gid
        self.socket_identity = socket_identity
        self.allow_unqualified_test = allow_unqualified_test

    def acquire(self, operation_id, request_sha256, *, request_binding=None):
        if (os.geteuid() != self.host_service_uid
                or self.host_service_uid == self.service_uid and not self.allow_unqualified_test):
            raise AuthorityError("The daemon lease client must be the separate trusted host service UID.")
        if (not isinstance(operation_id, str) or not operation_id or len(operation_id) > _MAX_OPERATION_ID
                or not isinstance(request_sha256, str) or len(request_sha256) != 64
                or any(char not in "0123456789abcdef" for char in request_sha256)):
            raise ValidationError("The daemon operation binding is invalid.")
        if request_binding is not None and (
                not isinstance(request_binding, dict)
                or sha256_bytes(canonical_json(request_binding)) != request_sha256):
            raise ValidationError("The exact daemon operation binding differs from its digest.")
        before = _socket_node_identity(self.socket_path, self.service_uid, self.host_service_gid
                                       if self.host_service_uid != self.service_uid else None)
        if self.socket_identity is not None and before != self.socket_identity:
            raise AuthorityError("The configured daemon lease endpoint changed.")
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(_LOCAL_SOCKET_TIMEOUT_SECONDS)
            connection.connect(str(self.socket_path))
            peer_uid, peer_pid = _peer_identity(connection)
            after = _socket_node_identity(self.socket_path, self.service_uid, self.host_service_gid
                                          if self.host_service_uid != self.service_uid else None)
            if (peer_uid != self.service_uid or peer_pid != self.expected_supervisor_pid
                    or before != after
                    or self.socket_identity is not None and after != self.socket_identity):
                raise AuthorityError("The daemon lease endpoint peer or identity changed.")
            acquire_request = {"operation": "acquire", "operation_id": operation_id,
                              "request_sha256": request_sha256}
            if request_binding is not None:
                acquire_request["request_binding"] = request_binding
            _send(connection, acquire_request)
            response = _receive(connection)
            if response.get("ok") is not True:
                raise AuthorityError(response.get("error", "The daemon supervisor denied the lease."))
            result = response["result"]
            if (type(result.get("production_qualified")) is not bool
                    or type(result.get("daemon_pid")) is not int
                    or type(result.get("daemon_uid")) is not int
                    or not isinstance(result.get("daemon_config_sha256"), str)
                    or len(result["daemon_config_sha256"]) != 64
                    or not isinstance(result.get("socket_identity"), list)
                    or result.get("operation_id") != operation_id
                    or result.get("request_sha256") != request_sha256):
                raise AuthorityError("The daemon supervisor returned an invalid lease response.")
            if result.get("production_qualified") is not True and not self.allow_unqualified_test:
                # Defensively release only if an older supervisor did mutate
                # state before returning an unqualified result.
                token = result.get("token")
                if isinstance(token, str) and len(token) == 64:
                    try:
                        _send(connection, {"operation": "release", "token": token})
                        released = _receive(connection)
                        if released.get("ok") is not True or released.get("result", {}).get("released") is not True:
                            raise AuthorityError("The unqualified daemon lease could not be released.")
                    except BaseException as exc:
                        raise AuthorityError("The unqualified daemon lease could not be safely released.") from exc
                raise AuthorityError("An unqualified daemon supervisor cannot issue production leases.")
            lease_type = (_UnqualifiedTestDaemonLease if self.allow_unqualified_test
                          else _RemoteDaemonLease)
            return lease_type(connection, result["token"], operation_id, request_sha256,
                              result["daemon_pid"], result["daemon_uid"],
                              tuple(result["socket_identity"]), result["daemon_config_sha256"],
                              lease_socket_path=self.socket_path,
                              lease_socket_owner_uid=self.service_uid,
                              lease_socket_group_gid=(self.host_service_gid
                                                      if self.host_service_uid != self.service_uid else None),
                              lease_socket_identity=after,
                              supervisor_pid=self.expected_supervisor_pid)
        except BaseException:
            connection.close()
            raise


def _peer_identity(connection):
    from .local_authority import _peer_uid

    uid = _peer_uid(connection)
    if hasattr(socket, "SO_PEERCRED"):
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        pid, observed_uid, _gid = __import__("struct").unpack("3i", raw)
        if observed_uid != uid:
            raise AuthorityError("The local peer UID changed during credential inspection.")
        return uid, pid
    if sys.platform == "darwin":
        # Darwin sys/un.h defines SOL_LOCAL=0 and LOCAL_PEERPID=2. Python does
        # not expose these names on all supported macOS releases.
        raw = connection.getsockopt(0, 2, 4)
        pid = int.from_bytes(raw[:4], byteorder=sys.byteorder, signed=True)
        if pid <= 0:
            raise AuthorityError("The local peer PID is invalid.")
        return uid, pid
    raise AuthorityError("The operating system cannot authenticate the local peer PID.")


def _verify_socket_owner(path, service_uid, *, expected_pid, socket_group_gid=None):
    from .host_check_runner import _verify_docker_socket
    return _verify_docker_socket(
        Path(path), service_uid, socket_owner_uid=service_uid,
        socket_group_gid=socket_group_gid, expected_peer_uid=service_uid,
        expected_peer_pid=expected_pid)


def _socket_node_identity(path, owner_uid, group_gid=None):
    from .host_check_runner import _require_socket_no_acl
    from .protected_workspace import _libc

    info = Path(path).lstat()
    expected_mode = 0o600 if group_gid is None else 0o660
    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != owner_uid
            or group_gid is None and info.st_gid != os.getegid()
            or group_gid is not None and info.st_gid != group_gid
            or stat.S_IMODE(info.st_mode) != expected_mode):
        raise AuthorityError("A supervised Unix socket has an unsafe owner or mode.")
    _require_socket_no_acl(_libc(), Path(path))
    return info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_ctime_ns


def _check_group_socket_parent(path, service_uid, socket_gid):
    from .host_event_store_ipc import _check_socket_parent_fd
    from .protected_workspace import _libc, _require_no_acl

    if (not isinstance(path, Path) or not path.is_absolute()
            or os.path.normpath(str(path)) != str(path)):
        raise AuthorityError("The host-client socket parent must be a normalized absolute path.")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptors = [os.open("/", flags)]
    try:
        for component in path.parts[1:]:
            descriptors.append(os.open(component, flags, dir_fd=descriptors[-1]))
        library = _libc()
        for index, fd in enumerate(descriptors):
            info = os.fstat(fd)
            mode = stat.S_IMODE(info.st_mode)
            safe_sticky_tmp = info.st_uid == 0 and mode == 0o1777
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, service_uid}
                    or mode & 0o022 and not safe_sticky_tmp):
                raise AuthorityError("A host-client socket ancestor is not protected.")
            if index == len(descriptors) - 1:
                _check_socket_parent_fd(fd, socket_gid, library)
            else:
                _require_no_acl(library, fd)
    except OSError as exc:
        raise AuthorityError("The host-client socket parent chain is unavailable.") from exc
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def _verify_host_service_group(host_service_uid, host_service_gid):
    try:
        account = pwd.getpwuid(host_service_uid)
        group = grp.getgrgid(host_service_gid)
        memberships = set(os.getgrouplist(account.pw_name, account.pw_gid))
    except (KeyError, OSError) as exc:
        raise AuthorityError("The host service UID or socket group is not provisioned.") from exc
    if host_service_gid not in memberships and account.pw_gid != host_service_gid:
        raise AuthorityError("The host service UID is not a member of the supervisor socket group.")
    if host_service_gid not in set(os.getgroups()) | {os.getegid()}:
        raise AuthorityError("The supervisor UID is not a member of the host-client socket group.")


def _send(connection, body):
    raw = canonical_json(body) + b"\n"
    if len(raw) > _MAX_FRAME:
        raise AuthorityError("The daemon lease request exceeds its size limit.")
    connection.sendall(raw)


def _receive(connection):
    chunks = bytearray()
    while len(chunks) <= _MAX_FRAME:
        value = connection.recv(min(4096, _MAX_FRAME + 1 - len(chunks)))
        if not value:
            raise AuthorityError("The daemon lease response ended early.")
        chunks.extend(value)
        if b"\n" in value:
            line = bytes(chunks[:chunks.index(b"\n")])
            try:
                response = json.loads(line)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise AuthorityError("The daemon lease response is malformed.") from exc
            if not isinstance(response, dict) or set(response) not in ({"ok", "result"}, {"ok", "error"}):
                raise AuthorityError("The daemon lease response has an invalid schema.")
            return response
    raise AuthorityError("The daemon lease response exceeds its size limit.")


def _write_exclusive_json(path, body, service_uid):
    raw = canonical_json(body)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != service_uid or stat.S_IMODE(info.st_mode) & 0o077:
            raise AuthorityError("The durable daemon lease marker is not private.")
        from .protected_workspace import _libc, _require_no_acl
        _require_no_acl(_libc(), fd)
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise AuthorityError("The daemon lease marker could not be written.")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_directory(path.parent)


def _read_protected_json(path, service_uid):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != service_uid
                or stat.S_IMODE(info.st_mode) & 0o077 or info.st_size > _MAX_FRAME):
            raise AuthorityError("The durable daemon lease marker is invalid.")
        from .protected_workspace import _libc, _require_no_acl
        _require_no_acl(_libc(), fd)
        raw = os.read(fd, _MAX_FRAME + 1)
        if len(raw) > _MAX_FRAME:
            raise AuthorityError("The durable daemon lease marker exceeds its size limit.")
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthorityError("The durable daemon lease marker is malformed.") from exc
        if not isinstance(value, dict) or value.get("schema") != "host-daemon-operation-v1":
            raise AuthorityError("The durable daemon lease marker has an invalid schema.")
        return value
    finally:
        os.close(fd)


def _fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
