"""Authenticated Unix IPC for workspace writer leases.

The authority database stays in the host service. A connection never owns a
lease lifetime. Only an authenticated release request releases a lease.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import re
import socket
import socketserver
import stat
import struct
import sys
import threading
import time
import ctypes

from .errors import AuthorityError, ValidationError
from .identity import canonical_json, parse_json_strict, sha256_bytes


_SCHEMA = "workspace-writer-ipc-v1"
_MAX_FRAME = 65536
_MAX_CLIENTS = 256
_MAX_ACTIVE_LEASES = 1024
_MAX_ACQUIRE_RECEIPTS = 65536
_LEASE_ID = re.compile(r"[0-9a-f]{32}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_NONCE = re.compile(r"[0-9a-f]{32}\Z")
_REQUEST_ID = re.compile(r"[0-9a-f]{64}\Z")


def _peer_uid(connection):
    """Return the peer UID or fail when the platform cannot prove it."""
    getpeereid = getattr(connection, "getpeereid", None)
    if callable(getpeereid):
        uid, _gid = getpeereid()
        return uid
    try:
        native_getpeereid = ctypes.CDLL(None, use_errno=True).getpeereid
    except AttributeError:
        native_getpeereid = None
    if native_getpeereid is not None:
        uid, gid = ctypes.c_uint(), ctypes.c_uint()
        native_getpeereid.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint))
        native_getpeereid.restype = ctypes.c_int
        if native_getpeereid(connection.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0:
            return uid.value
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    if hasattr(socket, "SO_PEERCRED"):
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return uid
    raise AuthorityError("Unix peer credentials are not available on this platform.")


def _principal(uid):
    return sha256_bytes(b"workspace-writer-ipc-principal-v1\0" + str(uid).encode("ascii"))


def _mac(key, direction, value):
    return hmac.new(key, b"workspace-writer-ipc-v1\0" + direction + b"\0" + canonical_json(value),
                    hashlib.sha256).hexdigest()


def _read_exact(connection, size):
    chunks = bytearray()
    while len(chunks) < size:
        part = connection.recv(size - len(chunks))
        if not part:
            raise ConnectionError("The IPC peer closed the request.")
        chunks.extend(part)
    return bytes(chunks)


def _receive_frame(connection, maximum):
    length = struct.unpack(">I", _read_exact(connection, 4))[0]
    if length < 1 or length > maximum:
        raise AuthorityError("The IPC frame size is invalid.")
    raw = _read_exact(connection, length)
    value = parse_json_strict(raw)
    if canonical_json(value) != raw:
        raise AuthorityError("The IPC frame is not canonical JSON.")
    return value


def _send_frame(connection, value, maximum):
    raw = canonical_json(value)
    if len(raw) > maximum:
        raise AuthorityError("The IPC response exceeds its size limit.")
    connection.sendall(struct.pack(">I", len(raw)) + raw)


def _validate_socket_parent(path, socket_gid):
    parent = path.parent
    for directory in (parent, *parent.parents):
        info = directory.lstat()
        mode = stat.S_IMODE(info.st_mode)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                or mode & 0o022):
            raise AuthorityError("The IPC socket path must have a protected host-owned parent chain.")
        if sys.platform == "darwin":
            from .protected_workspace import _libc, _require_no_acl
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                opened = os.fstat(fd)
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise AuthorityError("The IPC socket parent changed during inspection.")
                _require_no_acl(_libc(), fd)
            finally:
                os.close(fd)
    parent_info = parent.lstat()
    parent_mode = stat.S_IMODE(parent_info.st_mode)
    if (parent_mode & 0o007 or parent_mode & 0o020
            or (socket_gid is None and parent_mode & 0o070)
            or (socket_gid is not None and (parent_info.st_gid != socket_gid
                                            or parent_mode & 0o060 or not parent_mode & 0o010))):
        raise AuthorityError("The IPC socket directory must be private to the host and client group.")
    if socket_gid is not None and parent_info.st_gid != socket_gid:
        raise AuthorityError("The IPC socket directory has the wrong client group.")


class WorkspaceWriterAuthorityServer(socketserver.ThreadingUnixStreamServer):
    """Serve bounded writer lease requests over a private Unix socket."""

    daemon_threads = True
    block_on_close = False
    request_queue_size = 32

    def __init__(self, socket_path, authority, client_keys, *, socket_gid=None,
                 max_requests_per_window=1000, rate_window_seconds=60.0,
                 request_timeout_seconds=3.0):
        path = Path(socket_path).resolve(strict=False)
        if (not path.is_absolute() or len(os.fsencode(path)) > 100
                or not callable(getattr(authority, "acquire_workspace", None))
                or not callable(getattr(authority, "release_workspace", None))
                or not isinstance(client_keys, dict) or not 1 <= len(client_keys) <= _MAX_CLIENTS
                or type(max_requests_per_window) is not int or not 1 <= max_requests_per_window <= 100000
                or type(rate_window_seconds) not in (int, float) or not 0.1 <= rate_window_seconds <= 3600
                or type(request_timeout_seconds) not in (int, float) or not 0.1 <= request_timeout_seconds <= 30
                or (socket_gid is not None and type(socket_gid) is not int)):
            raise ValidationError("Workspace IPC server configuration is invalid.")
        if socket_gid is None:
            socket_mode = 0o600
        else:
            socket_mode = 0o660
        _validate_socket_parent(path, socket_gid)
        try:
            path.lstat()
        except FileNotFoundError:
            pass
        else:
            raise AuthorityError("The IPC socket path already exists.")

        self.path = path
        self._authority = authority
        self._client_keys = {}
        for uid, key in client_keys.items():
            if type(uid) is not int or uid < 0 or not isinstance(key, bytes) or len(key) < 32:
                raise ValidationError("Each IPC client needs a UID and a 32-byte key.")
            self._client_keys[uid] = key
        self._socket_gid = socket_gid
        self._socket_mode = socket_mode
        self._max_requests = max_requests_per_window
        self._rate_window = float(rate_window_seconds)
        self._request_timeout = float(request_timeout_seconds)
        self._rate_lock = threading.Lock()
        self._rate = {}
        self._lease_lock = threading.Lock()
        self._leases = {}
        self._acquisitions = {}
        self._socket_identity = None
        super().__init__(str(path), _WriterRequestHandler, bind_and_activate=False)
        try:
            self.server_bind()
            info = path.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
                raise AuthorityError("The IPC socket is not owned by the host service.")
            self._socket_identity = (info.st_dev, info.st_ino)
            os.chmod(path, socket_mode, follow_symlinks=False)
            if socket_gid is not None:
                os.chown(path, -1, socket_gid, follow_symlinks=False)
            info = path.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
                raise AuthorityError("The IPC socket is not owned by the host service.")
            self.server_activate()
        except Exception:
            self.server_close()
            self._unlink_owned_socket()
            raise

    def _rate_limit(self, principal):
        now = time.monotonic()
        with self._rate_lock:
            if principal not in self._rate and len(self._rate) >= _MAX_CLIENTS:
                raise AuthorityError("The IPC principal rate table is full.")
            start, count = self._rate.get(principal, (now, 0))
            if now - start >= self._rate_window:
                start, count = now, 0
            if count >= self._max_requests:
                raise AuthorityError("The IPC principal rate limit is full.")
            self._rate[principal] = (start, count + 1)

    def _handle(self, connection):
        connection.settimeout(self._request_timeout)
        uid = _peer_uid(connection)
        key = self._client_keys.get(uid)
        if key is None:
            raise AuthorityError("The IPC peer UID is not admitted.")
        request = _receive_frame(connection, _MAX_FRAME)
        if (not isinstance(request, dict) or set(request) != {"schema", "nonce", "operation", "payload", "signature"}
                or request.get("schema") != _SCHEMA or not isinstance(request.get("payload"), dict)
                or not isinstance(request.get("operation"), str) or not _NONCE.fullmatch(request.get("nonce", ""))
                or not isinstance(request.get("signature"), str)):
            raise AuthorityError("The IPC request envelope is invalid.")
        unsigned = {name: request[name] for name in ("schema", "nonce", "operation", "payload")}
        expected = _mac(key, b"request", unsigned)
        if not hmac.compare_digest(expected, request["signature"]):
            raise AuthorityError("The IPC request signature is invalid.")
        principal = _principal(uid)
        self._rate_limit(principal)
        self._authority.consume_request_nonce(principal, request["nonce"])
        try:
            payload = self._dispatch(uid, request["operation"], request["payload"])
            response = {"schema": _SCHEMA, "nonce": request["nonce"], "operation": request["operation"],
                        "ok": True, "payload": payload}
        except (AuthorityError, ValidationError, ValueError, KeyError, TypeError):
            response = {"schema": _SCHEMA, "nonce": request["nonce"], "operation": request["operation"],
                        "ok": False, "payload": {"code": "request_rejected"}}
        response["signature"] = _mac(key, b"response", {name: response[name] for name in (
            "schema", "nonce", "operation", "ok", "payload")})
        _send_frame(connection, response, _MAX_FRAME)

    def _dispatch(self, uid, operation, payload):
        if operation == "acquire":
            if (set(payload) != {"binding", "request_id"}
                    or not isinstance(payload.get("request_id"), str)
                    or not _REQUEST_ID.fullmatch(payload["request_id"])):
                raise ValidationError("An acquire request needs a stable request ID and one binding.")
            binding_sha256 = sha256_bytes(canonical_json(payload["binding"]))
            acquire_key = (uid, payload["request_id"])
            with self._lease_lock:
                prior = self._acquisitions.get(acquire_key)
                if prior is not None:
                    if prior[0] != binding_sha256:
                        raise AuthorityError("The acquire request ID is bound to another workspace.")
                    return {"lease_id": prior[1], "binding_sha256": prior[0],
                            "resource_sha256": prior[2]}
                if len(self._leases) >= _MAX_ACTIVE_LEASES:
                    raise AuthorityError("The IPC lease table is full.")
                if len(self._acquisitions) >= _MAX_ACQUIRE_RECEIPTS:
                    raise AuthorityError("The IPC acquire receipt table is full.")
                lease = self._authority.acquire_workspace(payload["binding"])
                lease_id = getattr(lease, "_lease_id", None)
                if not isinstance(lease_id, str) or not _LEASE_ID.fullmatch(lease_id):
                    raise AuthorityError("The authority returned an invalid lease identity.")
                if lease_id in self._leases:
                    raise AuthorityError("The authority returned a duplicate lease identity.")
                self._leases[lease_id] = (uid, lease, lease.binding_sha256, lease.resource_sha256)
                self._acquisitions[acquire_key] = (binding_sha256, lease_id, lease.resource_sha256)
            return {"lease_id": lease_id, "binding_sha256": lease.binding_sha256,
                    "resource_sha256": lease.resource_sha256}
        if operation in {"current", "release"}:
            expected = {"lease_id", "binding_sha256", "resource_sha256"}
            if set(payload) != expected or not _LEASE_ID.fullmatch(payload.get("lease_id", "")):
                raise ValidationError("A lease request needs an exact lease identity.")
            if (not _SHA256.fullmatch(payload.get("binding_sha256", ""))
                    or not _SHA256.fullmatch(payload.get("resource_sha256", ""))):
                raise ValidationError("A lease request needs exact binding digests.")
            with self._lease_lock:
                entry = self._leases.get(payload["lease_id"])
                principal = _principal(uid)
                if entry is None:
                    released = self._authority.was_released(
                        payload["lease_id"], payload["binding_sha256"],
                        payload["resource_sha256"], principal,
                    )
                    if released and operation == "release":
                        return {"released": True, "lease_id": payload["lease_id"],
                                "binding_sha256": payload["binding_sha256"],
                                "resource_sha256": payload["resource_sha256"]}
                    if released and operation == "current":
                        return {"current": False}
                    raise AuthorityError("The exact client-owned lease is unavailable.")
                if entry[0] != uid or entry[2:] != (
                        payload["binding_sha256"], payload["resource_sha256"]):
                    raise AuthorityError("The exact client-owned lease is unavailable.")
                _owner, lease, _binding, _resource = entry
                if operation == "current":
                    return {"current": lease.current() is True}
                if not self._authority.was_released(
                        payload["lease_id"], payload["binding_sha256"],
                        payload["resource_sha256"], principal):
                    self._authority.release_workspace(lease, principal_sha256=principal)
                del self._leases[payload["lease_id"]]
            return {"released": True, "lease_id": payload["lease_id"],
                    "binding_sha256": payload["binding_sha256"],
                    "resource_sha256": payload["resource_sha256"]}
        raise ValidationError("The IPC operation is not supported.")

    def _unlink_owned_socket(self):
        if self._socket_identity is None:
            return
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == self._socket_identity:
            self.path.unlink()
        self._socket_identity = None

    def server_close(self):
        """Close IPC only. Leave every acquired authority lease held."""
        try:
            super().server_close()
        finally:
            self._unlink_owned_socket()


class _WriterRequestHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.server._handle(self.request)
        except (AuthorityError, ValidationError, ConnectionError, OSError, ValueError, TypeError):
            return


class _RemoteWorkspaceLease:
    guarantee = "through_commit"

    def __init__(self, client, lease_id, binding_sha256, resource_sha256):
        self._client = client
        self._lease_id = lease_id
        self.binding_sha256 = binding_sha256
        self.resource_sha256 = resource_sha256
        self._active = True

    def current(self):
        if not self._active:
            return False
        try:
            response = self._client._call("current", self._payload())
            return response == {"current": True}
        except Exception:
            return False

    def _payload(self):
        return {"lease_id": self._lease_id, "binding_sha256": self.binding_sha256,
                "resource_sha256": self.resource_sha256}


class WorkspaceWriterIPCClient:
    """Implement the workspace writer authority interface over Unix IPC."""

    def __init__(self, socket_path, key, *, server_uid, timeout_seconds=3.0):
        path = Path(socket_path)
        if (not path.is_absolute() or not isinstance(key, bytes) or len(key) < 32
                or type(server_uid) is not int or server_uid < 0
                or type(timeout_seconds) not in (int, float) or not 0.1 <= timeout_seconds <= 30):
            raise ValidationError("Workspace IPC client configuration is invalid.")
        self.path = path
        self._key = key
        self._server_uid = server_uid
        self._timeout = float(timeout_seconds)
        self._acquire_lock = threading.Lock()
        self._pending_acquisitions = {}
        self._known_leases = {}

    @contextmanager
    def admit_workspace(self, binding):
        lease = self.acquire_workspace(binding)
        try:
            yield lease
        finally:
            self.release_workspace(lease)

    def acquire_workspace(self, binding):
        expected_binding = sha256_bytes(canonical_json(binding))
        with self._acquire_lock:
            if expected_binding in self._known_leases:
                raise AuthorityError("This client already holds the exact workspace lease.")
            request_id = self._pending_acquisitions.get(expected_binding)
            if request_id is None:
                request_id = os.urandom(32).hex()
                self._pending_acquisitions[expected_binding] = request_id
            result = self._call("acquire", {"binding": binding, "request_id": request_id})
            if (not isinstance(result, dict) or set(result) != {"lease_id", "binding_sha256", "resource_sha256"}
                    or not isinstance(result.get("lease_id"), str) or not _LEASE_ID.fullmatch(result["lease_id"])
                    or result.get("binding_sha256") != expected_binding
                    or not isinstance(result.get("resource_sha256"), str)
                    or not _SHA256.fullmatch(result["resource_sha256"])):
                raise AuthorityError("The host response does not bind the exact workspace lease.")
            lease = _RemoteWorkspaceLease(self, result["lease_id"], result["binding_sha256"],
                                          result["resource_sha256"])
            self._pending_acquisitions.pop(expected_binding, None)
            self._known_leases[expected_binding] = lease
        return lease

    def release_workspace(self, lease):
        if not isinstance(lease, _RemoteWorkspaceLease) or lease._client is not self:
            raise AuthorityError("The remote workspace lease is not held by this client.")
        response = self._call("release", lease._payload())
        if response != {"released": True, "lease_id": lease._lease_id,
                        "binding_sha256": lease.binding_sha256,
                        "resource_sha256": lease.resource_sha256}:
            raise AuthorityError("The host did not release the exact workspace lease.")
        lease._active = False
        with self._acquire_lock:
            self._known_leases.pop(lease.binding_sha256, None)

    def _call(self, operation, payload):
        nonce = os.urandom(16).hex()
        unsigned = {"schema": _SCHEMA, "nonce": nonce, "operation": operation, "payload": payload}
        request = {**unsigned, "signature": _mac(self._key, b"request", unsigned)}
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(self._timeout)
            connection.connect(str(self.path))
            if _peer_uid(connection) != self._server_uid:
                raise AuthorityError("The IPC server UID is not trusted.")
            _send_frame(connection, request, _MAX_FRAME)
            response = _receive_frame(connection, _MAX_FRAME)
        except (OSError, ConnectionError, ValidationError) as exc:
            raise AuthorityError("The workspace IPC request failed closed.") from exc
        finally:
            connection.close()
        if (not isinstance(response, dict)
                or set(response) != {"schema", "nonce", "operation", "ok", "payload", "signature"}
                or response.get("schema") != _SCHEMA or response.get("nonce") != nonce
                or response.get("operation") != operation or type(response.get("ok")) is not bool
                or not isinstance(response.get("payload"), dict) or not isinstance(response.get("signature"), str)):
            raise AuthorityError("The IPC response envelope is invalid.")
        unsigned_response = {name: response[name] for name in (
            "schema", "nonce", "operation", "ok", "payload")}
        if not hmac.compare_digest(_mac(self._key, b"response", unsigned_response), response["signature"]):
            raise AuthorityError("The IPC response signature is invalid.")
        if not response["ok"]:
            raise AuthorityError("The host rejected the workspace IPC request.")
        return response["payload"]
