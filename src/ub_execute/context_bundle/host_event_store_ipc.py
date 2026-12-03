"""Authenticated Unix IPC for the host-owned context event service."""

from __future__ import annotations

import hashlib
import hmac
from contextlib import closing, contextmanager, nullcontext
import ctypes
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import sqlite3
import stat
import struct
import threading
import time
from typing import Any, Mapping

from .errors import AuthorityError, ValidationError
from .authority import authority_operation_sha256
from .host_event_commit import HostContextEventCommitService
from .identity import canonical_json, json_value, parse_json_strict
from .public_planning import _target
from .protected_workspace import _libc, _require_no_acl


_SCHEMA = "host-event-store-ipc-v1"
_MAX_REQUEST_BYTES = 8 * 1024 * 1024
_MAX_RESPONSE_BYTES = 72 * 1024 * 1024
_MAX_REQUESTS_PER_CLIENT = 100_000
_DEFAULT_RATE_LIMIT = 1000
_MAX_CONCURRENT_CONNECTIONS = 64
_REQUEST_ID_BYTES = 64
_NONCE_BYTES = 32
_REQUEST_FIELDS = {"schema", "request_id", "nonce", "operation", "payload", "signature"}


def _check_socket_parent_fd(fd, socket_gid, library):
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_gid != socket_gid or stat.S_IMODE(info.st_mode) != 0o710):
        raise AuthorityError("The host event socket directory must be service-owned mode 0710 for its client group.")
    _require_no_acl(library, fd)


def _mac(key: bytes, direction: bytes, value: Mapping[str, Any]) -> str:
    return hmac.new(key, b"host-event-store-ipc-v1\0" + direction + b"\0" + canonical_json(value),
                    hashlib.sha256).hexdigest()


def _peer_uid(connection):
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
        try:
            native_getpeereid.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint))
            native_getpeereid.restype = ctypes.c_int
        except AttributeError:
            # Callable test doubles and some platform wrappers do not expose
            # ctypes function metadata. The ABI call itself remains the gate.
            pass
        if native_getpeereid(connection.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0:
            return uid.value
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    if hasattr(socket, "SO_PEERCRED"):
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return uid
    raise AuthorityError("The operating system cannot authenticate the Unix IPC peer UID.")


def _read_exact(connection, size):
    data = bytearray()
    while len(data) < size:
        part = connection.recv(size - len(data))
        if not part:
            raise ConnectionError("The IPC peer closed the frame early.")
        data.extend(part)
    return bytes(data)


def _receive_frame(connection, limit):
    length = struct.unpack(">I", _read_exact(connection, 4))[0]
    if length < 1 or length > limit:
        raise AuthorityError("The host event IPC frame exceeds its size limit.")
    raw = _read_exact(connection, length)
    value = parse_json_strict(raw)
    if canonical_json(value) != raw:
        raise AuthorityError("Host event IPC frames must use canonical JSON.")
    return value


def _send_frame(connection, value, limit):
    raw = canonical_json(value)
    if len(raw) > limit:
        raise AuthorityError("The host event IPC response exceeds its size limit.")
    connection.sendall(struct.pack(">I", len(raw)) + raw)


class HostEventStoreIPCServer(socketserver.ThreadingUnixStreamServer):
    """Serve signed event commits and bounded history via a private Unix socket.

    The service object and its admission adapter remain host-side. Requests can
    select only the closed event/history operations below; no request can pass
    or replace the service's event-specific lifecycle gate.
    """

    # Keep the store and admission leases alive until each request completes.
    daemon_threads = False
    block_on_close = True
    request_queue_size = 32

    def __init__(self, socket_path, service, client_keys, *, socket_gid, admit_request, admit_history=None,
                 request_timeout_seconds=5.0, max_requests_per_client=_MAX_REQUESTS_PER_CLIENT,
                 max_requests_per_window=_DEFAULT_RATE_LIMIT, rate_window_seconds=60.0):
        if not isinstance(service, HostContextEventCommitService):
            raise AuthorityError("A host-owned event commit service is required.")
        path = Path(socket_path)
        if (not path.is_absolute() or ".." in path.parts
                or os.path.normpath(os.fspath(path)) != os.fspath(path)
                or len(os.fsencode(path)) > 100):
            raise ValidationError("The host event IPC socket path must be normalized and bounded.")
        if (not isinstance(client_keys, Mapping) or not client_keys
                or len(client_keys) > 256
                or not callable(admit_request)
                or type(socket_gid) is not int or socket_gid < 0
                or type(request_timeout_seconds) not in {int, float}
                or not 0.1 <= request_timeout_seconds <= 30
                or type(max_requests_per_client) is not int
                or not 1 <= max_requests_per_client <= _MAX_REQUESTS_PER_CLIENT
                or type(max_requests_per_window) is not int
                or not 1 <= max_requests_per_window <= 100_000
                or type(rate_window_seconds) not in {int, float}
                or not 0.1 <= rate_window_seconds <= 3600):
            raise ValidationError("Host event IPC configuration is invalid.")
        keys = {}
        for uid, key in client_keys.items():
            if type(uid) is not int or uid < 0 or not isinstance(key, bytes) or len(key) < 32:
                raise ValidationError("Each host event IPC client needs a UID and a 32-byte key.")
            keys[uid] = key
        service._check_store_protection()
        self.path = path
        self.service = service
        self.socket_gid = socket_gid
        self._check_socket_parent_protection()
        try:
            path.lstat()
        except FileNotFoundError:
            pass
        else:
            raise AuthorityError("The host event IPC socket path already exists.")
        self.client_keys = keys
        self.admit_request = admit_request
        self.admit_history = admit_history
        self.request_timeout_seconds = float(request_timeout_seconds)
        self.max_requests_per_client = max_requests_per_client
        self.socket_gid = socket_gid
        self.max_requests_per_window = max_requests_per_window
        self.rate_window_seconds = float(rate_window_seconds)
        self._dispatch_lock = threading.RLock()
        self._rate_lock = threading.Lock()
        self._rate_windows = {}
        self._connection_slots = threading.BoundedSemaphore(_MAX_CONCURRENT_CONNECTIONS)
        self._socket_identity = None
        self._server_thread = None
        self._install_request_ledger()
        super().__init__(str(path), _HostEventIPCHandler, bind_and_activate=False)
        try:
            self.server_bind()
            os.chmod(path, 0o660, follow_symlinks=False)
            os.chown(path, -1, socket_gid, follow_symlinks=False)
            info = path.lstat()
            if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_gid != socket_gid or stat.S_IMODE(info.st_mode) != 0o660):
                raise AuthorityError("The host event IPC socket has an unexpected owner, group, or mode.")
            self._socket_identity = (info.st_dev, info.st_ino)
            self.server_activate()
            self._check_socket_identity()
        except BaseException:
            self.server_close()
            self._unlink_owned_socket()
            raise

    def start(self):
        if self._server_thread is None:
            self._server_thread = threading.Thread(
                target=self.serve_forever, name="host-context-event-ipc", daemon=True,
            )
            self._server_thread.start()
        return self

    def close(self):
        if self._server_thread is not None:
            self.shutdown()
            self._server_thread.join(timeout=5)
            self._server_thread = None
        self.server_close()
        self._unlink_owned_socket()
        if getattr(self, "_owns_service", False):
            self._owns_service = False
            self.service.close()

    def process_request(self, request, client_address):
        if not self._connection_slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connection_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()

    def _install_request_ledger(self):
        with closing(self.service.store._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS host_event_ipc_requests (
                    peer_uid INTEGER NOT NULL, request_id TEXT NOT NULL, nonce TEXT NOT NULL,
                    request_sha256 TEXT NOT NULL, status TEXT NOT NULL
                        CHECK(status IN ('pending','complete')),
                    response_json TEXT, created_at REAL NOT NULL,
                    PRIMARY KEY(peer_uid,request_id), UNIQUE(peer_uid,nonce)
                );
                CREATE TRIGGER IF NOT EXISTS host_event_ipc_requests_no_delete
                    BEFORE DELETE ON host_event_ipc_requests
                    BEGIN SELECT RAISE(ABORT, 'IPC request history is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS host_event_ipc_requests_identity_immutable
                    BEFORE UPDATE ON host_event_ipc_requests
                    WHEN OLD.peer_uid != NEW.peer_uid OR OLD.request_id != NEW.request_id
                      OR OLD.nonce != NEW.nonce OR OLD.request_sha256 != NEW.request_sha256
                      OR OLD.created_at != NEW.created_at
                      OR OLD.status != 'pending' OR NEW.status != 'complete'
                    BEGIN SELECT RAISE(ABORT, 'IPC request identity is immutable'); END;
            """)
        self.service._check_store_protection()

    def _check_socket_identity(self):
        self.service._check_store_protection()
        self._check_socket_parent_protection()
        info = self.path.lstat()
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_gid != self.socket_gid or stat.S_IMODE(info.st_mode) != 0o660
                or (info.st_dev, info.st_ino) != self._socket_identity):
            raise AuthorityError("The host event IPC socket changed identity or permissions.")

    def _check_socket_parent_protection(self):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        descriptors = [os.open("/", flags)]
        try:
            for component in self.path.parent.parts[1:]:
                descriptors.append(os.open(component, flags, dir_fd=descriptors[-1]))
            library = _libc()
            for index, fd in enumerate(descriptors):
                info = os.fstat(fd)
                mode = stat.S_IMODE(info.st_mode)
                safe_sticky_tmp = (info.st_uid == 0 and mode == 0o1777)
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                        or (mode & 0o022 and not safe_sticky_tmp)):
                    raise AuthorityError("The host event socket parent chain is writable by an untrusted identity.")
                if index == len(descriptors) - 1:
                    _check_socket_parent_fd(fd, self.socket_gid, library)
                else:
                    _require_no_acl(library, fd)
        except OSError as exc:
            raise AuthorityError("The host event socket parent chain is unavailable.") from exc
        finally:
            for fd in reversed(descriptors):
                os.close(fd)

    def _unlink_owned_socket(self):
        if self._socket_identity is None:
            return
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            self._socket_identity = None
            return
        if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == self._socket_identity:
            self.path.unlink()
        self._socket_identity = None

    def _handle_connection(self, connection):
        connection.settimeout(self.request_timeout_seconds)
        uid = _peer_uid(connection)
        key = self.client_keys.get(uid)
        if key is None:
            raise AuthorityError("The host event IPC peer UID is not admitted.")
        request = _receive_frame(connection, _MAX_REQUEST_BYTES)
        request_id = request.get("request_id") if isinstance(request, dict) else None
        nonce = request.get("nonce") if isinstance(request, dict) else None
        operation = request.get("operation") if isinstance(request, dict) else None
        response_sent = False

        def send_response(*, ok, result=None):
            nonlocal response_sent
            response = {"schema": _SCHEMA, "request_id": request_id, "nonce": nonce,
                        "operation": operation, "ok": ok, "result": result,
                        "error": None if ok else {"code": "request_rejected"}}
            response["signature"] = _mac(key, b"response", _without_signature(response))
            self._check_socket_identity()
            _send_frame(connection, response, _MAX_RESPONSE_BYTES)
            response_sent = True

        try:
            self._process_request(uid, key, request,
                                  on_result=lambda result: send_response(ok=True, result=result))
        except (AuthorityError, ValidationError, ValueError, KeyError, TypeError):
            if not response_sent:
                send_response(ok=False)

    def _admit_rate(self, uid):
        now = time.monotonic()
        with self._rate_lock:
            entry = self._rate_windows.get(uid)
            if entry is None or now - entry[0] >= self.rate_window_seconds:
                self._rate_windows[uid] = (now, 1)
                return
            if entry[1] >= self.max_requests_per_window:
                raise AuthorityError("The host event IPC client exceeded its request rate.")
            self._rate_windows[uid] = (entry[0], entry[1] + 1)

    def _process_request(self, uid, key, request, *, on_result=None):
        if (not isinstance(request, dict) or set(request) != _REQUEST_FIELDS
                or request.get("schema") != _SCHEMA
                or not _is_hex(request.get("request_id"), _REQUEST_ID_BYTES)
                or not _is_hex(request.get("nonce"), _NONCE_BYTES)
                or request.get("operation") not in {"context_event.commit", "context_history.binding",
                                                     "context_history.read"}
                or not isinstance(request.get("payload"), dict)
                or not isinstance(request.get("signature"), str)):
            raise AuthorityError("The host event IPC request has an invalid closed envelope.")
        unsigned = _without_signature(request)
        if not hmac.compare_digest(_mac(key, b"request", unsigned), request["signature"]):
            raise AuthorityError("The host event IPC request signature is invalid.")
        self._admit_rate(uid)
        request_sha = hashlib.sha256(canonical_json({"peer_uid": uid, **unsigned})).hexdigest()
        with self._dispatch_lock:
            prior = self._reserve_request(uid, request, request_sha)
            # A completed replay is dispatched again so current authorization,
            # receipt revocation, and lifecycle leases are rechecked before data
            # or a committed result is returned.
            with self._request_lease(uid, request["request_id"],
                                    request["nonce"],
                                    request["operation"], request["payload"]) as lease:
                if lease.current() is not True:
                    raise AuthorityError("The host request authorization lease is not current.")
                fence = (self._history_disclosure(request["operation"], request["payload"])
                         if request["operation"] in {"context_history.binding", "context_history.read"}
                         else nullcontext())
                with fence as history_lease:
                    provider = self.service.authority_verifier._host_verifier
                    host_context = getattr(provider, "host_event_write_context", None)
                    token = getattr(lease, "token", None)
                    mediation = (host_context(token, request["payload"])
                                 if request["operation"] == "context_event.commit"
                                 and token is not None and callable(host_context) else nullcontext())
                    with mediation:
                        result = self._dispatch(request["operation"], request["payload"])
                    if lease.current() is not True:
                        raise AuthorityError("The host request authorization lease changed during dispatch.")
                    if history_lease is not None:
                        run_id = request["payload"]["run_id"]
                        after_dispatch = self.service._history_snapshot(run_id, "context-run:" + run_id)
                        if (hashlib.sha256(canonical_json(after_dispatch)).hexdigest() != history_lease.history_sha256
                                or history_lease.current() is not True):
                            raise AuthorityError("The run history changed during disclosure.")
                    if prior is None or prior[2] == "pending":
                        self._complete_request(uid, request["request_id"], request_sha, result)
                    else:
                        _check_replay_result(request["operation"], json.loads(prior[3]), result)
                    if on_result is not None:
                        if lease.current() is not True or (history_lease is not None and history_lease.current() is not True):
                            raise AuthorityError("The host request authorization lease changed before disclosure.")
                        on_result(result)
                        if lease.current() is not True or (history_lease is not None and history_lease.current() is not True):
                            raise AuthorityError("The host request authorization lease changed during disclosure.")
                    return result

    @contextmanager
    def _history_disclosure(self, operation, payload):
        admission = getattr(self, "admit_history", None)
        if not callable(admission):
            raise AuthorityError("History disclosure needs a trusted receipt-set lease.")
        run_id = payload.get("run_id")
        if not isinstance(run_id, str) or not run_id:
            raise AuthorityError("History disclosure needs an exact run ID.")
        history = self.service._history_snapshot(run_id, "context-run:" + run_id)
        digest = hashlib.sha256(canonical_json(history)).hexdigest()
        try:
            receipt_ids = tuple(sorted(proof["receipt_id"] for proof in history["proofs"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise AuthorityError("History disclosure has invalid event receipts.") from exc
        if not receipt_ids or len(receipt_ids) != len(set(receipt_ids)):
            raise AuthorityError("History disclosure needs unique event receipts.")
        with admission(run_id, history, operation) as lease:
            if (getattr(lease, "guarantee", None) != "through_disclosure"
                    or getattr(lease, "history_sha256", None) != digest
                    or getattr(lease, "receipt_ids", None) != receipt_ids
                    or not callable(getattr(lease, "current", None)) or lease.current() is not True):
                raise AuthorityError("The host history receipt-set lease is not current.")
            fresh_history = self.service._history_snapshot(run_id, "context-run:" + run_id)
            if (canonical_json(fresh_history) != canonical_json(history)
                    or lease.current() is not True):
                raise AuthorityError("The run history changed before disclosure.")
            yield lease
            if lease.current() is not True:
                raise AuthorityError("The history receipt-set lease changed during disclosure.")

    @contextmanager
    def _request_lease(self, uid, request_id, nonce, operation, payload):
        payload_digest = hashlib.sha256(canonical_json(payload)).hexdigest()
        lease = self.admit_request(
            peer_uid=uid, request_id=request_id, nonce=nonce, operation=operation,
            payload_sha256=payload_digest,
            payload=payload,
        )
        if (not callable(getattr(lease, "__enter__", None))
                or not callable(getattr(lease, "__exit__", None))):
            raise AuthorityError("A trusted UID-to-authority-principal lease is required for every IPC request.")
        with lease as current_lease:
            bindings = getattr(current_lease, "bindings", None)
            required = {"schema", "peer_uid", "operation", "payload_sha256", "authority_principal_id"}
            if (current_lease is None or not isinstance(bindings, dict) or set(bindings) != required
                    or bindings.get("schema") != "host-event-ipc-admission-v1"
                    or bindings.get("peer_uid") != uid
                    or bindings.get("operation") != operation
                    or bindings.get("payload_sha256") != payload_digest
                    or not isinstance(bindings.get("authority_principal_id"), str)
                    or not bindings["authority_principal_id"].strip()
                    or getattr(current_lease, "guarantee", None) != "through_disclosure"
                    or not callable(getattr(current_lease, "current", None))):
                raise AuthorityError("A trusted UID-to-authority-principal lease is required for every IPC request.")
            if current_lease.current() is not True:
                raise AuthorityError("The host request authorization lease is not current.")
            yield current_lease

    def _reserve_request(self, uid, request, request_sha):
        self.service._check_store_protection()
        with closing(self.service.store._connect()) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT nonce,request_sha256,status,response_json FROM host_event_ipc_requests "
                "WHERE peer_uid=? AND request_id=?", (uid, request["request_id"]),
            ).fetchone()
            nonce_row = db.execute(
                "SELECT request_id,request_sha256 FROM host_event_ipc_requests "
                "WHERE peer_uid=? AND nonce=?", (uid, request["nonce"]),
            ).fetchone()
            if prior is not None:
                if (prior[0] != request["nonce"] or prior[1] != request_sha
                        or nonce_row is None or nonce_row[0] != request["request_id"]):
                    raise AuthorityError("The IPC request ID or nonce already binds another request.")
                db.commit()
                return prior
            if nonce_row is not None:
                raise AuthorityError("The host event IPC nonce was already used.")
            count = db.execute("SELECT COUNT(*) FROM host_event_ipc_requests WHERE peer_uid=?",
                               (uid,)).fetchone()[0]
            if count >= self.max_requests_per_client:
                raise AuthorityError("The durable host event IPC request ledger is full.")
            db.execute("INSERT INTO host_event_ipc_requests VALUES (?,?,?,?, 'pending',NULL,?)",
                       (uid, request["request_id"], request["nonce"], request_sha, time.time()))
            db.commit()
            return None

    def _complete_request(self, uid, request_id, request_sha, result):
        encoded = canonical_json(result).decode("utf-8")
        with closing(self.service.store._connect()) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT status,request_sha256 FROM host_event_ipc_requests "
                             "WHERE peer_uid=? AND request_id=?", (uid, request_id)).fetchone()
            if row is None or row[1] != request_sha or row[0] != "pending":
                raise AuthorityError("The durable IPC request reservation changed before completion.")
            db.execute("UPDATE host_event_ipc_requests SET status='complete',response_json=? "
                       "WHERE peer_uid=? AND request_id=?", (encoded, uid, request_id))
            db.commit()
        self.service._check_store_protection()

    def _dispatch(self, operation, payload):
        if operation == "context_event.commit":
            if set(payload) != {"receipt", "target", "operation_id", "event_type", "payload",
                                "operation_receipts"}:
                raise AuthorityError("The host event commit request has invalid fields.")
            if (not isinstance(payload["receipt"], Mapping)
                    or not isinstance(payload["target"], Mapping)
                    or not isinstance(payload["payload"], Mapping)
                    or not isinstance(payload["operation_receipts"], list)
                    or any(not isinstance(item, Mapping) for item in payload["operation_receipts"])):
                raise AuthorityError("The host event commit request has invalid exact bindings.")
            target = _target(payload["target"])
            if payload["event_type"] == "task_map_amended":
                from .host_event_commit import _event_mapping
                from .task_map import _amendment_from_body
                prefix = "context-task-map:"
                run_id = target.workflow_stream.removeprefix(prefix)
                bindings = getattr(self, "_task_map_runs", {})
                admission = getattr(self, "_task_map_admission", None)
                selected = bindings.get(run_id) if target.workflow_stream.startswith(prefix) else None
                if (selected is None or not callable(getattr(admission, "publish_amendment", None))
                        or payload["operation_receipts"] != []
                        or payload["payload"].get("schema") != "task-map-amendment-v1"):
                    raise AuthorityError("The host has not configured this task map operation.")
                amendment = _amendment_from_body(payload["payload"].get("amendment"))
                _candidate, result = admission.publish_amendment(
                    run_id, selected[0], implementation_area_paths=selected[1], amendment=amendment,
                    target=target, receipt=payload["receipt"], operation_id=payload["operation_id"])
                if json_value(result.event.payload) != json_value(payload["payload"]):
                    raise AuthorityError("The host task map result differs from the requested event.")
                proof = self.service._proof_from_committed_transition(
                    payload["operation_id"], payload["receipt"], target, result.event)
                self.service._persist_proof(payload["operation_id"], proof)
                return {"event": _event_mapping(result.event), "proof": proof, "replayed": result.replayed}
            return self.service.commit_context_event(
                payload["receipt"], target, operation_id=payload["operation_id"],
                event_type=payload["event_type"], payload=payload["payload"],
                operation_receipts=payload["operation_receipts"],
            )
        if operation == "context_history.binding":
            if set(payload) != {"run_id", "receipt", "target", "operation_id"}:
                raise AuthorityError("The host history binding request has invalid fields.")
            run_id = payload["run_id"]
            if (not isinstance(run_id, str) or not isinstance(payload["receipt"], Mapping)
                    or not isinstance(payload["target"], Mapping)
                    or not isinstance(payload["operation_id"], str)):
                raise AuthorityError("The host history binding request lacks an exact signed authorization.")
            target = _target(payload["target"])
            stream = "context-run:" + run_id
            binding = {"run_id": run_id}
            if (target.action != "context_run_history_binding" or target.workflow_stream != stream
                    or target.scope != ("context:run-history-binding:" + run_id,)
                    or payload["receipt"].get("operation_sha256")
                    != authority_operation_sha256(target, "context_run_history_binding", binding)):
                raise AuthorityError("The history binding receipt does not authorize this run scope.")
            self.service.authority_verifier.verify(
                payload["receipt"], target, idempotency_key=payload["operation_id"],
            )
            return self.service.history_read_binding(run_id)
        if operation == "context_history.read":
            if set(payload) != {"run_id", "receipt", "target", "operation_id"}:
                raise AuthorityError("The host history read request has invalid fields.")
            if not isinstance(payload["receipt"], Mapping) or not isinstance(payload["target"], Mapping):
                raise AuthorityError("The host history read lacks an exact signed target and receipt.")
            target = _target(payload["target"])
            return self.service.read_authenticated_history(
                payload["run_id"], payload["receipt"], target,
                operation_id=payload["operation_id"],
            )
        raise AuthorityError("The host event IPC operation is not supported.")


class _HostEventIPCHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.server._handle_connection(self.request)
        except Exception:
            # Unauthenticated peers and malformed frames receive no oracle.
            return


class HostEventStoreIPCClient:
    """Create and send signed host event requests over Unix IPC."""

    def __init__(self, socket_path, *, key: bytes, server_uid: int, timeout_seconds=5.0,
                 max_frame_bytes=_MAX_RESPONSE_BYTES):
        if (not isinstance(key, bytes) or len(key) < 32 or type(server_uid) is not int or server_uid < 0
                or type(timeout_seconds) not in {int, float}
                or not 0.1 <= timeout_seconds <= 30
                or type(max_frame_bytes) is not int
                or not _MAX_REQUEST_BYTES <= max_frame_bytes <= _MAX_RESPONSE_BYTES):
            raise ValidationError("Host event IPC client configuration is invalid.")
        self.socket_path = os.fspath(socket_path)
        self.key = key
        self.server_uid = server_uid
        self.timeout_seconds = float(timeout_seconds)
        self.max_frame_bytes = max_frame_bytes

    def prepare_request(self, operation, payload, *, request_id=None, nonce=None):
        if operation not in {"context_event.commit", "context_history.binding", "context_history.read"}:
            raise ValidationError("The host event IPC operation is not supported.")
        if not isinstance(payload, Mapping):
            raise ValidationError("Host event IPC payloads must be objects.")
        request_id = secrets.token_hex(_REQUEST_ID_BYTES // 2) if request_id is None else request_id
        nonce = secrets.token_hex(_NONCE_BYTES // 2) if nonce is None else nonce
        if not _is_hex(request_id, _REQUEST_ID_BYTES) or not _is_hex(nonce, _NONCE_BYTES):
            raise ValidationError("Host event IPC IDs must use bounded hexadecimal values.")
        unsigned = {"schema": _SCHEMA, "request_id": request_id, "nonce": nonce,
                    "operation": operation, "payload": json_value(payload)}
        return {**unsigned, "signature": _mac(self.key, b"request", unsigned)}

    def send(self, request):
        raw = canonical_json(request)
        if len(raw) > _MAX_REQUEST_BYTES:
            raise ValidationError("The host event IPC request exceeds its size limit.")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(self.timeout_seconds)
            connection.connect(self.socket_path)
            if _peer_uid(connection) != self.server_uid:
                raise AuthorityError("The host event IPC server UID is not the configured service identity.")
            connection.sendall(struct.pack(">I", len(raw)) + raw)
            response = _receive_frame(connection, self.max_frame_bytes)
        required = {"schema", "request_id", "nonce", "operation", "ok", "result", "error", "signature"}
        if (not isinstance(response, dict) or set(response) != required
                or response.get("schema") != _SCHEMA
                or response.get("request_id") != request.get("request_id")
                or response.get("nonce") != request.get("nonce")
                or response.get("operation") != request.get("operation")):
            raise AuthorityError("The host event IPC response does not match its request.")
        expected = _mac(self.key, b"response", _without_signature(response))
        if not hmac.compare_digest(expected, response["signature"]):
            raise AuthorityError("The host event IPC response signature is invalid.")
        if response["ok"] is not True:
            raise AuthorityError("The host event service rejected the request.")
        return response["result"]

    def commit_context_event(self, receipt, target, *, operation_id, event_type, payload,
                             operation_receipts=(), request_id=None, nonce=None):
        request = self.prepare_request("context_event.commit", {
            "receipt": receipt, "target": target, "operation_id": operation_id,
            "event_type": event_type, "payload": payload,
            "operation_receipts": list(operation_receipts),
        }, request_id=request_id, nonce=nonce)
        return self.send(request)

    def history_read_binding(self, run_id, receipt, target, *, operation_id,
                             request_id=None, nonce=None):
        request = self.prepare_request("context_history.binding", {
            "run_id": run_id, "receipt": receipt, "target": target,
            "operation_id": operation_id,
        }, request_id=request_id, nonce=nonce)
        return self.send(request)

    def read_authenticated_history(self, run_id, receipt, target, *, operation_id,
                                   request_id=None, nonce=None):
        request = self.prepare_request("context_history.read", {
            "run_id": run_id, "receipt": receipt, "target": target,
            "operation_id": operation_id,
        }, request_id=request_id, nonce=nonce)
        return self.send(request)


def _without_signature(value):
    return {key: item for key, item in value.items() if key != "signature"}


def _is_hex(value, length):
    return (isinstance(value, str) and len(value) == length
            and all(char in "0123456789abcdef" for char in value))


def _check_replay_result(operation, saved, current):
    if operation == "context_event.commit":
        saved = {key: value for key, value in saved.items() if key != "replayed"}
        current = {key: value for key, value in current.items() if key != "replayed"}
        # History materialization assigns a fresh display timestamp on replay;
        # the immutable event digest and signed commit proof bind event identity.
        for result in (saved, current):
            event = result.get("event")
            if isinstance(event, dict):
                result["event"] = {key: value for key, value in event.items() if key != "created_at"}
    if canonical_json(saved) != canonical_json(current):
        raise AuthorityError("An idempotent IPC request no longer returns its retained result.")
