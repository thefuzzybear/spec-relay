"""Focused host event IPC tests using the host commit test fixture."""

from contextlib import closing
import ctypes
from contextlib import contextmanager
import errno
import importlib
import json
import os
import socket
from pathlib import Path
import struct
import threading
import time
import unittest
from unittest.mock import patch

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.host_event_store_ipc import (
    HostEventStoreIPCClient,
    HostEventStoreIPCServer,
    _check_socket_parent_fd,
    _peer_uid,
)
from ub_execute.context_bundle.host_event_runtime import HostEventRuntimeIPC
from ub_execute.context_bundle.identity import canonical_json, sha256_bytes


class HostEventStoreIPCTests(unittest.TestCase):
    def setUp(self):
        fixture = importlib.import_module("test_host_event_commit").HostEventCommitTests("run")
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        self.fixture = fixture
        self.service = fixture.service
        self.server = object.__new__(HostEventStoreIPCServer)
        self.server.service = self.service
        self.server.max_requests_per_client = 50
        self.server._dispatch_lock = threading.RLock()
        self.server._rate_lock = threading.Lock()
        self.server._rate_windows = {}
        self.server.max_requests_per_window = 1000
        self.server.rate_window_seconds = 60.0
        self.server.admit_request = self._admit_request
        self.server.request_timeout_seconds = 3.0
        self.history_admissions = []
        self.history_lease_current = True
        self.server.admit_history = self._admit_history
        self.server._install_request_ledger()
        self.dispatch_calls = []
        self.key = b"k" * 32
        self.client = HostEventStoreIPCClient("/unused.sock", key=self.key,
                                              server_uid=os.geteuid())

    def _admit_request(self, *, peer_uid, request_id, nonce, operation, payload_sha256, payload):
        """Test-only host lease: bind this fixture UID to its test authority signer."""
        if peer_uid != os.geteuid():
            raise AuthorityError("Fixture client UID is not admitted.")
        receipt = payload.get("receipt")
        if not isinstance(receipt, dict):
            raise AuthorityError("Fixture request has no host receipt.")
        principal_id = self.fixture.provider.verify_receipt(receipt).principal_id

        class Lease:
            guarantee = "through_disclosure"

            def __init__(self, bindings):
                self.bindings = bindings

            def current(self):
                return True

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        return Lease({
            "schema": "host-event-ipc-admission-v1", "peer_uid": peer_uid,
            "operation": operation, "payload_sha256": payload_sha256,
            "authority_principal_id": principal_id,
        })

    @contextmanager
    def _admit_history(self, run_id, history, operation):
        """Test-only disclosure authority bound to every event receipt in a snapshot."""
        history_sha256 = sha256_bytes(canonical_json(history))
        receipt_ids = tuple(sorted(proof["receipt_id"] for proof in history["proofs"]))
        captured = {"run_id": run_id, "operation": operation,
                    "history_sha256": history_sha256, "receipt_ids": receipt_ids}
        self.history_admissions.append(captured)

        class HistoryDisclosureLease:
            guarantee = "through_disclosure"

            def __init__(self):
                self.history_sha256 = history_sha256
                self.receipt_ids = receipt_ids

            def current(inner_self):
                return (self.history_lease_current is True
                        and inner_self.history_sha256 == captured["history_sha256"]
                        and inner_self.receipt_ids == captured["receipt_ids"])

        lease = HistoryDisclosureLease()
        yield lease

    def test_pending_request_retry_completes_after_crash_before_response_persist(self):
        request = self.client.prepare_request("context_event.commit",
                                              {"receipt": {"host_signature": "verified-fixture"}},
                                              request_id="a" * 64, nonce="b" * 32)
        original_complete = self.server._complete_request
        attempts = 0

        def fail_once(*args):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise RuntimeError("simulated crash before completion receipt")
            return original_complete(*args)

        fake_dispatch = lambda operation, payload: (
            self.dispatch_calls.append((operation, payload)) or {"value": "committed"}
        )
        with patch.object(self.server, "_dispatch", side_effect=fake_dispatch), \
                patch.object(self.server, "_complete_request", side_effect=fail_once):
            with self.assertRaises(RuntimeError):
                self.server._process_request(os.geteuid(), self.key, request)
        with closing(self.service.store._connect()) as db:
            row = db.execute("SELECT status FROM host_event_ipc_requests WHERE peer_uid=? AND request_id=?",
                             (os.geteuid(), "a" * 64)).fetchone()
        self.assertEqual("pending", row[0])

        with patch.object(self.server, "_dispatch", side_effect=fake_dispatch), \
                patch.object(self.server, "_complete_request", side_effect=fail_once):
            result = self.server._process_request(os.geteuid(), self.key, request)
        self.assertEqual({"value": "committed"}, result)
        self.assertEqual(2, len(self.dispatch_calls))
        with closing(self.service.store._connect()) as db:
            row = db.execute("SELECT status,response_json FROM host_event_ipc_requests WHERE peer_uid=? AND request_id=?",
                             (os.geteuid(), "a" * 64)).fetchone()
        self.assertEqual("complete", row[0])
        self.assertEqual({"value": "committed"}, json.loads(row[1]))

    def test_transient_history_failure_remains_retryable(self):
        request = self.client.prepare_request("context_event.commit",
            {"receipt": {"host_signature": "verified-fixture"}},
            request_id="2" * 64, nonce="3" * 32)
        with patch.object(self.server, "_dispatch", side_effect=[OSError("temporary"), {"ok": True}]):
            with self.assertRaises(OSError):
                self.server._process_request(os.geteuid(), self.key, request)
            self.assertEqual({"ok": True}, self.server._process_request(os.geteuid(), self.key, request))

    def test_event_store_dispatch_is_idempotent_for_an_exact_ipc_retry(self):
        target = self.fixture._target()
        payload = {"run_id": "run-1", "schema": "context-run-genesis-v1"}
        dependencies = self.fixture._genesis_dependencies()
        self.fixture.expected_dependencies = dependencies
        receipt = self.fixture._receipt(target, "genesis-direct-ipc", "runtime_initialized", payload)
        request = self.client.prepare_request("context_event.commit", {
            "receipt": receipt, "target": target.to_claim(),
            "operation_id": "genesis-direct-ipc", "event_type": "runtime_initialized",
            "payload": payload, "operation_receipts": list(dependencies),
        }, request_id="2" * 64, nonce="3" * 32)
        first = self.server._process_request(os.geteuid(), self.key, request)
        replay = self.server._process_request(os.geteuid(), self.key, request)
        self.assertEqual(first["event"]["event_sha256"], replay["event"]["event_sha256"])
        self.assertTrue(replay["replayed"])

    def test_socket_directory_requires_exact_service_owned_0710_and_group(self):
        directory = Path(self.fixture.root / "socket-dir")
        directory.mkdir(mode=0o700)
        os.chown(directory, -1, os.getegid())
        directory.chmod(0o710)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with patch("ub_execute.context_bundle.host_event_store_ipc._require_no_acl") as no_acl:
                _check_socket_parent_fd(fd, os.getegid(), object())
                no_acl.assert_called_once()
            with self.assertRaises(AuthorityError):
                _check_socket_parent_fd(fd, os.getegid() + 1, object())
            directory.chmod(0o740)
            with self.assertRaises(AuthorityError):
                _check_socket_parent_fd(fd, os.getegid(), object())
            directory.chmod(0o730)
            with self.assertRaises(AuthorityError):
                _check_socket_parent_fd(fd, os.getegid(), object())
        finally:
            os.close(fd)

    def test_mac_peer_uid_fallback_uses_native_getpeereid(self):
        class FakeConnection:
            def fileno(self):
                return 9

        def native(_fd, uid_ptr, gid_ptr):
            ctypes.cast(uid_ptr, ctypes.POINTER(ctypes.c_uint)).contents.value = 4321
            ctypes.cast(gid_ptr, ctypes.POINTER(ctypes.c_uint)).contents.value = 8765
            return 0

        library = type("Library", (), {})()
        library.getpeereid = native
        with patch("ub_execute.context_bundle.host_event_store_ipc.ctypes.CDLL",
                   return_value=library):
            self.assertEqual(4321, _peer_uid(FakeConnection()))

    def test_client_checks_server_uid_before_sending_request(self):
        request = self.client.prepare_request("context_history.read", {"run_id": "run"})

        class FakeSocket:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def settimeout(self, _timeout):
                pass

            def connect(self, _path):
                pass

            def fileno(self):
                return 10

            def sendall(self, _data):
                raise AssertionError("request must not be sent to the wrong server UID")

        with patch("ub_execute.context_bundle.host_event_store_ipc.socket.socket",
                   return_value=FakeSocket()), \
                patch("ub_execute.context_bundle.host_event_store_ipc._peer_uid", return_value=os.geteuid() + 1):
            with self.assertRaises(AuthorityError):
                self.client.send(request)

    def test_client_rate_window_is_bounded_per_authenticated_uid(self):
        self.server._rate_lock = threading.Lock()
        self.server._rate_windows = {}
        self.server.max_requests_per_window = 1
        self.server.rate_window_seconds = 60.0
        self.server._admit_rate(1234)
        with self.assertRaises(AuthorityError):
            self.server._admit_rate(1234)

    def test_wrong_uid_binding_is_rejected_before_dispatch_and_remains_retryable(self):
        request = self.client.prepare_request("context_history.read", {
            "run_id": "run", "receipt": {"host_signature": "verified-fixture"},
        },
                                              request_id="f" * 64, nonce="1" * 32)

        def wrong_uid(**kwargs):
            lease = self._admit_request(**kwargs)
            lease.bindings["peer_uid"] += 1
            return lease

        self.server.admit_request = wrong_uid
        with self.assertRaises(AuthorityError):
            self.server._process_request(os.geteuid(), self.key, request)
        with closing(self.service.store._connect()) as db:
            row = db.execute("SELECT status,response_json FROM host_event_ipc_requests "
                             "WHERE peer_uid=? AND request_id=?", (os.geteuid(), "f" * 64)).fetchone()
        self.assertEqual("pending", row[0])
        self.assertIsNone(row[1])

    def test_context_manager_lease_is_entered_before_binding_validation_and_always_closed(self):
        closed = []

        class Lease:
            guarantee = "through_disclosure"
            bindings = {"schema": "host-event-ipc-admission-v1", "peer_uid": -1,
                        "operation": "context_history.read", "payload_sha256": "0" * 64,
                        "authority_principal_id": "host-agent:fixture"}

            def current(self):
                return True

        @contextmanager
        def provider(**_kwargs):
            try:
                yield Lease()
            finally:
                closed.append(True)

        self.server.admit_request = provider
        with self.assertRaises(AuthorityError):
            with self.server._request_lease(os.geteuid(), "a" * 64, "b" * 32,
                                            "context_history.read", {"run_id": "r"}):
                self.fail("invalid binding must not reach dispatch")
        self.assertEqual([True], closed)

    def test_disclosure_lease_blocks_revocation_until_response_send_completes(self):
        gate = threading.Lock()
        revoke_done = threading.Event()
        key = self.key
        request = self.client.prepare_request(
            "context_event.commit", {"receipt": {"host_signature": "verified-fixture"}},
            request_id="4" * 64, nonce="5" * 32,
        )
        frame = canonical_json(request)
        incoming = bytearray(struct.pack(">I", len(frame)) + frame)

        class DisclosureLease:
            guarantee = "through_disclosure"

            def __init__(self, bindings):
                self.bindings = bindings
                self.held = False

            def current(self):
                return self.held and gate.locked()

            def __enter__(self):
                gate.acquire()
                self.held = True
                return self

            def __exit__(self, *_args):
                self.held = False
                gate.release()
                return False

        def admit(*, peer_uid, request_id, nonce, operation, payload_sha256, payload):
            return DisclosureLease({
                "schema": "host-event-ipc-admission-v1", "peer_uid": peer_uid,
                "operation": operation, "payload_sha256": payload_sha256,
                "authority_principal_id": "host-agent:fixture",
            })

        class FakeConnection:
            def __init__(self):
                self.sent = bytearray()

            def settimeout(self, _timeout):
                pass

            def recv(self, size):
                part = bytes(incoming[:size])
                del incoming[:size]
                return part

            def sendall(self, data):
                self.assert_lease_held()
                revoker = threading.Thread(target=self.try_revoke)
                revoker.start()
                time.sleep(0.05)
                if revoke_done.is_set():
                    raise AssertionError("authority revocation must wait until the response send ends")
                self.sent.extend(data)
                self.revoker = revoker

            @staticmethod
            def assert_lease_held():
                if not gate.locked():
                    raise AssertionError("host authorization lease ended before response send")

            @staticmethod
            def try_revoke():
                with gate:
                    revoke_done.set()

        connection = FakeConnection()
        self.server.client_keys = {os.geteuid(): key}
        self.server.request_timeout_seconds = 3.0
        self.server.admit_request = admit
        self.server._dispatch = lambda _operation, _payload: {"authorized_history": "held"}
        self.server._check_socket_identity = lambda: None
        with patch("ub_execute.context_bundle.host_event_store_ipc._peer_uid", return_value=os.geteuid()):
            self.server._handle_connection(connection)
        connection.revoker.join(timeout=1)
        self.assertTrue(revoke_done.is_set())
        self.assertTrue(connection.sent)

    def _history_read_request(self, *, request_id="6" * 64, nonce="7" * 32):
        self._seed_two_event_history()
        return self.client.prepare_request("context_history.read", {
            "run_id": "run-1", "receipt": {"host_signature": "verified-fixture"},
            "target": {}, "operation_id": "history-read-test",
        }, request_id=request_id, nonce=nonce)

    def _seed_two_event_history(self):
        genesis = self.fixture._commit_genesis()
        target = self.fixture._target(
            action="context_task_claim", revision=1,
            head=genesis["event"]["event_sha256"],
        )
        payload = {"run_id": "run-1", "task_id": "task-1", "actor": "fixture"}
        receipt = self.fixture._receipt(target, "history-task-claim", "context_task_claimed", payload)
        self.fixture.service.commit_context_event(
            receipt, target, operation_id="history-task-claim",
            event_type="context_task_claimed", payload=payload,
        )

    def test_history_disclosure_lease_binds_exact_snapshot_and_every_event_receipt(self):
        request = self._history_read_request()
        original_snapshot = self.service._history_snapshot
        snapshots = []

        def record_snapshot(run_id, stream):
            snapshot = original_snapshot(run_id, stream)
            snapshots.append(snapshot)
            return snapshot

        with patch.object(self.service, "_history_snapshot", side_effect=record_snapshot), \
                patch.object(self.server, "_dispatch", return_value={"disclosed": True}) as dispatch:
            result = self.server._process_request(os.geteuid(), self.key, request)

        self.assertEqual({"disclosed": True}, result)
        self.assertEqual("run-1", self.history_admissions[0]["run_id"])
        self.assertEqual("context_history.read", self.history_admissions[0]["operation"])
        self.assertEqual(sha256_bytes(canonical_json(snapshots[0])),
                         self.history_admissions[0]["history_sha256"])
        self.assertEqual(tuple(sorted(proof["receipt_id"] for proof in snapshots[0]["proofs"])),
                         self.history_admissions[0]["receipt_ids"])
        self.assertEqual(2, len(self.history_admissions[0]["receipt_ids"]))
        self.assertGreaterEqual(len(snapshots), 3)
        self.assertTrue(all(snapshot == snapshots[0] for snapshot in snapshots[1:]))
        dispatch.assert_called_once()

    def test_missing_or_revoked_history_lease_fails_closed_before_dispatch(self):
        request = self._history_read_request(request_id="8" * 64, nonce="9" * 32)
        self.server.admit_history = None
        with patch.object(self.server, "_dispatch") as dispatch, \
                patch.object(self.server, "_complete_request") as complete:
            with self.assertRaises(AuthorityError):
                self.server._process_request(os.geteuid(), self.key, request)
            dispatch.assert_not_called()
            complete.assert_not_called()

        self.server.admit_history = self._admit_history
        self.history_lease_current = False
        request = self.client.prepare_request("context_history.read", {
            "run_id": "run-1", "receipt": {"host_signature": "verified-fixture"},
            "target": {}, "operation_id": "history-read-test",
        }, request_id="a" * 64, nonce="b" * 32)
        with patch.object(self.server, "_dispatch") as dispatch, \
                patch.object(self.server, "_complete_request") as complete:
            with self.assertRaises(AuthorityError):
                self.server._process_request(os.geteuid(), self.key, request)
            dispatch.assert_not_called()
            complete.assert_not_called()

    def test_history_change_under_disclosure_lease_is_rejected(self):
        request = self._history_read_request(request_id="c" * 64, nonce="d" * 32)
        original_snapshot = self.service._history_snapshot
        first = original_snapshot("run-1", "context-run:run-1")
        changed = dict(first, head={"revision": first["head"]["revision"],
                                    "event_sha256": "f" * 64})
        with patch.object(self.service, "_history_snapshot", side_effect=[first, changed]), \
                patch.object(self.server, "_dispatch", return_value={"ignored": True}) as dispatch, \
                patch.object(self.server, "_complete_request") as complete:
            with self.assertRaises(AuthorityError):
                self.server._process_request(os.geteuid(), self.key, request)
            dispatch.assert_not_called()
            complete.assert_not_called()

    def test_history_disclosure_lease_is_held_through_socket_response_send(self):
        self._seed_two_event_history()
        request = self.client.prepare_request("context_history.read", {
            "run_id": "run-1", "receipt": {"host_signature": "verified-fixture"},
            "target": {}, "operation_id": "history-read-disclose",
        }, request_id="e" * 64, nonce="f" * 32)
        frame = canonical_json(request)
        incoming = bytearray(struct.pack(">I", len(frame)) + frame)
        gate = threading.Lock()

        @contextmanager
        def held_history_lease(run_id, history, operation):
            self.assertEqual("run-1", run_id)
            self.assertEqual("context_history.read", operation)
            class Lease:
                guarantee = "through_disclosure"
                history_sha256 = sha256_bytes(canonical_json(history))
                receipt_ids = tuple(sorted(proof["receipt_id"] for proof in history["proofs"]))

                def current(inner_self):
                    return gate.locked()

            gate.acquire()
            try:
                yield Lease()
            finally:
                gate.release()

        class FakeConnection:
            def __init__(inner_self):
                inner_self.sent = bytearray()

            def settimeout(inner_self, _timeout):
                pass

            def recv(inner_self, size):
                part = bytes(incoming[:size])
                del incoming[:size]
                return part

            def sendall(inner_self, data):
                if not gate.locked():
                    raise AssertionError("History disclosure lease ended before response transmission.")
                inner_self.sent.extend(data)

        self.server.admit_history = held_history_lease
        self.server.client_keys = {os.geteuid(): self.key}
        self.server._check_socket_identity = lambda: None
        self.server._dispatch = lambda _operation, _payload: {"authorized_history": True}
        self.server._history_snapshot = lambda run_id, stream: self.fixture.service._history_snapshot(run_id, stream)
        connection = FakeConnection()
        with patch("ub_execute.context_bundle.host_event_store_ipc._peer_uid", return_value=os.geteuid()):
            self.server._handle_connection(connection)
        self.assertTrue(connection.sent)

    def test_history_binding_also_requires_exact_history_disclosure_lease(self):
        request = self._history_read_request(request_id="a" * 64, nonce="b" * 32)
        unsigned = {key: value for key, value in request.items() if key != "signature"}
        # Re-sign the exact envelope for the binding route. The payload receipt
        # remains a test-only fixture receipt; the disclosure lease is exercised
        # independently from route-level receipt validation.
        unsigned["operation"] = "context_history.binding"
        unsigned["payload"]["operation_id"] = "history-binding-test"
        request = {**unsigned, "signature": self.client.prepare_request(
            "context_history.binding", unsigned["payload"],
            request_id="a" * 64, nonce="b" * 32,
        )["signature"]}
        with patch.object(self.server, "_dispatch", return_value={"binding": True}) as dispatch:
            result = self.server._process_request(os.geteuid(), self.key, request)
        self.assertEqual({"binding": True}, result)
        self.assertEqual("context_history.binding", self.history_admissions[-1]["operation"])
        self.assertEqual(tuple(sorted(proof["receipt_id"] for proof in
                                       self.service._history_snapshot("run-1", "context-run:run-1")["proofs"])),
                         self.history_admissions[-1]["receipt_ids"])
        self.assertEqual(2, len(self.history_admissions[-1]["receipt_ids"]))
        dispatch.assert_called_once()

    def test_commit_requests_do_not_require_history_disclosure_lease(self):
        target = self.fixture._target()
        payload = {"run_id": "run-1", "schema": "context-run-genesis-v1"}
        dependencies = self.fixture._genesis_dependencies()
        self.fixture.expected_dependencies = dependencies
        receipt = self.fixture._receipt(target, "genesis-no-history-lease", "runtime_initialized", payload)
        request = self.client.prepare_request("context_event.commit", {
            "receipt": receipt, "target": target.to_claim(),
            "operation_id": "genesis-no-history-lease", "event_type": "runtime_initialized",
            "payload": payload, "operation_receipts": list(dependencies),
        }, request_id="1" * 64, nonce="2" * 32)
        self.server.admit_history = None
        result = self.server._process_request(os.geteuid(), self.key, request)
        self.assertEqual("runtime_initialized", result["event"]["event_type"])

    def test_through_commit_lease_is_not_accepted_for_response_disclosure(self):
        class Lease:
            guarantee = "through_commit"
            bindings = {"schema": "host-event-ipc-admission-v1", "peer_uid": os.geteuid(),
                        "operation": "context_history.read", "payload_sha256": "0" * 64,
                        "authority_principal_id": "host-agent:fixture"}

            def current(self):
                return True

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        self.server.admit_request = lambda **_kwargs: Lease()
        with self.assertRaises(AuthorityError):
            with self.server._request_lease(os.geteuid(), "a" * 64, "b" * 32,
                                            "context_history.read", {"run_id": "r"}):
                self.fail("a through-commit lease must not disclose a response")

    def test_history_binding_requires_current_run_scoped_host_receipt(self):
        run_id = "run-1"
        stream = "context-run:" + run_id
        target = type("Target", (), {
            "action": "context_run_history_binding", "workflow_stream": stream,
            "scope": ("context:run-history-binding:" + run_id,),
        })()
        receipt = {"operation_sha256": "c" * 64}
        with patch("ub_execute.context_bundle.host_event_store_ipc._target", return_value=target), \
                patch("ub_execute.context_bundle.host_event_store_ipc.authority_operation_sha256",
                      return_value="c" * 64), \
                patch.object(self.service.authority_verifier, "verify") as verify, \
                patch.object(self.service, "history_read_binding", return_value={"head": {}}) as read:
            result = self.server._dispatch("context_history.binding", {
                "run_id": run_id, "receipt": receipt, "target": {}, "operation_id": "read-bind",
            })
        verify.assert_called_once_with(receipt, target, idempotency_key="read-bind")
        read.assert_called_once_with(run_id)
        self.assertEqual({"head": {}}, result)

        target.scope = ("context:run-history-binding:other",)
        with patch("ub_execute.context_bundle.host_event_store_ipc._target", return_value=target), \
                patch("ub_execute.context_bundle.host_event_store_ipc.authority_operation_sha256",
                      return_value="c" * 64):
            with self.assertRaises(AuthorityError):
                self.server._dispatch("context_history.binding", {
                    "run_id": run_id, "receipt": receipt, "target": {}, "operation_id": "read-bind",
                })

    def test_close_waits_for_active_request_before_closing_owned_service(self):
        socket_dir = Path(self.fixture.root / "close-ipc")
        socket_dir.mkdir(mode=0o710)
        os.chown(socket_dir, -1, os.getegid())
        socket_dir.chmod(0o710)
        server = HostEventStoreIPCServer(
            socket_dir / "events.sock", self.service, {os.geteuid(): self.key},
            socket_gid=os.getegid(), admit_request=self._admit_request,
        )
        entered, release, closed = threading.Event(), threading.Event(), threading.Event()
        self.addCleanup(release.set)
        server._owns_service = True

        def hold_request(_connection):
            entered.set()
            release.wait(5)

        with patch.object(server, "_handle_connection", side_effect=hold_request), \
             patch.object(self.service, "close", side_effect=closed.set):
            server.start()
            with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as connection:
                connection.connect(str(server.path))
                self.assertTrue(entered.wait(3))
                closer = threading.Thread(target=server.close)
                closer.start()
                try:
                    self.assertFalse(closed.wait(1))
                    self.assertTrue(closer.is_alive())
                finally:
                    release.set()
                    closer.join(5)
                self.assertFalse(closer.is_alive())
                self.assertTrue(closed.is_set())

    def test_real_unix_socket_commits_retries_and_reads_scoped_history(self):
        socket_dir = Path(self.fixture.root / "ipc")
        socket_dir.mkdir(mode=0o700)
        os.chown(socket_dir, -1, os.getegid())
        socket_dir.chmod(0o710)
        socket_path = socket_dir / "events.sock"
        try:
            server = HostEventStoreIPCServer(
                socket_path, self.service, {os.geteuid(): self.key}, socket_gid=os.getegid(),
                admit_request=self._admit_request,
            )
        except PermissionError as exc:
            if exc.errno in {errno.EPERM, errno.EACCES}:
                self.skipTest("Unix socket bind permissions are restricted by the current sandbox.")
            raise
        self.addCleanup(server.close)
        server.admit_history = self._admit_history
        server.start()
        ipc_client = HostEventStoreIPCClient(socket_path, key=self.key,
                                             server_uid=os.geteuid())

        target = self.fixture._target()
        payload = {"run_id": "run-1", "schema": "context-run-genesis-v1"}
        dependencies = self.fixture._genesis_dependencies()
        self.fixture.expected_dependencies = dependencies
        receipt = self.fixture._receipt(target, "genesis-ipc", "runtime_initialized", payload)
        first = ipc_client.commit_context_event(
            receipt, target.to_claim(), operation_id="genesis-ipc", event_type="runtime_initialized",
            payload=payload, operation_receipts=dependencies,
            request_id="d" * 64, nonce="e" * 32,
        )
        replay = ipc_client.commit_context_event(
            receipt, target.to_claim(), operation_id="genesis-ipc", event_type="runtime_initialized",
            payload=payload, operation_receipts=dependencies,
            request_id="d" * 64, nonce="e" * 32,
        )
        self.assertIn("created_at", replay["event"])
        self.assertEqual(first["event"]["event_sha256"], replay["event"]["event_sha256"])
        self.assertTrue(replay["replayed"])

        bind_target = self.fixture._target(
            action="context_run_history_binding", revision=1,
            head=first["event"]["event_sha256"],
            scope=("context:run-history-binding:run-1",),
        )
        bind_payload = {"run_id": "run-1"}
        bind_receipt = self.fixture._receipt(
            bind_target, "history-bind-ipc", "context_run_history_binding", bind_payload,
        )
        binding = ipc_client.history_read_binding(
            "run-1", bind_receipt, bind_target.to_claim(), operation_id="history-bind-ipc",
        )
        read_target = self.fixture._target(
            action="context_run_history_read", revision=binding["head"]["revision"],
            head=binding["head"]["event_sha256"],
            scope=("context:run-history:" + binding["history_sha256"],),
        )
        read_payload = {"run_id": "run-1", "history_sha256": binding["history_sha256"],
                        "head": binding["head"]}
        read_receipt = self.fixture._receipt(
            read_target, "history-read-ipc", "context_run_history_read", read_payload,
        )
        history = ipc_client.read_authenticated_history(
            "run-1", read_receipt, read_target.to_claim(), operation_id="history-read-ipc",
        )
        self.assertEqual(first["event"]["event_sha256"], history["head"]["event_sha256"])
        self.assertEqual(1, len(history["events"]))

    def test_real_socket_host_event_runtime_commit_retry_and_authorized_history(self):
        """Test-only admission fixture binds this test UID to its signed fixture principal."""
        socket_dir = Path(self.fixture.root / "runtime-ipc")
        socket_dir.mkdir(mode=0o700)
        os.chown(socket_dir, -1, os.getegid())
        socket_dir.chmod(0o710)
        socket_path = socket_dir / "runtime.sock"
        try:
            server = HostEventStoreIPCServer(
                socket_path, self.service, {os.geteuid(): self.key}, socket_gid=os.getegid(),
                admit_request=self._admit_request,
            )
        except PermissionError as exc:
            if exc.errno in {errno.EPERM, errno.EACCES}:
                self.skipTest("Unix socket bind permissions are restricted by the current sandbox.")
            raise
        self.addCleanup(server.close)
        server.admit_history = self._admit_history
        server.start()
        client = HostEventStoreIPCClient(socket_path, key=self.key, server_uid=os.geteuid())

        def authorize_binding(run_id):
            head = self.service.store.read_head("context-run:" + run_id)
            target = self.fixture._target(
                action="context_run_history_binding", revision=head.revision,
                head=head.digest, scope=("context:run-history-binding:" + run_id,),
            )
            operation_id = "runtime-bind-" + run_id
            payload = {"run_id": run_id}
            return {"receipt": self.fixture._receipt(
                        target, operation_id, "context_run_history_binding", payload),
                    "target": target.to_claim(), "operation_id": operation_id}

        def authorize_read(binding):
            run_id = binding["run_id"]
            payload = {"run_id": run_id, "history_sha256": binding["history_sha256"],
                       "head": binding["head"]}
            target = self.fixture._target(
                action="context_run_history_read", revision=binding["head"]["revision"],
                head=binding["head"]["event_sha256"],
                scope=("context:run-history:" + binding["history_sha256"],),
            )
            operation_id = "runtime-read-" + run_id
            return {"receipt": self.fixture._receipt(
                        target, operation_id, "context_run_history_read", payload),
                    "target": target.to_claim(), "operation_id": operation_id}

        adapter = HostEventRuntimeIPC(
            client, self.fixture.key,
            authorize_history_binding=authorize_binding,
            authorize_history_read=authorize_read,
        )
        target = self.fixture._target()
        payload = {"run_id": "run-1", "schema": "context-run-genesis-v1"}
        dependencies = self.fixture._genesis_dependencies()
        self.fixture.expected_dependencies = dependencies
        receipt = self.fixture._receipt(target, "runtime-genesis-ipc", "runtime_initialized", payload)
        first = adapter.commit_transition(
            receipt, target, idempotency_key="runtime-genesis-ipc",
            event_type="runtime_initialized", payload=payload, operation_receipts=dependencies,
        )
        replay = adapter.commit_transition(
            receipt, target, idempotency_key="runtime-genesis-ipc",
            event_type="runtime_initialized", payload=payload, operation_receipts=dependencies,
        )
        self.assertEqual(first.event.event_sha256, replay.event.event_sha256)
        self.assertTrue(replay.replayed)
        events, head = adapter.history("run-1")
        self.assertEqual(1, len(events))
        self.assertEqual(first.event.event_sha256, head.digest)


if __name__ == "__main__":
    unittest.main()
