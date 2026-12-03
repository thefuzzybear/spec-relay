"""Test authenticated workspace writer IPC with local Unix sockets."""

import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import canonical_json, parse_json_strict
from ub_execute.context_bundle.workspace_writer_authority import WorkspaceWriterAuthority
from ub_execute.context_bundle.run_workspace_host import ProtectedRunWorkspaceHost, RunWorkspaceSpec
from ub_execute.context_bundle.workspace_writer_ipc import (
    WorkspaceWriterAuthorityServer,
    WorkspaceWriterIPCClient,
    _mac,
    _validate_socket_parent,
)


class WorkspaceWriterIPCTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.state = root / "state"
        self.state.mkdir(mode=0o700)
        self.socket_dir = root / "socket"
        self.socket_dir.mkdir(mode=0o700)
        self.socket_path = self.socket_dir / "writer.sock"
        self.uid = os.geteuid()
        self.key = b"workspace-writer-test-key-32bytes!"
        self.static = {
            "schema": "context-run-workspace-v1", "project_id": "project",
            "repository_root": "/private/project", "baseline_sha256": "a" * 64,
            "host_uid": self.uid, "approved_volumes": [[1, 2, 3]],
            "git_executable": "/private/git", "git_sha256": "b" * 64,
            "max_paths": 100, "max_inventory_bytes": 4096,
        }
        resource = {"device": 1, "inode": 2, "filesystem_id": [3, 4]}
        self.registration = {"project": {"binding": self.static, "resource": resource}}
        self.authority = WorkspaceWriterAuthority(self.state / "writers.sqlite3", self.registration)
        self.binding = {**self.static, "run_id": "run", "envelope_sha256": "c" * 64}
        self.server = None
        self.thread = None
        self.addCleanup(self._stop_server)

    def _start_server(self, **kwargs):
        self.server = WorkspaceWriterAuthorityServer(
            self.socket_path, self.authority, {self.uid: self.key}, **kwargs,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        client = WorkspaceWriterIPCClient(self.socket_path, self.key, server_uid=self.uid)
        return client

    def _stop_server(self):
        if self.server is None:
            return
        try:
            self.server.shutdown()
        except Exception:
            pass
        self.server.server_close()
        if self.thread is not None:
            self.thread.join(timeout=2)

    def test_client_lease_matches_protected_host_contract_and_explicit_release(self):
        client = self._start_server()
        with client.admit_workspace(self.binding) as lease:
            self.assertEqual("through_commit", lease.guarantee)
            self.assertEqual(64, len(lease.binding_sha256))
            self.assertEqual(64, len(lease.resource_sha256))
            self.assertTrue(lease.current())
            with self.assertRaisesRegex(AuthorityError, "rejected"):
                client.acquire_workspace({**self.binding, "run_id": "other"})
        self.assertFalse(lease.current())
        replacement = client.acquire_workspace(self.binding)
        self.assertTrue(replacement.current())
        client.release_workspace(replacement)
        self.assertFalse(replacement.current())

    @unittest.skipUnless(sys.platform == "darwin", "macOS ACL checks are required")
    def test_direct_server_path_rejects_acl_grants(self):
        with patch("ub_execute.context_bundle.protected_workspace._require_no_acl",
                   side_effect=AuthorityError("ACL denied")):
            with self.assertRaisesRegex(AuthorityError, "ACL denied"):
                _validate_socket_parent(self.socket_path, None)

    def test_run_host_holds_remote_lease_through_inspection_scope(self):
        class Workspace:
            def __init__(inner, *args, **kwargs):
                inner.active = False

            def open(inner):
                inner.active = True

            def current(inner):
                return inner.active

            def resource_identity(inner):
                return {"device": 1, "inode": 2, "filesystem_id": [3, 4]}

            def close(inner):
                inner.active = False

        spec = RunWorkspaceSpec("project", self.static["repository_root"], self.uid, ((1, 2, 3),),
            SimpleNamespace(baseline_sha256="a" * 64), object(), object(), object(),
            100, 4096, self.static["git_executable"], "b" * 64)
        client = self._start_server()
        host = ProtectedRunWorkspaceHost([spec], client)
        with patch("ub_execute.context_bundle.run_workspace_host.ProtectedWorkspace", Workspace):
            with host.admit_run_start("run", "project", {"identity": {"derived_envelope_sha256": "c" * 64}}) as lease:
                self.assertTrue(lease.current())
                with self.assertRaises(AuthorityError):
                    with host.admit_run_start("other", "project", {"identity": {"derived_envelope_sha256": "c" * 64}}):
                        self.fail("A second run must not share the workspace")
            self.assertFalse(lease.current())

    def test_connection_and_server_close_do_not_release_held_lease(self):
        client = self._start_server()
        lease = client.acquire_workspace(self.binding)
        # Each request uses and closes its own socket. That must not retire the lease.
        self.assertTrue(lease.current())
        server = self.server
        server.shutdown()
        server.server_close()
        self.server = None
        self.thread.join(timeout=2)
        with self.assertRaisesRegex(AuthorityError, "Another writer"):
            self.authority.acquire_workspace({**self.binding, "run_id": "next"})
        self.assertTrue(self.authority.held_leases())
        restarted_client = self._start_server()
        with self.assertRaisesRegex(AuthorityError, "rejected"):
            restarted_client.acquire_workspace(self.binding)
        self.assertTrue(self.authority.held_leases())
        # Explicit release remains the only normal release path.
        self.authority.release_workspace(server._leases[lease._lease_id][1])

    def test_replayed_nonce_is_rejected_before_a_second_operation(self):
        client = self._start_server()
        nonce = "1" * 32
        request_id = "2" * 64
        unsigned = {"schema": "workspace-writer-ipc-v1", "nonce": nonce,
                    "operation": "acquire", "payload": {
                        "binding": self.binding, "request_id": request_id,
                    }}
        request = {**unsigned, "signature": _mac(self.key, b"request", unsigned)}
        raw = canonical_json(request)

        def exchange():
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            connection.settimeout(2)
            connection.connect(str(self.socket_path))
            try:
                connection.sendall(struct.pack(">I", len(raw)) + raw)
                header = connection.recv(4)
                if not header:
                    return None
                length = struct.unpack(">I", header)[0]
                payload = bytearray()
                while len(payload) < length:
                    payload.extend(connection.recv(length - len(payload)))
                return parse_json_strict(bytes(payload))
            finally:
                connection.close()

        first = exchange()
        self.assertTrue(first["ok"])
        second = exchange()
        self.assertIsNone(second)
        self.assertEqual(1, len(self.authority.held_leases()))
        # Remove the intentionally acquired lease through its server-owned handle.
        lease_id = first["payload"]["lease_id"]
        self.authority.release_workspace(self.server._leases[lease_id][1])
        del self.server._leases[lease_id]

    def test_lost_acquire_response_retries_exact_binding_and_rejects_rebinding(self):
        client = self._start_server()
        original_call = client._call
        lost = []

        def lose_first_acquire_response(operation, payload):
            result = original_call(operation, payload)
            if operation == "acquire" and not lost:
                lost.append(payload["request_id"])
                raise AuthorityError("Simulated lost acquire response.")
            return result

        client._call = lose_first_acquire_response
        with self.assertRaisesRegex(AuthorityError, "lost acquire response"):
            client.acquire_workspace(self.binding)
        binding_sha256, request_id = next(iter(client._pending_acquisitions.items()))
        self.assertEqual(request_id, lost[0])
        self.assertEqual(1, len(self.authority.held_leases()))

        lease = client.acquire_workspace(self.binding)
        self.assertEqual(1, len(self.authority.held_leases()))
        self.assertEqual(lease._lease_id, next(iter(self.server._leases)))
        with self.assertRaisesRegex(AuthorityError, "rejected"):
            original_call("acquire", {
                "request_id": request_id,
                "binding": {**self.binding, "run_id": "different-run"},
            })
        self.assertEqual(1, len(self.authority.held_leases()))
        client.release_workspace(lease)

    def test_release_retry_returns_same_receipt_for_exact_uid_and_binding(self):
        client = self._start_server()
        lease = client.acquire_workspace(self.binding)
        payload = lease._payload()
        client.release_workspace(lease)
        self.assertFalse(lease.current())

        # A new signed request nonce retries the exact release operation.
        client.release_workspace(lease)
        self.assertEqual((), self.authority.held_leases())

        changed = {**payload, "binding_sha256": "d" * 64}
        with self.assertRaisesRegex(AuthorityError, "rejected"):
            client._call("release", changed)

    def test_lost_release_response_replays_after_server_restart(self):
        client = self._start_server()
        lease = client.acquire_workspace(self.binding)
        original_call = client._call
        lost = []

        def lose_first_release_response(operation, payload):
            result = original_call(operation, payload)
            if operation == "release" and not lost:
                lost.append(payload)
                raise AuthorityError("Simulated lost release response.")
            return result

        client._call = lose_first_release_response
        with self.assertRaisesRegex(AuthorityError, "lost release response"):
            client.release_workspace(lease)
        self.assertEqual((), self.authority.held_leases())
        self.assertTrue(lease._active)

        server = self.server
        server.shutdown()
        server.server_close()
        self.server = None
        self.thread.join(timeout=2)
        client._call = original_call
        self.authority = WorkspaceWriterAuthority(self.state / "writers.sqlite3", self.registration)
        self._start_server()

        client.release_workspace(lease)
        self.assertFalse(lease._active)
        self.assertFalse(lease.current())
        self.assertEqual((), self.authority.held_leases())

    def test_unauthorized_uid_and_bad_signature_acquire_no_lease(self):
        self._stop_server()
        self.server = None
        other_uid = self.uid + 1
        self.server = WorkspaceWriterAuthorityServer(
            self.socket_path, self.authority, {other_uid: self.key},
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        client = WorkspaceWriterIPCClient(self.socket_path, self.key, server_uid=self.uid)
        with self.assertRaises(AuthorityError):
            client.acquire_workspace(self.binding)
        self.assertEqual((), self.authority.held_leases())

        self._stop_server()
        self.server = None
        self.server = WorkspaceWriterAuthorityServer(
            self.socket_path, self.authority, {self.uid: self.key},
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        bad_client = WorkspaceWriterIPCClient(self.socket_path, b"x" * 32, server_uid=self.uid)
        with self.assertRaises(AuthorityError):
            bad_client.acquire_workspace(self.binding)
        self.assertEqual((), self.authority.held_leases())

    def test_rate_limit_runs_after_authentication_and_before_nonce_consumption(self):
        client = self._start_server(max_requests_per_window=1, rate_window_seconds=30)
        consumed = []
        original = self.authority.consume_request_nonce

        def consume(principal, nonce):
            consumed.append((principal, nonce))
            return original(principal, nonce)

        self.authority.consume_request_nonce = consume
        lease = client.acquire_workspace(self.binding)
        self.assertFalse(lease.current())
        self.assertEqual(1, len(consumed))
        # Test cleanup bypasses the rate gate but still uses explicit authority release.
        self.authority.release_workspace(self.server._leases[lease._lease_id][1])
        del self.server._leases[lease._lease_id]


if __name__ == "__main__":
    unittest.main()
