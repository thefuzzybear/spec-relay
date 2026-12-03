"""Real socket integration of key-principal authority and host event IPC.

The event-specific lifecycle admission used here is test-only. The receipt,
principal grant, authority token acquisition, peer UID check, event commit,
retry, and history reads use the real local authority and Unix socket APIs.
"""

import errno
import importlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from dataclasses import replace
from contextlib import contextmanager
from types import SimpleNamespace

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.authority import AuthorityVerifier, authority_operation_sha256
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.host_event_admission import LocalAuthorityHostEventRequestAdmission, LocalAuthorityHostHistoryAdmission
from ub_execute.context_bundle.host_event_runtime import HostEventRuntimeIPC
from ub_execute.context_bundle.host_event_store_ipc import (
    HostEventStoreIPCClient, HostEventStoreIPCServer,
)
from ub_execute.context_bundle.identity import canonical_json, classification_target_sha256_for, sha256_bytes
from ub_execute.context_bundle.local_authority import (
    DelegationPolicyV1, OpenSSLEd25519Key, UnixAuthorityService,
    UnixSocketPlanningFreezeProvider,
)
from ub_execute.context_bundle.principal import PrincipalKeyGrantV1


class KeyAuthorityHostEventIPCTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl = shutil.which("openssl")
        if cls.openssl is None:
            raise unittest.SkipTest("OpenSSL is required for Ed25519 socket fixtures.")

    def setUp(self):
        self.authority_temp = tempfile.TemporaryDirectory(prefix="key-event-authority-", dir="/private/tmp")
        self.root = Path(self.authority_temp.name)
        self.bootstrap = self._key("bootstrap")
        self.host_signer = self._key("authority-host")
        self.principal_signer = self._key("request-principal")
        self.host_principal_signer = self._key("host-principal")
        self.principal_verifier = OpenSSLEd25519Key(
            public_key_path=self.principal_signer.public_key_path, openssl=self.openssl,
        )
        actions = (
            "context_task_claim", "context_run_history_binding", "context_run_history_read", "authority_receipt_revoke",
            "host_event_request.admit", "host_event_request.acquire", "operation.check",
            "operation.release", "receipt.issue", "receipt.verify",
        )
        scopes = (
            "task:claim:task-1", "context:run-history-binding:run-1",
            "context:run-history-run:run-1", "host-event-ipc:context_event.commit",
            "host-event-ipc:context_history.binding", "host-event-ipc:context_history.read",
            "host-event-ipc:receipt.status", "authority:revoke",
        )
        self.policy = DelegationPolicyV1.approved(
            principal_uid=os.geteuid(), issuer="key-event-ipc-test",
            delegation_id="key-event-ipc-delegation", delegation_version=1,
            allowed_actions=actions, allowed_scopes=scopes,
            expires_at=time.time() + 3600, bootstrap_signer=self.bootstrap,
        )
        self.grant = PrincipalKeyGrantV1.issue(
            public_key_path=self.principal_signer.public_key_path,
            principal_uid=os.geteuid(), parent_policy_sha256=self.policy.policy_sha256,
            allowed_actions=actions, allowed_scopes=scopes,
            expires_at=self.policy.expires_at - 1, bootstrap_signer=self.bootstrap,
        )
        self.host_grant = PrincipalKeyGrantV1.issue(
            public_key_path=self.host_principal_signer.public_key_path,
            principal_uid=os.geteuid(), parent_policy_sha256=self.policy.policy_sha256,
            allowed_actions=actions, allowed_scopes=scopes,
            expires_at=self.policy.expires_at - 1, bootstrap_signer=self.bootstrap,
        )
        self.authority_socket = self.root / "authority.sock"
        self.authority_database = self.root / "authority.sqlite"
        self.authority_service = UnixAuthorityService(
            self.authority_socket, self.authority_database,
            signer=self.host_signer, bootstrap_verifier=self.bootstrap,
            bootstrap_policy=self.policy,
            principal_grants=((self.grant, self.principal_verifier),
                (self.host_grant, OpenSSLEd25519Key(public_key_path=self.host_principal_signer.public_key_path,
                                                    openssl=self.openssl))),
        ).start()
        self.addCleanup(self.authority_service.close)
        self.provider = UnixSocketPlanningFreezeProvider(
            self.authority_socket, self.host_signer,
            principal_grant=self.grant, principal_signer=self.principal_signer,
        )
        self.host_provider = UnixSocketPlanningFreezeProvider(
            self.authority_socket, self.host_signer,
            principal_grant=self.host_grant, principal_signer=self.host_principal_signer,
        )

        fixture = importlib.import_module("test_host_event_commit").HostEventCommitTests("run")
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        self.fixture = fixture
        # Existing genesis fixture is deliberately test-only. Later task commits
        # and all reads use the real signed key principal through IPC.
        fixture._commit_genesis()
        fixture.service.authority_verifier = AuthorityVerifier(self.provider, fixture.store)
        self.socket_dir = self.root / "ipc"
        self.socket_dir.mkdir(mode=0o700)
        os.chown(self.socket_dir, -1, os.getegid())
        self.socket_dir.chmod(0o710)
        self.client_key = b"real-key-principal-ipc-test-key-32b"

    def tearDown(self):
        self.authority_temp.cleanup()

    def _key(self, name):
        private = self.root / (name + ".private.pem")
        public = self.root / (name + ".public.pem")
        subprocess.run([self.openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private)],
                       check=True, capture_output=True)
        os.chmod(private, 0o600)
        subprocess.run([self.openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                       check=True, capture_output=True)
        return OpenSSLEd25519Key(public_key_path=public, private_key_path=private, openssl=self.openssl)

    def _target(self, action, scope, *, revision, head):
        from test_bundle_core_authority import AtomicAuthorityTransitionTests

        base = AtomicAuthorityTransitionTests()._target("planning_freeze")
        return replace(
            base, action=action, workflow_stream="context-run:run-1", scope=(scope,),
            policy_sha256=self.policy.policy_sha256,
            delegation_id=self.policy.delegation_id,
            delegation_version=self.policy.delegation_version,
            expected_parent_revision=revision, expected_state_head_sha256=head,
            classification_target_sha256=classification_target_sha256_for(
                base.target_record_ref, base.source_record_refs, base.graph_binding_sha256,
                self.policy.policy_sha256, base.prior_manifest_sha256, base.classification_context,
            ),
        )

    def _receipt(self, target, action, payload, operation_id):
        digest = authority_operation_sha256(target, action, payload)
        return self.provider.issue_authority_receipt(
            target.to_claim(), operation_id=operation_id, operation_sha256=digest,
        )

    def _server(self, name, admission):
        path = self.socket_dir / (name + ".sock")
        @contextmanager
        def fixture_history(run_id, history, operation):
            yield SimpleNamespace(guarantee="through_disclosure", history_sha256=sha256_bytes(canonical_json(history)),
                receipt_ids=tuple(sorted(proof["receipt_id"] for proof in history["proofs"])), current=lambda: True)
        try:
            server = HostEventStoreIPCServer(
                path, self.fixture.service, {os.geteuid(): self.client_key},
                socket_gid=os.getegid(), admit_request=admission, admit_history=fixture_history,
            )
        except PermissionError as exc:
            if exc.errno in {errno.EPERM, errno.EACCES}:
                self.skipTest("Unix socket creation is restricted by the current sandbox.")
            raise
        self.addCleanup(server.close)
        server.start()
        return HostEventStoreIPCClient(path, key=self.client_key, server_uid=os.geteuid())

    def test_real_authority_fences_history_receipt_revocation(self):
        target = self._target("context_task_claim", "task:claim:task-1", revision=1, head="a" * 64)
        payload = {"run_id": "run-1", "task_id": "task-1"}
        receipt = self._receipt(target, "context_task_claimed", payload, "history-fence-event")
        history = {"run_id": "run-1", "stream": "context-run:run-1", "proofs": [{"receipt": receipt}]}
        host = LocalAuthorityHostHistoryAdmission(self.provider, self.grant.principal_id)
        self.assertFalse(self.provider.receipt_revoked(receipt["receipt_id"]))
        with self.assertRaises(AuthorityError):
            self.provider.receipt_revoked("missing-receipt")
        with self.assertRaises(AuthorityError):
            self.provider.acquire_host_history_disclosure(run_id="run-1", history_sha256="b" * 64,
                receipts=[{"receipt_id": receipt["receipt_id"], "receipt_sha256": "0" * 64}],
                operation="context_history.read", operation_id="wrong-receipt-digest")
        with host("run-1", history, "context_history.read") as lease:
            self.assertTrue(lease.current())
            self.assertEqual((receipt["receipt_id"],), lease.receipt_ids)
            with self.assertRaisesRegex(AuthorityError, "prevents receipt revocation"):
                self.provider.revoke_receipt(receipt["receipt_id"], operation_id="held-revocation")
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="released-revocation")
        self.assertTrue(self.provider.receipt_revoked(receipt["receipt_id"]))
        with self.assertRaises(AuthorityError):
            with host("run-1", history, "context_history.read"):
                self.fail("Revoked event receipts cannot be disclosed.")

    def test_distinct_host_principal_mediates_only_the_exact_client_commit(self):
        uid = os.geteuid()
        head = self.fixture.store.read_head("context-run:run-1")
        target = self._target("context_task_claim", "task:claim:task-1", revision=head.revision, head=head.digest)
        payload = {"run_id": "run-1", "task_id": "task-1", "actor": "client"}
        operation_id = "distinct-client-claim"
        receipt = self._receipt(target, "context_task_claimed", payload, operation_id)
        expected = {**target.to_claim(), "operation_sha256": receipt["operation_sha256"]}
        with self.assertRaises(AuthorityError):
            self.host_provider.acquire_operation_lease(receipt, expected, operation_id=operation_id)
        self.fixture.service.authority_verifier = AuthorityVerifier(self.host_provider, self.fixture.store)
        admission = LocalAuthorityHostEventRequestAdmission({uid: self.host_provider}, {uid: self.grant.principal_id})
        event_request = {"receipt": receipt, "target": target.to_claim(), "operation_id": operation_id,
                         "event_type": "context_task_claimed", "payload": payload, "operation_receipts": []}
        wrong_uid = LocalAuthorityHostEventRequestAdmission({uid + 1: self.host_provider},
                                                             {uid + 1: self.grant.principal_id})
        with self.assertRaises(AuthorityError):
            with wrong_uid(peer_uid=uid + 1, request_id="e" * 64, nonce="f" * 32,
                           operation="context_event.commit", payload_sha256=sha256_bytes(canonical_json(event_request)),
                           payload=event_request):
                self.fail("A client key cannot be used from a different UID.")
        with admission(peer_uid=uid, request_id="a" * 64, nonce="b" * 32, operation="context_event.commit",
                       payload_sha256=sha256_bytes(canonical_json(event_request)), payload=event_request) as request_lease:
            saved_token = request_lease.token
            altered = {**event_request, "payload": {**payload, "actor": "substituted"}}
            with self.host_provider.host_event_write_context(saved_token, altered):
                with self.assertRaises(AuthorityError):
                    self.host_provider.acquire_operation_lease(receipt, expected, operation_id=operation_id)
        with self.host_provider.host_event_write_context(saved_token, event_request):
            with self.assertRaises(AuthorityError):
                self.host_provider.acquire_operation_lease(receipt, expected, operation_id=operation_id)
        held_operation = "host-owned-operation"
        held_receipt = self._receipt(target, "context_task_claimed", payload, held_operation)
        held_expected = {**target.to_claim(), "operation_sha256": held_receipt["operation_sha256"]}
        held_request = {**event_request, "receipt": held_receipt, "operation_id": held_operation}
        with admission(peer_uid=uid, request_id="c" * 64, nonce="d" * 32, operation="context_event.commit",
                       payload_sha256=sha256_bytes(canonical_json(held_request)), payload=held_request) as request_lease:
            with self.host_provider.host_event_write_context(request_lease.token, held_request):
                held = self.host_provider.acquire_operation_lease(held_receipt, held_expected, operation_id=held_operation)
                with self.assertRaises(AuthorityError):
                    self.provider.recover_operation_lease(held_operation)
                with self.assertRaises(AuthorityError):
                    self.provider.check_operation_lease(held)
                with self.assertRaises(AuthorityError):
                    self.provider.release_operation_lease(held, status="aborted", event_sha256=None)
                self.assertTrue(self.host_provider.check_operation_lease(held))
                self.host_provider.release_operation_lease(held, status="aborted", event_sha256=None)
        client = self._server("distinct-host", admission)
        with self.assertRaises(AuthorityError):
            client.commit_context_event(receipt, target.to_claim(), operation_id=operation_id,
                event_type="context_task_claimed", payload={**payload, "actor": "substituted"})
        result = client.commit_context_event(receipt, target.to_claim(), operation_id=operation_id,
                                             event_type="context_task_claimed", payload=payload)
        self.assertEqual(payload, result["event"]["payload"])
        self.assertEqual(self.grant.principal_id, result["proof"]["principal_id"])
        replay = client.commit_context_event(receipt, target.to_claim(), operation_id=operation_id,
                                             event_type="context_task_claimed", payload=payload)
        self.assertTrue(replay["replayed"])
        self.assertEqual(result["event"]["event_sha256"], replay["event"]["event_sha256"])

    def test_real_key_principal_commit_retry_and_scoped_history_over_socket(self):
        uid = os.geteuid()
        admission = LocalAuthorityHostEventRequestAdmission(
            {uid: self.provider}, {uid: self.grant.principal_id},
        )
        client = self._server("authorized", admission)

        head = self.fixture.store.read_head("context-run:run-1")
        target = self._target(
            "context_task_claim", "task:claim:task-1",
            revision=head.revision, head=head.digest,
        )
        payload = {"run_id": "run-1", "task_id": "task-1", "actor": "test-agent"}
        operation_id = "key-principal-claim-1"
        receipt = self._receipt(target, "context_task_claimed", payload, operation_id)

        def authorize_binding(run_id):
            current = self.fixture.store.read_head("context-run:" + run_id)
            binding_target = self._target(
                "context_run_history_binding", "context:run-history-binding:" + run_id,
                revision=current.revision, head=current.digest,
            )
            binding_payload = {"run_id": run_id}
            op_id = "key-principal-history-binding-" + run_id
            return {"receipt": self._receipt(binding_target, "context_run_history_binding",
                                              binding_payload, op_id),
                    "target": binding_target.to_claim(), "operation_id": op_id}

        def authorize_read(binding):
            run_id = binding["run_id"]
            read_payload = {"run_id": run_id, "history_sha256": binding["history_sha256"],
                            "head": binding["head"]}
            read_target = self._target(
                "context_run_history_read", "context:run-history-run:" + run_id,
                revision=binding["head"]["revision"], head=binding["head"]["event_sha256"],
            )
            op_id = "key-principal-history-read-" + run_id
            return {"receipt": self._receipt(read_target, "context_run_history_read",
                                              read_payload, op_id),
                    "target": read_target.to_claim(), "operation_id": op_id}

        runtime = HostEventRuntimeIPC(
            client, self.fixture.key,
            authorize_history_binding=authorize_binding,
            authorize_history_read=authorize_read,
        )

        # A valid signed receipt presented by the correct kernel UID is rejected
        # when host composition maps that UID to another key principal.
        wrong_principal = LocalAuthorityHostEventRequestAdmission(
            {uid: self.provider}, {uid: "local-key:" + "0" * 64},
        )
        wrong_client = self._server("wrong-principal", wrong_principal)
        with self.assertRaises(AuthorityError):
            wrong_client.commit_context_event(
                receipt, target.to_claim(), operation_id=operation_id,
                event_type="context_task_claimed", payload=payload,
                request_id="1" * 64, nonce="2" * 32,
            )

        # An unmapped peer UID is denied by the same production admission
        # implementation. A distinct kernel UID socket client needs OS setup.
        with self.assertRaises(AuthorityError):
            with admission(peer_uid=uid + 1, request_id="3" * 64, nonce="4" * 32,
                           operation="context_event.commit", payload_sha256="0" * 64,
                           payload={}):
                self.fail("An unmapped peer UID must not be admitted")

        first = runtime.commit_transition(
            receipt, target, idempotency_key=operation_id,
            event_type="context_task_claimed", payload=payload,
        )
        replay = runtime.commit_transition(
            receipt, target, idempotency_key=operation_id,
            event_type="context_task_claimed", payload=payload,
        )
        self.assertEqual(first.event.event_sha256, replay.event.event_sha256)
        self.assertTrue(replay.replayed)

        events, current_head = runtime.history("run-1")
        self.assertEqual(2, len(events))
        self.assertEqual(first.event.event_sha256, current_head.digest)
        self.assertEqual(self.grant.principal_id, self.provider.verify_receipt(receipt).principal_id)


if __name__ == "__main__":
    unittest.main()
