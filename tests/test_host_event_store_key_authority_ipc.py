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
from unittest.mock import patch

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.authority import AuthorityVerifier, authority_operation_sha256
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.host_event_admission import LocalAuthorityHostEventRequestAdmission, LocalAuthorityHostHistoryAdmission
from ub_execute.context_bundle.host_event_runtime import HostEventRuntimeIPC, HostHistoryAuthorizer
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
        from test_bundle_execution import _snapshot
        from ub_execute.context_bundle.task_map import TaskMapAmendmentV1, TaskMapRevisionV1

        self.map_snapshot = _snapshot()
        self.task_map = TaskMapRevisionV1.from_snapshot(
            self.map_snapshot, implementation_area_paths=("tests",))
        self.map_amendment_fields = dict(expected_revision=0, expected_sha256=self.task_map.map_sha256,
            task_id="TASK-P3", requirement_ids=("REQ-P3",), criterion_ids=("AC-P3",),
            reason="Add a test.", necessity_evidence=("finding:F-1",),
            added_paths=("tests/example.py",), operation_types=("add_test",))
        sample = TaskMapAmendmentV1.create(proposer_id="sample", **self.map_amendment_fields)
        first_map = self.task_map.propose(sample)
        self.map_scope = "context:task-map:" + first_map.map_sha256
        self.second_map_fields = {**self.map_amendment_fields, "expected_revision": 1,
                                  "expected_sha256": first_map.map_sha256,
                                  "added_paths": ("tests/second.py",)}
        second = TaskMapAmendmentV1.create(proposer_id="sample", **self.second_map_fields)
        self.map_scope2 = "context:task-map:" + first_map.propose(second).map_sha256
        self.authority_temp = tempfile.TemporaryDirectory(prefix="key-event-authority-", dir="/private/tmp")
        self.root = Path(self.authority_temp.name)
        self.bootstrap = self._key("bootstrap")
        self.host_signer = self._key("authority-host")
        self.principal_signer = self._key("request-principal")
        self.host_principal_signer = self._key("host-principal")
        self.principal_verifier = OpenSSLEd25519Key(
            public_key_path=self.principal_signer.public_key_path, openssl=self.openssl,
        )
        from ub_execute.context_bundle.principal import principal_public_key_sha256
        from ub_execute.context_bundle.identity import RecordRef
        self.delivery_base = {"run_id": "run-1", "stream": "workflow:socket-fixture", "task_id": "TASK-P3",
            "revision_sha256": "7" * 64, "packet_sha256": "2" * 64, "page_bytes": 4096,
            "principal_id": "local-key:" + principal_public_key_sha256(self.principal_signer.public_key_path),
            "issuer": "key-event-ipc-test"}
        self.delivery_page_identity = {**self.delivery_base, "page_index": 0, "page_sha256": "3" * 64}
        self.delivery_source_identity = {**self.delivery_base,
            "source_ref": RecordRef("SOURCE-BINDING", 1, "source", 1, "e" * 64).to_mapping(),
            "artifact_ref": {"digest": "b" * 64, "media_type": "text/plain", "byte_length": 1}}
        page_delivery_scope = "context:delivery:" + sha256_bytes(canonical_json(self.delivery_page_identity))
        source_delivery_scope = "context:source-delivery:" + sha256_bytes(canonical_json(self.delivery_source_identity))
        self.delivery_task_ref = next(record for record in self.map_snapshot.records
                                      if record.id == "TASK-P3").reference()
        actions = (
            "context_task_claim", "context_run_history_binding", "context_run_history_read", "authority_receipt_revoke",
            "authority_delegation_revoke",
            "planning_freeze", "context_frozen_bundle_publish", "context_run_create", "source_approval", "context_page_read",
            "context_delivery", "context_source_delivery",
            "host_event_request.admit", "host_event_request.acquire", "operation.check",
            "operation.release", "receipt.issue", "receipt.verify", "context_task_map_amend",
        )
        scopes = (
            "task:claim:task-1", "context:run-history-binding:run-1",
            "context:run-history-run:run-1", "host-event-ipc:context_event.commit",
            "host-event-ipc:context_history.binding", "host-event-ipc:context_history.read",
            "host-event-ipc:receipt.status", "host-event-ipc:context_recipient.binding",
            "host-event-ipc:context_task_map.binding", "host-event-ipc:context_delivery_set.binding", "authority:revoke",
            "planning:freeze", "feature:example", "source:approve", "context:page:" + "f" * 64,
            page_delivery_scope, source_delivery_scope,
            self.map_scope, self.map_scope2,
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
            expires_at=min(self.policy.expires_at - 1, time.time() + 300), bootstrap_signer=self.bootstrap,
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

    def test_signed_task_map_amendment_replays_and_revocation_invalidates_it(self):
        from ub_execute.context_bundle.task_map import (TaskMapAmendmentV1, _amendment_body, _task_map_body,
            publish_authenticated_task_map_amendment, replay_authenticated_task_map)

        amendment = TaskMapAmendmentV1.create(proposer_id=self.grant.principal_id, **self.map_amendment_fields)
        candidate = self.task_map.propose(amendment)
        ref = next(record for record in self.map_snapshot.records if record.id == "TASK-P3").reference()
        base = self._target("context_task_map_amend", self.map_scope, revision=0, head=None)
        target = replace(base, workflow_stream="context-task-map:run-1", target_record_ref=ref,
            classification_target_sha256=classification_target_sha256_for(
                ref, base.source_record_refs, base.graph_binding_sha256, base.policy_sha256,
                base.prior_manifest_sha256, base.classification_context))
        payload = {"schema": "task-map-amendment-v1", "prior_map_sha256": self.task_map.map_sha256,
                   "candidate_map_sha256": candidate.map_sha256, "amendment_sha256": amendment.amendment_sha256,
                   "principal_id": self.grant.principal_id, "issuer": self.policy.issuer,
                   "amendment": _amendment_body(amendment), "candidate": _task_map_body(candidate)}
        receipt = self.provider.issue_authority_receipt(target.to_claim(), operation_id="real-map-amendment",
            operation_sha256=authority_operation_sha256(target, "task_map_amended", payload))
        verifier = AuthorityVerifier(self.provider, self.fixture.store)
        actual, result = publish_authenticated_task_map_amendment(self.task_map, amendment,
            verifier=verifier, stream=target.workflow_stream, target=target, receipt=receipt,
            idempotency_key="real-map-amendment", active_leases=(), precommit_check=lambda: True)
        self.assertEqual(candidate, actual)
        self.assertEqual(1, result.event.revision)
        self.assertEqual(candidate, replay_authenticated_task_map(
            self.task_map, verifier=verifier, stream=target.workflow_stream)[0])
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-real-map")
        with self.assertRaises(AuthorityError):
            replay_authenticated_task_map(self.task_map, verifier=verifier, stream=target.workflow_stream)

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

    def test_recipient_binding_fences_committed_run_dependencies(self):
        from ub_execute.context_bundle.authority import PlanningFreezeApprovalRequest, PlanningFreezeOutcome, SourceApprovalDependency
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.identity import RecordRef, context_identity_sha256
        from test_local_authority import LocalAuthoritySocketTests

        base = LocalAuthoritySocketTests._target(SimpleNamespace(policy=self.policy), "planning_freeze", ("planning:freeze",))
        source_ref = RecordRef("SOURCE-BINDING", 1, "source", 1, "e" * 64)
        review_ref = RecordRef("REVIEW-BINDING", 1, "review", 1, "f" * 64)
        source_target = LocalAuthoritySocketTests._target(SimpleNamespace(policy=self.policy), "source_approval", ("source:approve",))
        source_target["target_record_ref"] = source_ref.to_mapping()
        source = self.provider.issue_authority_receipt(source_target, operation_id="binding-source", operation_sha256="a" * 64)
        source_dependency = SourceApprovalDependency(source_ref, ArtifactReference("b" * 64, "text/plain", 1),
            self.policy.policy_sha256, ("source:approve",), review_ref, "c" * 64, source["receipt_id"],
            "binding-source", self.policy.delegation_id, self.policy.delegation_version,
            "source:fixture", 1, "d" * 64, "e" * 64)
        target_ref = RecordRef("PLAN-BINDING", 1, "planning_bundle", 1, "2" * 64)
        base.update({"target_record_ref": target_ref.to_mapping(), "graph_binding_sha256": "4" * 64,
                     "prior_manifest_sha256": "5" * 64, "report_set_sha256": "3" * 64,
                     "source_record_refs": [source_ref.to_mapping()]})
        request = PlanningFreezeApprovalRequest(
            "binding-freeze", "1" * 64, target_ref, context_identity_sha256("authority_target", base),
            self.policy.delegation_id, self.policy.delegation_version, "3" * 64, self.policy.policy_sha256,
            ("planning:freeze",), (source_dependency,), context_identity_sha256(
                "freeze_dependencies", {"dependencies": [source_dependency.to_mapping()]}),
            0, None, "4" * 64, "5" * 64, "fixture-validator-v1")
        prepared = self.provider.approve_planning_freeze(request)
        freeze = self.provider.issue_planning_freeze_receipt(prepared, base, operation_id=request.operation_id,
                                                              operation_sha256="6" * 64)
        freeze_lease = self.provider.admit_planning_freeze(prepared, freeze,
            {"operation_id": request.operation_id, "operation_sha256": "6" * 64, "target": base}, (source_dependency,))
        self.provider.release_planning_freeze_lease(freeze_lease,
            PlanningFreezeOutcome("committed", request.operation_id, request.request_sha256, "7" * 64))
        publication_target = {**base, "action": "context_frozen_bundle_publish", "scope": ["feature:example"]}
        publication = self.provider.issue_authority_receipt(publication_target, operation_id="binding-publication",
                                                            operation_sha256="8" * 64)
        publication_lease = self.provider.acquire_index_lease(publication,
            {**publication_target, "operation_sha256": "8" * 64}, operation_id="binding-publication",
            dependencies=sorted([freeze, source], key=lambda item: item["receipt_id"]))
        self.provider.release_operation_lease(publication_lease, status="committed", event_sha256="9" * 64)
        run_target = {**base, "action": "context_run_create", "workflow_stream": "context-run:run-1",
                      "scope": ["feature:example"]}
        run = self.provider.issue_authority_receipt(run_target, operation_id="binding-genesis", operation_sha256="a" * 64)
        dependencies = sorted([freeze, source, publication], key=lambda item: item["receipt_id"])
        run_lease = self.provider.acquire_index_lease(run, {**run_target, "operation_sha256": "a" * 64},
                                                      operation_id="binding-genesis", dependencies=dependencies)
        read_target = self._target("context_page_read", "context:page:" + "f" * 64, revision=1, head="a" * 64)
        read_receipt = self._receipt(read_target, "context_page_read", {"page": "fixture"}, "binding-page-read")
        recipient = {"recipient_receipt": read_receipt, "recipient_principal_id": self.grant.principal_id,
                     "recipient_issuer": self.policy.issuer}
        descriptors = [{"receipt_id": run["receipt_id"], "receipt_sha256": sha256_bytes(canonical_json(run))}]
        with self.assertRaisesRegex(AuthorityError, "committed run genesis"):
            self.host_provider.acquire_host_recipient_binding(
                run_id="run-1", history_sha256="c" * 64, receipts=descriptors,
                identity_sha256="d" * 64, thread_id="thread-1", operation_id="uncommitted-binding", **recipient)
        self.provider.release_operation_lease(run_lease, status="committed", event_sha256="b" * 64)
        # The authority service fences exact committed delivery receipts here.
        # The host event service must still verify the complete event histories.
        delivery_base = self.delivery_base
        page_identity = self.delivery_page_identity
        source_identity = self.delivery_source_identity
        page_stream = "context-delivery:" + sha256_bytes(canonical_json(delivery_base))
        source_stream = "context-source-delivery:" + sha256_bytes(canonical_json(delivery_base))
        page_scope = "context:delivery:" + sha256_bytes(canonical_json(page_identity))
        source_scope = "context:source-delivery:" + sha256_bytes(canonical_json(source_identity))
        delivery_receipts = []
        for index, (action, stream, scope, operation_id) in enumerate((
                ("context_delivery", page_stream, page_scope, "binding-page-event"),
                ("context_source_delivery", source_stream, source_scope,
                 "binding-source-event"))):
            delivery_target = self._target(action, scope, revision=0, head=None)
            delivery_target = replace(delivery_target, workflow_stream=stream,
                target_record_ref=self.delivery_task_ref,
                classification_target_sha256=classification_target_sha256_for(
                    self.delivery_task_ref, delivery_target.source_record_refs, delivery_target.graph_binding_sha256,
                    delivery_target.policy_sha256, delivery_target.prior_manifest_sha256,
                    delivery_target.classification_context))
            delivery_payload = {"schema": "fixture-delivery-v1", "index": index}
            delivery_receipt = self._receipt(delivery_target, action + "_supplied", delivery_payload, operation_id)
            delivery_lease = self.provider.acquire_operation_lease(
                delivery_receipt,
                {**delivery_target.to_claim(), "operation_sha256": delivery_receipt["operation_sha256"]},
                operation_id=operation_id)
            self.provider.release_operation_lease(delivery_lease, status="committed",
                                                  event_sha256=("c" if index == 0 else "d") * 64)
            delivery_receipts.append(delivery_receipt)
        page_descriptors = [{"receipt_id": delivery_receipts[0]["receipt_id"],
                            "receipt_sha256": sha256_bytes(canonical_json(delivery_receipts[0])),
                            "identity": page_identity}]
        source_descriptors = [{"receipt_id": delivery_receipts[1]["receipt_id"],
                              "receipt_sha256": sha256_bytes(canonical_json(delivery_receipts[1])),
                              "identity": source_identity}]
        with self.assertRaises(AuthorityError):
            self.host_provider.acquire_host_delivery_set_binding(
                run_id="run-1", delivery_stream=source_stream, history_sha256="e" * 64,
                receipts=page_descriptors, genesis_receipt=run, base=delivery_base, operation_id="wrong-delivery-action")
        changed_base = {**delivery_base, "task_id": "TASK-P4"}
        changed_identity = {**page_identity, "task_id": "TASK-P4"}
        with self.assertRaises(AuthorityError):
            self.host_provider.acquire_host_delivery_set_binding(
                run_id="run-1", delivery_stream="context-delivery:" + sha256_bytes(canonical_json(changed_base)),
                history_sha256="e" * 64,
                receipts=[{**page_descriptors[0], "identity": changed_identity}], genesis_receipt=run,
                base=changed_base, operation_id="wrong-task-delivery")
        changed_plan = {**delivery_base, "stream": "workflow:other-plan"}
        changed_plan_identity = {**page_identity, "stream": changed_plan["stream"]}
        with self.assertRaises(AuthorityError):
            self.host_provider.acquire_host_delivery_set_binding(
                run_id="run-1", delivery_stream="context-delivery:" + sha256_bytes(canonical_json(changed_plan)),
                history_sha256="e" * 64,
                receipts=[{**page_descriptors[0], "identity": changed_plan_identity}], genesis_receipt=run,
                base=changed_plan, operation_id="wrong-plan-delivery")
        page_binding = self.host_provider.acquire_host_delivery_set_binding(
            run_id="run-1", delivery_stream=page_stream, history_sha256="e" * 64,
            receipts=page_descriptors, genesis_receipt=run, base=delivery_base, operation_id="page-delivery-binding")
        self.assertEqual(page_stream, page_binding["delivery_stream"])
        self.assertEqual(run["receipt_id"], page_binding["run_genesis_receipt_id"])
        self.assertTrue(self.host_provider.check_operation_lease(page_binding))
        for receipt_id in (delivery_receipts[0]["receipt_id"], run["receipt_id"]):
            with self.assertRaisesRegex(AuthorityError, "prevents receipt revocation"):
                self.provider.revoke_receipt(receipt_id, operation_id="revoke-held-delivery-" + receipt_id)
        self.host_provider.release_operation_lease(page_binding, status="released", event_sha256=None)
        self.provider.revoke_receipt(delivery_receipts[0]["receipt_id"],
                                     operation_id="revoke-released-page-delivery")
        with self.assertRaises(AuthorityError):
            self.host_provider.acquire_host_delivery_set_binding(
                run_id="run-1", delivery_stream=page_stream, history_sha256="e" * 64,
                receipts=page_descriptors, genesis_receipt=run, base=delivery_base, operation_id="revoked-delivery-binding")
        source_binding = self.host_provider.acquire_host_delivery_set_binding(
            run_id="run-1", delivery_stream=source_stream, history_sha256="f" * 64,
            receipts=source_descriptors, genesis_receipt=run, base=delivery_base, operation_id="source-delivery-binding")
        self.assertTrue(self.host_provider.check_operation_lease(source_binding))
        with self.assertRaisesRegex(AuthorityError, "prevents receipt revocation"):
            self.provider.revoke_receipt(delivery_receipts[1]["receipt_id"],
                                         operation_id="revoke-held-source-delivery")
        self.host_provider.release_operation_lease(source_binding, status="released", event_sha256=None)
        self.provider.revoke_receipt(delivery_receipts[1]["receipt_id"],
                                     operation_id="revoke-released-source-delivery")
        from ub_execute.context_bundle.host_event_admission import LocalTaskMapHistoryAdmission
        from ub_execute.context_bundle.host_event_commit import HostContextEventCommitService
        from ub_execute.context_bundle.host_planning_runtime import HostPlanningRuntimeComposition
        from ub_execute.context_bundle.task_map import (TaskMapAmendmentV1, _amendment_body, _task_map_body,
                                                        replay_authenticated_task_map)
        amendment = TaskMapAmendmentV1.create(proposer_id=self.host_grant.principal_id,
                                              **self.map_amendment_fields)
        candidate = self.task_map.propose(amendment)
        ref = next(item for item in self.map_snapshot.records if item.id == "TASK-P3").reference()
        target_base = self._target("context_task_map_amend", self.map_scope, revision=0, head=None)
        map_target = replace(target_base, workflow_stream="context-task-map:run-1", target_record_ref=ref,
            classification_target_sha256=classification_target_sha256_for(
                ref, target_base.source_record_refs, target_base.graph_binding_sha256, target_base.policy_sha256,
                target_base.prior_manifest_sha256, target_base.classification_context))
        map_payload = {"schema": "task-map-amendment-v1", "prior_map_sha256": self.task_map.map_sha256,
            "candidate_map_sha256": candidate.map_sha256, "amendment_sha256": amendment.amendment_sha256,
            "principal_id": self.host_grant.principal_id, "issuer": self.policy.issuer,
            "amendment": _amendment_body(amendment), "candidate": _task_map_body(candidate)}
        committed_receipt = self.host_provider.issue_authority_receipt(map_target.to_claim(),
            operation_id="host-map-publish", operation_sha256=authority_operation_sha256(
                map_target, "task_map_amended", map_payload))
        verifier = AuthorityVerifier(self.host_provider, self.fixture.store)
        planning = object.__new__(HostPlanningRuntimeComposition)
        planning.authority = verifier
        planning._check_state = lambda: None
        planning.runtime = SimpleNamespace(context_authority_provider=self.host_provider,
            _context_planning_state=lambda _stream: {"frozen": True, "event_head_sha256": "a" * 64},
            _context_planning_snapshot=lambda _stream: self.map_snapshot)
        event_host = object.__new__(HostContextEventCommitService)
        event_host.authority_verifier = verifier
        event_host._check_store_protection = lambda: None
        actual_head = self.fixture.store.read_head("context-run:run-1")
        event_host._history_snapshot = lambda *_args: {"head": {"revision": actual_head.revision,
            "event_sha256": actual_head.digest}, "events": [{"event_type": "runtime_initialized",
            "event_sha256": actual_head.digest, "payload": {"run_id": "run-1", "freeze_event_sha256": "a" * 64,
                "approved_bundle_sha256": self.map_snapshot.review_content_sha256}}],
            "proofs": [{"event_sha256": actual_head.digest, "receipt": run}]}
        read_head = self.fixture.store.read_head
        def host_head(stream):
            return SimpleNamespace(revision=1, digest="a" * 64) if stream == "plan" else read_head(stream)
        with patch.object(self.fixture.store, "read_head", side_effect=host_head):
            host_map = LocalTaskMapHistoryAdmission(planning, event_host)
            saved, published = host_map.publish_amendment("run-1", "plan", implementation_area_paths=("tests",),
                amendment=amendment, target=map_target, receipt=committed_receipt, operation_id="host-map-publish")
            self.assertEqual(candidate, saved)
            self.assertEqual(1, published.event.revision)
            repeated, retry = host_map.publish_amendment("run-1", "plan", implementation_area_paths=("tests",),
                amendment=amendment, target=map_target, receipt=committed_receipt, operation_id="host-map-publish")
            self.assertEqual(candidate, repeated)
            self.assertTrue(retry.replayed)
            with host_map.admit("run-1", "plan", implementation_area_paths=("tests",)) as current:
                self.assertEqual(candidate, current.task_map)
                self.assertTrue(current.current())
            self.assertEqual(candidate, replay_authenticated_task_map(
                self.task_map, verifier=verifier, stream="context-task-map:run-1")[0])
            second = TaskMapAmendmentV1.create(proposer_id=self.grant.principal_id, **self.second_map_fields)
            second_candidate = candidate.propose(second)
            second_target = replace(map_target, scope=(self.map_scope2,), expected_parent_revision=1,
                                    expected_state_head_sha256=published.event.event_sha256)
            second_payload = {"schema": "task-map-amendment-v1", "prior_map_sha256": candidate.map_sha256,
                "candidate_map_sha256": second_candidate.map_sha256, "amendment_sha256": second.amendment_sha256,
                "principal_id": self.grant.principal_id, "issuer": self.policy.issuer,
                "amendment": _amendment_body(second), "candidate": _task_map_body(second_candidate)}
            second_receipt = self.provider.issue_authority_receipt(second_target.to_claim(),
                operation_id="client-map-publish", operation_sha256=authority_operation_sha256(
                    second_target, "task_map_amended", second_payload))
            service = self.fixture.service
            service.authority_verifier = verifier
            service._history_snapshot = event_host._history_snapshot
            event_server = HostEventStoreIPCServer(
                self.socket_dir / "map-events.sock", service, {os.geteuid(): self.client_key},
                socket_gid=os.getegid(), admit_request=LocalAuthorityHostEventRequestAdmission(
                    {os.geteuid(): self.host_provider}, {os.geteuid(): self.grant.principal_id}))
            event_server._task_map_admission = LocalTaskMapHistoryAdmission(planning, service)
            event_server._task_map_runs = {}
            event_server.start()
            try:
                client = HostEventStoreIPCClient(event_server.path, key=self.client_key, server_uid=os.geteuid())
                adapter = HostEventRuntimeIPC(client, service.verifier,
                    authorize_history_binding=lambda _run: None, authorize_history_read=lambda _binding: None)
                with self.assertRaises(AuthorityError):
                    adapter.commit_task_map_amendment(second_receipt, second_target, run_id="run-1",
                        idempotency_key="client-map-publish", payload=second_payload)
                self.assertEqual(1, self.fixture.store.read_head("context-task-map:run-1").revision)
                event_server._task_map_runs = {"run-1": ("plan", ("tests",))}
                with self.assertRaises(AuthorityError):
                    adapter.commit_task_map_amendment(committed_receipt, map_target, run_id="run-1",
                        idempotency_key="host-map-publish", payload=map_payload)
                with self.assertRaises(AuthorityError):
                    adapter.commit_task_map_amendment(second_receipt, second_target, run_id="run-1",
                        idempotency_key="client-map-publish", payload={**second_payload, "issuer": "changed"})
                result = adapter.commit_task_map_amendment(second_receipt, second_target, run_id="run-1",
                    idempotency_key="client-map-publish", payload=second_payload)
                self.assertFalse(result.replayed)
                self.assertEqual(2, result.event.revision)
                from ub_execute.context_bundle.host_event_commit import verify_host_event_commit_proof
                response = client.commit_context_event(second_receipt, second_target.to_claim(),
                    operation_id="client-map-publish", event_type="task_map_amended", payload=second_payload)
                with self.assertRaises(AuthorityError):
                    verify_host_event_commit_proof(service.verifier, {**response["proof"], "signature": "invalid"})
                retry = adapter.commit_task_map_amendment(second_receipt, second_target, run_id="run-1",
                    idempotency_key="client-map-publish", payload=second_payload)
                self.assertTrue(retry.replayed)
                self.assertEqual(second_candidate, replay_authenticated_task_map(
                    self.task_map, verifier=verifier, stream="context-task-map:run-1")[0])
            finally:
                event_server.close()
        with self.assertRaises(AuthorityError):
            self.host_provider.acquire_host_recipient_binding(
                run_id="other-run", history_sha256="c" * 64, receipts=descriptors,
                identity_sha256="d" * 64, thread_id="thread-1", operation_id="other-run-binding", **recipient)
        with self.assertRaises(AuthorityError):
            self.host_provider.acquire_host_recipient_binding(
                run_id="run-1", history_sha256="c" * 64, receipts=descriptors,
                identity_sha256="d" * 64, thread_id="thread-1", operation_id="wrong-recipient",
                **{**recipient, "recipient_principal_id": self.host_grant.principal_id})
        binding = self.host_provider.acquire_host_recipient_binding(
            run_id="run-1", history_sha256="c" * 64, receipts=descriptors,
            identity_sha256="d" * 64, thread_id="thread-1", operation_id="recipient-binding-1", **recipient)
        self.assertEqual("d" * 64, binding["identity_sha256"])
        self.assertEqual("thread-1", binding["thread_id"])
        self.assertEqual(sorted(item["receipt_id"] for item in dependencies), binding["run_dependency_receipt_ids"])
        second_binding = self.host_provider.acquire_host_recipient_binding(
            run_id="run-1", history_sha256="c" * 64, receipts=descriptors,
            identity_sha256="e" * 64, thread_id="thread-1", operation_id="recipient-binding-2", **recipient)
        self.assertEqual("e" * 64, second_binding["identity_sha256"])
        self.assertTrue(self.host_provider.check_operation_lease(binding))
        self.assertTrue(self.host_provider.check_operation_lease(second_binding))
        for receipt in (run, freeze, source, publication, read_receipt):
            with self.assertRaisesRegex(AuthorityError, "prevents receipt revocation"):
                self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-binding-" + receipt["receipt_id"])
        self.host_provider.release_operation_lease(binding, status="released", event_sha256=None)
        self.host_provider.release_operation_lease(second_binding, status="released", event_sha256=None)
        map_target = {**base, "action": "context_task_map_amend", "workflow_stream": "context-task-map:run-1",
                      "scope": [self.map_scope]}
        map_receipt = self.provider.issue_authority_receipt(
            map_target, operation_id="binding-map-event", operation_sha256="1" * 64)
        map_lease = self.provider.acquire_operation_lease(map_receipt,
            {**map_target, "operation_sha256": "1" * 64}, operation_id="binding-map-event")
        claim_target = self._target("context_task_claim", "task:claim:task-1", revision=1, head="b" * 64)
        claim_receipt = self._receipt(claim_target, "context_task_claimed", {"task_id": "task-1"}, "map-claim")
        map_receipts = sorted([run, committed_receipt, second_receipt, map_receipt, claim_receipt],
                              key=lambda item: item["receipt_id"])
        descriptors = [{"receipt_id": item["receipt_id"], "receipt_sha256": sha256_bytes(canonical_json(item))}
                       for item in map_receipts]
        args = dict(run_id="run-1", map_stream="context-task-map:run-1", history_sha256="2" * 64,
                    receipts=descriptors)
        with self.assertRaisesRegex(AuthorityError, "committed map"):
            self.host_provider.acquire_host_task_map_binding(**args, operation_id="uncommitted-map-binding")
        self.provider.release_operation_lease(map_lease, status="committed", event_sha256="3" * 64)
        with self.assertRaises(AuthorityError):
            self.host_provider.acquire_host_task_map_binding(
                **{**args, "map_stream": "context-task-map:other"}, operation_id="other-map-binding")
        map_binding = self.host_provider.acquire_host_task_map_binding(**args, operation_id="map-binding")
        self.assertEqual("context-task-map:run-1", map_binding["map_stream"])
        self.assertTrue(self.host_provider.check_operation_lease(map_binding))
        with self.assertRaisesRegex(AuthorityError, "prevents delegation revocation"):
            self.provider.revoke_delegation(self.policy, operation_id="revoke-policy-during-map")
        with patch("ub_execute.context_bundle.local_authority.time.time", return_value=self.grant.expires_at + 1):
            self.assertFalse(self.host_provider.check_operation_lease(map_binding))
        self.assertTrue(self.host_provider.check_operation_lease(map_binding))
        for item in (run, freeze, source, publication, committed_receipt, second_receipt, map_receipt, claim_receipt):
            with self.assertRaisesRegex(AuthorityError, "prevents receipt revocation"):
                self.provider.revoke_receipt(item["receipt_id"], operation_id="revoke-map-" + item["receipt_id"])
        self.host_provider.release_operation_lease(map_binding, status="released", event_sha256=None)
        self.provider.revoke_receipt(map_receipt["receipt_id"], operation_id="revoke-map-after-release")
        with self.assertRaises(AuthorityError):
            self.host_provider.acquire_host_task_map_binding(**args, operation_id="revoked-map-binding")
        self.provider.revoke_receipt(source["receipt_id"], operation_id="revoke-after-binding")
        with self.assertRaises(AuthorityError):
            self.host_provider.acquire_host_recipient_binding(
                run_id="run-1", history_sha256="c" * 64, receipts=descriptors,
                identity_sha256="d" * 64, thread_id="thread-1", operation_id="recipient-binding-2", **recipient)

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

        history_authorizer = HostHistoryAuthorizer(self.provider, target)

        runtime = HostEventRuntimeIPC(
            client, self.fixture.key,
            authorize_history_binding=history_authorizer.authorize_binding,
            authorize_history_read=history_authorizer.authorize_read,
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
