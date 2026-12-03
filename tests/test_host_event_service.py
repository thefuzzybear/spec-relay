"""Validation and wiring tests for the protected host event service composition.

The CryptoKit key instances below are inert, test-only type markers. They let
the composer exercise its qualification type gates without invoking a signing
helper or claiming that its external qualification has been tested. The server
factory is patched only to avoid binding a Unix socket in this composition test.
"""

import base64
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.cryptokit_signer import QualifiedCryptoKitEd25519Key
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.host_event_admission import (
    LocalAuthorityHostEventRequestAdmission, LocalAuthorityHostHistoryAdmission, LocalRecipientBindingAdmission,
    LocalTaskMapHistoryAdmission,
)
from ub_execute.context_bundle.host_event_service import (
    HostRecipientReadRegistry, compose_host_delivery_observer, compose_host_event_server,
    compose_configured_host_event_server, _configured_task_map_runs,
)
from ub_execute.context_bundle.host_config import _compose_host_event_ipc
from ub_execute.context_bundle.identity import classification_target_sha256_for
from ub_execute.context_bundle.host_planning_runtime import HostPlanningRuntimeComposition
from ub_execute.context_bundle.local_authority import (
    OpenSSLEd25519Key, UnixSocketPlanningFreezeProvider,
)
from ub_execute.context_bundle.principal import PrincipalKeyGrantV1
from ub_execute.context_bundle.run_workspace_host import ProtectedRunWorkspaceHost, RunWorkspaceSpec
from ub_execute.context_bundle.workspace_writer_ipc import WorkspaceWriterIPCClient
from ub_execute.runtime import Runtime


_EVENT_SCOPES = (
    "host-event-ipc:context_event.commit",
    "host-event-ipc:context_history.binding",
    "host-event-ipc:context_history.read",
    "host-event-ipc:receipt.status",
)


class HostEventServiceCompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl = shutil.which("openssl")
        if cls.openssl is None:
            raise unittest.SkipTest("OpenSSL is required for the test principal grant.")
        if os.geteuid() == 0:
            raise unittest.SkipTest("The protected host composition requires a non-root UID.")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="host-event-composition-", dir=Path.cwd())
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.bootstrap = self._openssl_key("bootstrap")
        self.principal_private, self.principal_public = self._key_files("principal")
        _host_private, self.host_public = self._key_files("authority-host")
        self.proof_private, self.proof_public = self._key_files("event-proof")
        self.principal_signer = self._qualified_marker(self.principal_public, self.principal_private)
        self.authority_verifier = self._qualified_marker(self.host_public, None)
        self.proof_signer = self._qualified_marker(self.proof_public, self.proof_private)
        self.proof_verifier = self._qualified_marker(self.proof_public, None)
        self.host_uid = os.geteuid()
        self.client_uid = self.host_uid + 1000
        self.scopes = list(_EVENT_SCOPES)
        self.actions = ["host_event_request.admit", "context_run_create", "context_task_claim", "context_task_submit",
                        "context_task_accept", "context_run_history_binding", "context_run_history_read"]
        self.policy_sha = "a" * 64
        self.grant = self._grant(self.actions, self.scopes)
        self.provider = self._provider(self.grant)
        self.planning = self._planning(self.provider)
        self.client_keys = {self.client_uid: b"client IPC test key, 32 bytes long"}
        self.client_principals = {self.client_uid: "local-key:" + "b" * 64}

    def _key_files(self, name):
        private = self.root / (name + ".private.pem")
        public = self.root / (name + ".public.pem")
        subprocess.run([self.openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private)],
                       check=True, capture_output=True)
        private.chmod(0o600)
        subprocess.run([self.openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                       check=True, capture_output=True)
        return private, public

    def _openssl_key(self, name):
        private, public = self._key_files(name)
        return OpenSSLEd25519Key(public_key_path=public, private_key_path=private, openssl=self.openssl)

    @staticmethod
    def _qualified_marker(public_path, private_path):
        marker = object.__new__(QualifiedCryptoKitEd25519Key)
        lines = Path(public_path).read_bytes().strip().splitlines()
        marker.public_key_path = Path(public_path)
        marker.private_key_path = None if private_path is None else Path(private_path)
        marker.public_key = base64.b64decode(b"".join(lines[1:-1]))[-32:]
        return marker

    def _grant(self, actions, scopes):
        return PrincipalKeyGrantV1.issue(
            public_key_path=self.principal_public, principal_uid=self.host_uid,
            parent_policy_sha256=self.policy_sha, allowed_actions=actions,
            allowed_scopes=scopes, expires_at=time.time() + 3600,
            bootstrap_signer=self.bootstrap,
        )

    def _provider(self, grant):
        return UnixSocketPlanningFreezeProvider(
            self.root / "authority.sock", self.authority_verifier,
            principal_grant=grant, principal_signer=self.principal_signer,
            socket_owner_uid=self.host_uid, socket_gid=os.getegid(),
        )

    def _planning(self, provider):
        state = self.root / "planning-state"
        repository = self.root / "project"
        state.mkdir(mode=0o700)
        repository.mkdir(mode=0o700)
        writer = WorkspaceWriterIPCClient(
            self.root / "workspace-writer.sock", b"w" * 32, server_uid=self.host_uid,
        )
        spec = RunWorkspaceSpec(
            project_id="project", repository_root=str(repository), host_uid=self.host_uid,
            approved_volumes=((1, 2, 3),),
            baseline=SimpleNamespace(baseline_sha256="c" * 64),
            snapshot=object(), budget=object(), policy=object(), max_paths=100,
            max_inventory_bytes=4096, git_executable="/usr/bin/false", git_sha256="d" * 64,
        )
        run_host = ProtectedRunWorkspaceHost((spec,), writer)
        runtime = Runtime(state, context_authority_provider=provider)
        os.chmod(runtime.store.path, 0o600)
        patches = (
            patch("ub_execute.context_bundle.host_planning_runtime._libc", return_value=object()),
            patch("ub_execute.context_bundle.host_planning_runtime._require_no_acl"),
            patch("ub_execute.context_bundle.protected_workspace._libc", return_value=object()),
            patch("ub_execute.context_bundle.protected_workspace._require_no_acl"),
            patch("ub_execute.context_bundle.host_event_commit._libc", return_value=object()),
            patch("ub_execute.context_bundle.host_event_commit._require_no_acl"),
        )
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        return HostPlanningRuntimeComposition(runtime, run_host)

    def _compose(self, **overrides):
        args = {"planning": self.planning, "socket_path": self.root / "events.sock",
                "socket_gid": os.getegid(), "client_keys": self.client_keys,
                "principal_ids_by_uid": self.client_principals,
                "proof_signer": self.proof_signer, "proof_verifier": self.proof_verifier}
        args.update(overrides)
        return compose_host_event_server(**args)

    def test_rejects_non_host_planning_input_before_server_creation(self):
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer") as server:
            with self.assertRaises(AuthorityError):
                self._compose(planning=SimpleNamespace())
        server.assert_not_called()

    def test_recipient_read_registry_keeps_exact_immutable_requests(self):
        registry = HostRecipientReadRegistry(max_entries=1)
        identity = {"run_id": "run-1"}
        request = {"receipt": {"receipt_id": "read-1"}}
        registry.register(identity, "thread-1", "page", request)
        request["receipt"]["receipt_id"] = "changed"
        resolved = registry.resolve(identity, "thread-1")
        self.assertEqual("read-1", resolved["request"]["receipt"]["receipt_id"])
        resolved["request"]["receipt"]["receipt_id"] = "changed-again"
        self.assertEqual("read-1", registry.resolve(identity, "thread-1")["request"]["receipt"]["receipt_id"])
        with self.assertRaises(AuthorityError):
            registry.register(identity, "thread-1", "page", request)
        with self.assertRaises(AuthorityError):
            registry.register(identity, "thread-2", "page", request)
        with self.assertRaises(AuthorityError):
            registry.resolve(identity, "thread-2")
        signer_id = "local-key:" + "a" * 64
        protected = HostRecipientReadRegistry(prohibited_principal_id=signer_id)
        with self.assertRaises(AuthorityError):
            protected.register({"principal_id": signer_id}, "thread-1", "page", request)

    def test_task_map_run_configuration_is_closed_and_immutable(self):
        entry = {"run_id": "run-1", "plan_stream": "plan:1",
                 "implementation_area_paths": ["tests", "src"]}
        bindings = _configured_task_map_runs([entry])
        entry["implementation_area_paths"].append("other")
        self.assertEqual(("plan:1", ("src", "tests")), bindings["run-1"])
        with self.assertRaises(TypeError):
            bindings["other"] = ("plan:2", ("src",))
        for value in ([], [entry, entry], [{**entry, "run_id": "../other"}],
                      [{**entry, "implementation_area_paths": ["../secret"]}],
                      [{**entry, "extra": True}]):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                _configured_task_map_runs(value)

    def test_delivery_composition_requires_qualified_matching_keys_and_host_permissions(self):
        from ub_execute.context_bundle.codex_recipient_authority import CodexRecipientAuthority
        from ub_execute.context_bundle.delivery_witness import HostBoundDeliveryWitnessVerifier, SignedHostDeliveryWitnessVerifier
        from ub_execute.context_bundle.host_event_commit import HostContextEventCommitService
        from ub_execute.context_bundle.local_observed_read import LocalObservedReadHost

        grant = self._grant(self.actions + ["context_observed_read_admit"],
                            self.scopes + ["host-event-ipc:context_recipient.binding"])
        provider = self._provider(grant)
        self.planning.runtime.context_authority_provider = provider
        self.planning.authority._host_verifier = provider
        self.planning.runtime.context_delivery_verifier = SignedHostDeliveryWitnessVerifier(
            self.proof_verifier, max_age_seconds=300)
        service = object.__new__(HostContextEventCommitService)
        service.authority_verifier = self.planning.authority
        with self.assertRaises(AuthorityError):
            compose_host_delivery_observer(self.planning, service, signer=self.proof_signer)
        grant = self._grant(self.actions + ["context_observed_read_admit", "context_page_read"],
                            self.scopes + ["host-event-ipc:context_recipient.binding", "context:page:" + "f" * 64])
        provider = self._provider(grant)
        self.planning.runtime.context_authority_provider = provider
        self.planning.authority._host_verifier = provider
        with self.assertRaises(AuthorityError):
            compose_host_delivery_observer(self.planning, service, signer=self.principal_signer)
        self.assertIsNone(self.planning.runtime.context_recipient_authority)
        recipients, registry = compose_host_delivery_observer(self.planning, service, signer=self.proof_signer)
        self.assertIsInstance(recipients, CodexRecipientAuthority)
        self.assertIsInstance(registry, HostRecipientReadRegistry)
        self.assertIsInstance(self.planning.runtime.context_delivery_verifier, HostBoundDeliveryWitnessVerifier)
        self.assertIs(self.planning.runtime.context_delivery_verifier.recipient_verifier, recipients)
        self.assertEqual(self.planning.runtime.context_delivery_verifier.max_age_seconds,
                         recipients._max_delivery_age_seconds)
        self.assertIs(self.planning.runtime.context_delivery_verifier.clock, recipients._clock)
        self.assertIsInstance(self.planning.runtime.context_observed_read_host, LocalObservedReadHost)
        registry.register({"principal_id": "local-key:" + "b" * 64}, "thread-1", "page",
                          {"target": {"action": "context_page_read", "scope": ["context:page:" + "f" * 64]}})
        signer_id = "local-key:" + hashlib.sha256(
            bytes.fromhex("302a300506032b6570032100") + self.proof_signer.public_key).hexdigest()
        with self.assertRaises(AuthorityError):
            registry.register({"principal_id": signer_id}, "thread-3", "page",
                              {"target": {"action": "context_page_read", "scope": ["context:page:" + "f" * 64]}})
        with self.assertRaises(AuthorityError):
            registry.register({"principal_id": "local-key:" + "c" * 64}, "thread-2", "page",
                              {"target": {"action": "context_page_read", "scope": ["context:page:" + "0" * 64]}})
        with self.assertRaises(AuthorityError):
            compose_host_delivery_observer(self.planning, service, signer=self.proof_signer)

    def test_recipient_admission_binds_exact_packet_and_fences_run_heads(self):
        from test_bundle_execution import _snapshot
        from ub_execute.context_bundle.context import ContextDeliveryPolicyV1, build_task_briefing
        from ub_execute.context_bundle.host_event_commit import HostContextEventCommitService
        from ub_execute.context_bundle.identity import canonical_json, sha256_bytes

        snapshot = _snapshot()
        revision = "c" * 64
        packet = build_task_briefing(snapshot, "TASK-P3", revision_sha256=revision,
                                     policy=ContextDeliveryPolicyV1(page_bytes=65536, max_pages=1024))
        identity = {"run_id": "run-1", "stream": "plan-1", "task_id": "TASK-P3",
                    "revision_sha256": revision, "packet_sha256": packet.packet_sha256,
                    "page_bytes": 65536, "principal_id": "client", "issuer": "fixture",
                    "page_index": 0, "page_sha256": packet.pages[0].content_sha256}
        run_head = SimpleNamespace(revision=1, digest="d" * 64)
        plan_head = SimpleNamespace(revision=1, digest=revision)
        history = {"run_id": "run-1", "stream": "context-run:run-1",
                   "head": {"revision": 1, "event_sha256": run_head.digest},
                   "events": [{"event_type": "runtime_initialized", "payload": {
                       "run_id": "run-1", "freeze_event_sha256": revision,
                       "approved_bundle_sha256": snapshot.review_content_sha256}}],
                   "proofs": [{"receipt": {"receipt_id": "run-receipt"}}]}
        event_service = object.__new__(HostContextEventCommitService)
        event_service.authority_verifier = self.planning.authority
        event_service.store = SimpleNamespace(read_head=lambda _stream: run_head)
        event_service._history_snapshot = lambda *_args: history
        event_service._check_store_protection = lambda: None
        provider = self.provider

        def acquire(**request):
            body = {**request, "operation": "context_recipient.binding"}
            return {"operation_kind": "host_history_disclosure", "deadline_semantics": "recovery_alert_only",
                    "operation_id": request["operation_id"], "run_id": request["run_id"],
                    "history_sha256": request["history_sha256"], "target_sha256": request["history_sha256"],
                    "identity_sha256": request["identity_sha256"], "thread_id": request["thread_id"],
                    "operation_sha256": sha256_bytes(canonical_json(body)),
                    "principal_id": self.grant.principal_id, "receipt_ids": ["run-receipt"],
                    "run_dependency_receipt_ids": ["freeze", "publication"],
                    "recipient_receipt_id": request["recipient_receipt"]["receipt_id"],
                    "recipient_principal_id": request["recipient_principal_id"],
                    "recipient_issuer": request["recipient_issuer"]}

        authorized_read = {"kind": "page", "request": {"receipt": {"receipt_id": "page-read"}}}
        with patch.object(self.planning, "_check_state"), \
             patch.object(self.planning.runtime, "_context_planning_state", return_value={"frozen": True, "event_head_sha256": revision}), \
             patch.object(self.planning.runtime, "_context_planning_snapshot", return_value=snapshot), \
             patch.object(self.planning.runtime, "context_task_page", return_value=identity), \
             patch.object(self.planning.authority._store, "read_head", return_value=plan_head), \
             patch.object(provider, "verify_receipt", return_value=SimpleNamespace(principal_id="client", issuer="fixture")), \
             patch.object(provider, "acquire_host_recipient_binding", side_effect=acquire), \
             patch.object(provider, "check_operation_lease", return_value=True), \
             patch.object(provider, "release_operation_lease") as release:
            admission = LocalRecipientBindingAdmission(self.planning, event_service,
                                                        resolve_authorized_read=lambda *_args: authorized_read)
            with admission.admit_binding(identity, "thread-1") as lease:
                self.assertTrue(lease.current())
                self.assertEqual(lease.identity_sha256, sha256_bytes(canonical_json(identity)))
            self.assertFalse(lease.current())
            release.assert_called_once()
            from ub_execute.context_bundle.codex_recipient_authority import CodexRecipientAuthority
            from ub_execute.context_bundle.identity import json_value
            signer = SimpleNamespace(sign=lambda _message: b"s" * 64, verify=lambda _message, _signature: True)
            channel = SimpleNamespace(thread_is_current=lambda thread: thread == "thread-1",
                                      inject_context_for_thread=lambda *_args: None)
            recipients = CodexRecipientAuthority(admission, signer)
            recipients.bind(identity, json_value(packet.pages[0].content), channel, "thread-1")
            self.assertTrue(recipients.verify_delivery_recipient(identity, "thread-1", historical=False))
            with self.assertRaisesRegex(AuthorityError, "changed during delivery"):
                with admission.admit_binding(identity, "thread-1") as changing_lease:
                    event_service.store.read_head = lambda _stream: SimpleNamespace(revision=2, digest="e" * 64)
                    self.assertFalse(changing_lease.current())
            event_service.store.read_head = lambda _stream: run_head
            with self.assertRaises(AuthorityError):
                with admission.admit_binding({**identity, "page_sha256": "0" * 64}, "thread-1"):
                    self.fail("A different page cannot be admitted.")
            with self.assertRaises(AuthorityError):
                with admission.admit_binding({**identity, "principal_id": "other"}, "thread-1"):
                    self.fail("A different recipient cannot be admitted.")
            with patch.object(self.planning.authority._store, "read_head", return_value=SimpleNamespace(digest="0" * 64)):
                with self.assertRaises(AuthorityError):
                    with admission.admit_binding(identity, "thread-1"):
                        self.fail("A changed plan head cannot be admitted.")

    def test_task_map_history_admission_fences_plan_run_and_map_heads(self):
        from test_bundle_execution import _snapshot
        from ub_execute.context_bundle.host_event_commit import HostContextEventCommitService
        from ub_execute.context_bundle.identity import canonical_json, sha256_bytes

        snapshot = _snapshot()
        plan_head = SimpleNamespace(revision=1, digest="a" * 64)
        run_head = SimpleNamespace(revision=1, digest="b" * 64)
        heads = {"plan": plan_head, "context-run:run-1": run_head, "context-task-map:run-1": None}
        history = {"head": {"revision": 1, "event_sha256": run_head.digest}, "events": [{
            "event_type": "runtime_initialized", "event_sha256": "c" * 64,
            "payload": {"run_id": "run-1", "freeze_event_sha256": plan_head.digest,
                        "approved_bundle_sha256": snapshot.review_content_sha256}}],
            "proofs": [{"event_sha256": "c" * 64, "receipt": {"receipt_id": "genesis"}}]}
        service = object.__new__(HostContextEventCommitService)
        service.authority_verifier = self.planning.authority
        service._history_snapshot = lambda *_args: history
        service._check_store_protection = lambda: None

        def acquire(**request):
            full = {**request, "operation": "context_task_map.binding"}
            return {"operation_kind": "host_history_disclosure", "deadline_semantics": "recovery_alert_only",
                    "operation_id": request["operation_id"], "run_id": request["run_id"],
                    "map_stream": request["map_stream"], "history_sha256": request["history_sha256"],
                    "target_sha256": request["history_sha256"], "operation_sha256": sha256_bytes(canonical_json(full)),
                    "principal_id": self.grant.principal_id,
                    "receipt_ids": [item["receipt_id"] for item in request["receipts"]],
                    "run_dependency_receipt_ids": ["freeze", "publication"]}

        with patch.object(self.planning.runtime, "_context_planning_state",
                          return_value={"frozen": True, "event_head_sha256": plan_head.digest}), \
             patch.object(self.planning.runtime, "_context_planning_snapshot", return_value=snapshot), \
             patch.object(self.planning.authority._store, "read_head", side_effect=lambda stream: heads[stream]), \
             patch.object(self.provider, "acquire_host_task_map_binding", side_effect=acquire), \
             patch.object(self.provider, "check_operation_lease", return_value=True) as check_lease, \
             patch.object(self.provider, "release_operation_lease") as release:
            admission = LocalTaskMapHistoryAdmission(self.planning, service)
            with admission.admit("run-1", "plan", implementation_area_paths=("tests",)) as lease:
                self.assertTrue(lease.current())
                self.assertEqual(snapshot.review_content_sha256, lease.task_map.source_plan_sha256)
            self.assertFalse(lease.current())
            release.assert_called_once()
            event = SimpleNamespace(stream="context-task-map:run-1", event_type="task_map_amended",
                                    revision=1, parent_sha256=None, event_sha256="e" * 64)
            def publish(_initial, _amendment, **kwargs):
                self.assertTrue(kwargs["precommit_check"]())
                self.assertEqual((), kwargs["active_leases"])
                heads["context-task-map:run-1"] = SimpleNamespace(revision=1, digest=event.event_sha256)
                check_lease.return_value = False
                return "candidate", SimpleNamespace(event=event, replayed=False)
            with patch("ub_execute.context_bundle.task_map.publish_authenticated_task_map_amendment",
                       side_effect=publish):
                candidate, result = admission.publish_amendment(
                    "run-1", "plan", implementation_area_paths=("tests",), amendment=object(),
                    target=object(), receipt={}, operation_id="map-update")
            self.assertEqual("candidate", candidate)
            self.assertIs(event, result.event)
            check_lease.return_value = True
            heads["context-task-map:run-1"] = None
            history["events"].append({"event_type": "context_task_claimed", "event_sha256": "f" * 64,
                                      "payload": {"task_id": "TASK-P3"}})
            history["proofs"].append({"event_sha256": "f" * 64, "receipt": {"receipt_id": "claim"}})
            heads["context-run:run-1"] = SimpleNamespace(revision=2, digest="f" * 64)
            history["head"] = {"revision": 2, "event_sha256": "f" * 64}
            from ub_execute.context_bundle.errors import ConcurrentWriteError
            from ub_execute.context_bundle.task_map import TaskMapAmendmentV1
            with admission.admit("run-1", "plan", implementation_area_paths=("tests",)) as active:
                amendment = TaskMapAmendmentV1.create(
                    expected_revision=0, expected_sha256=active.task_map.map_sha256,
                    proposer_id="host", task_id="TASK-P3", requirement_ids=("REQ-P3",),
                    criterion_ids=("AC-P3",), reason="Add a test.", necessity_evidence=("finding:F-1",),
                    added_paths=("tests/new.py",), operation_types=("add_test",))
                with self.assertRaises(ConcurrentWriteError):
                    active.task_map.propose(amendment, active_leases=active.active_leases)
            history["events"].pop()
            history["proofs"].pop()
            heads["context-run:run-1"] = run_head
            history["head"] = {"revision": 1, "event_sha256": run_head.digest}
            with self.assertRaisesRegex(AuthorityError, "changed during the operation"):
                with admission.admit("run-1", "plan", implementation_area_paths=("tests",)) as changing:
                    heads["context-task-map:run-1"] = SimpleNamespace(revision=1, digest="d" * 64)
                    self.assertFalse(changing.current())

    def test_active_task_leases_come_from_authenticated_lifecycle_order(self):
        from ub_execute.context_bundle.host_event_admission import _active_task_leases

        task = SimpleNamespace(task_id="task", paths=("src/a.py", "tests/a.py"))
        task_map = SimpleNamespace(tasks=(task,))
        def event(kind):
            return {"event_type": kind, "payload": {"task_id": "task"}}
        genesis = {"event_type": "runtime_initialized"}
        claimed = event("context_task_claimed")
        submitted = event("context_task_submitted")
        accepted = event("context_task_accepted")
        self.assertEqual(("src/a.py", "task", "tests/a.py"),
                         _active_task_leases([genesis, claimed], task_map))
        self.assertEqual(("src/a.py", "task", "tests/a.py"),
                         _active_task_leases([genesis, claimed, submitted], task_map))
        self.assertEqual(("task",), _active_task_leases([genesis, claimed, submitted, accepted], task_map))
        with self.assertRaises(AuthorityError):
            _active_task_leases([genesis, submitted], task_map)

    def test_recipient_binding_checks_required_source_reference(self):
        from test_bundle_execution import _snapshot
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.context import ContextDeliveryPolicyV1, build_task_briefing
        from ub_execute.context_bundle.host_event_commit import HostContextEventCommitService
        from ub_execute.context_bundle.identity import RawSourceIdentity, canonical_json, json_value, sha256_bytes
        from ub_execute.context_bundle.storage import ProfileArtifactBudgetV1

        snapshot = _snapshot()
        revision = "c" * 64
        packet = build_task_briefing(snapshot, "TASK-P3", revision_sha256=revision,
                                     policy=ContextDeliveryPolicyV1(page_bytes=65536, max_pages=1024))
        source = next(record for record in snapshot.records if record.id == "SRC-P3")
        identity = {"run_id": "run-1", "stream": "plan-1", "task_id": "TASK-P3", "revision_sha256": revision,
                    "packet_sha256": packet.packet_sha256, "page_bytes": 65536, "principal_id": "client",
                    "issuer": "fixture", "source_ref": source.reference().to_mapping(),
                    "artifact_ref": json_value(source.body["raw_artifact_ref"])}
        history = {"events": [{"event_type": "runtime_initialized", "payload": {
            "run_id": "run-1", "freeze_event_sha256": revision, "approved_bundle_sha256": snapshot.review_content_sha256}}]}
        event_service = object.__new__(HostContextEventCommitService)
        event_service.authority_verifier = self.planning.authority
        runtime = self.planning.runtime
        runtime.context_planning_authority_policy = self.policy_sha
        runtime.context_source_artifact_budget = ProfileArtifactBudgetV1("source", self.policy_sha, 65536, "test")
        state = {"frozen": True, "event_head_sha256": revision, "event_revision": 1}
        with patch.object(runtime, "_context_planning_state", return_value=state), \
             patch.object(runtime, "_context_planning_snapshot", return_value=snapshot), \
             patch.object(runtime, "context_source_read", side_effect=AssertionError("source bytes must not be read here")), \
             patch.object(self.provider, "verify_receipt", return_value=SimpleNamespace(principal_id="client", issuer="fixture")), \
             patch.object(self.planning.authority, "verify"):
            admission = LocalRecipientBindingAdmission(self.planning, event_service,
                                                        resolve_authorized_read=lambda *_args: None)
            admission._validate_context(identity, history)
            with self.assertRaises(AuthorityError):
                admission._validate_context({**identity, "artifact_ref": {**identity["artifact_ref"], "digest": "0" * 64}}, history)
            source_read = {"stream": identity["stream"], "source_ref": identity["source_ref"],
                           "revision_sha256": revision, "artifact_ref": identity["artifact_ref"]}
            base = AtomicAuthorityTransitionTests()._target("planning_freeze")
            graph = snapshot.foundation.strict_graph_sha256
            context = replace(base.classification_context, raw_source_artifacts=(
                *base.classification_context.raw_source_artifacts,
                RawSourceIdentity(source.reference(), identity["artifact_ref"]["digest"],
                                  identity["artifact_ref"]["media_type"], identity["artifact_ref"]["byte_length"])))
            target = replace(base, action="context_source_read", workflow_stream=identity["stream"],
                             target_record_ref=source.reference(), graph_binding_sha256=graph,
                             policy_sha256=self.policy_sha,
                             classification_context=context,
                             scope=("context:source:" + sha256_bytes(canonical_json(source_read)),),
                             expected_parent_revision=1, expected_state_head_sha256=revision,
                             classification_target_sha256=classification_target_sha256_for(
                                 source.reference(), base.source_record_refs, graph, self.policy_sha,
                                 base.prior_manifest_sha256, context))
            receipt = {"receipt_id": "source-read", "operation_sha256": authority_operation_sha256(
                target, "context_source_read", source_read)}
            request = {"stream": identity["stream"], "source_id": source.id, "revision_sha256": revision,
                       "target": target.to_claim(), "operation_id": "source-read", "receipt": receipt}
            self.assertEqual(receipt, admission._validate_authorized_read(identity, {"kind": "source", "request": request}))
            with self.assertRaises(AuthorityError):
                admission._validate_authorized_read(identity, {"kind": "source", "request": {**request, "source_id": "OTHER"}})

    def test_configured_server_loads_pinned_clients_and_qualified_proof_pair(self):
        import json

        key = self.root / "client.key"
        key.write_bytes(b"k" * 32)
        key.chmod(0o600)
        config = {"version": 1, "planning_state": str(self.root / "planning-state"),
                  "runtime_config_path": str(self.root / "runtime.json"), "runtime_config_sha256": "a" * 64,
                  "socket_path": "/private/tmp/event-test.sock", "socket_gid": os.getegid(),
                  "clients": [{"uid": self.client_uid, "key_path": str(key),
                               "key_sha256": hashlib.sha256(key.read_bytes()).hexdigest(),
                               "principal_id": self.client_principals[self.client_uid]}],
                  "proof_public_key_path": str(self.proof_public), "proof_public_key_sha256": "b" * 64,
                  "proof_private_key_path": str(self.proof_private), "cryptokit": {}}
        path = self.root / "event-config.json"
        path.write_text(json.dumps(config))
        path.chmod(0o600)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        proof_key = SimpleNamespace(sign=lambda data: data, verify=lambda data, signature: data == signature)
        with patch("ub_execute.context_bundle.workspace_writer_service._require_no_acl"), \
             patch("ub_execute.context_bundle.qualified_host_crypto.compose_qualified_host_crypto",
                   return_value=(lambda *_args: proof_key, object())), \
             patch.object(HostPlanningRuntimeComposition, "compose_configured", return_value=self.planning) as planning, \
             patch("ub_execute.context_bundle.host_event_service.compose_host_event_server", return_value="server") as server:
            result = compose_configured_host_event_server(path, digest)
            self.assertEqual("server", result)
            planning.assert_called_once_with(config["planning_state"], config_path=config["runtime_config_path"],
                                             config_sha256=config["runtime_config_sha256"])
            self.assertEqual(server.call_args.kwargs["client_keys"], {self.client_uid: b"k" * 32})
            self.assertEqual(server.call_args.kwargs["principal_ids_by_uid"], self.client_principals)
            with self.assertRaises(AuthorityError):
                compose_configured_host_event_server(path, "0" * 64)
            key.write_bytes(b"x" * 32)
            with self.assertRaises(AuthorityError):
                compose_configured_host_event_server(path, digest)

    def test_cli_dispatches_configured_event_service(self):
        import sys
        from ub_execute.cli import main

        with patch.object(sys, "argv", ["ub-execute", "host-event-serve", "--config", "/host/config",
                                        "--config-sha256", "a" * 64]), \
             patch("ub_execute.context_bundle.host_event_service.run_configured_host_event_server") as run:
            main()
        run.assert_called_once_with("/host/config", "a" * 64)

    def test_configured_delivery_observer_composes_before_server_is_returned(self):
        import json

        key = self.root / "observer-client.key"
        key.write_bytes(b"k" * 32)
        key.chmod(0o600)
        config = {"version": 1, "planning_state": str(self.root / "planning-state"),
                  "runtime_config_path": str(self.root / "runtime.json"), "runtime_config_sha256": "a" * 64,
                  "socket_path": "/private/tmp/event-test.sock", "socket_gid": os.getegid(),
                  "clients": [{"uid": self.client_uid, "key_path": str(key),
                               "key_sha256": hashlib.sha256(key.read_bytes()).hexdigest(),
                               "principal_id": self.client_principals[self.client_uid]}],
                  "proof_public_key_path": str(self.proof_public), "proof_public_key_sha256": "b" * 64,
                  "proof_private_key_path": str(self.proof_private), "cryptokit": {},
                  "task_map_runs": [{"run_id": "run-1", "plan_stream": "plan:1",
                                     "implementation_area_paths": ["tests"]}],
                  "delivery_observer": {"public_key_path": str(self.proof_public),
                                        "public_key_sha256": "b" * 64,
                                        "private_key_path": str(self.proof_private)}}
        path = self.root / "observer-config.json"
        path.write_text(json.dumps(config))
        path.chmod(0o600)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        signing_key = SimpleNamespace(sign=lambda data: data, verify=lambda data, signature: data == signature)
        task_map_admission = object.__new__(LocalTaskMapHistoryAdmission)
        task_map_admission.provider = SimpleNamespace(
            principal_grant=SimpleNamespace(allowed_actions=("context_task_map_amend",)))
        server = SimpleNamespace(service=object(), close=Mock(), _task_map_admission=task_map_admission)
        recipients, registry = object(), object()
        with patch("ub_execute.context_bundle.workspace_writer_service._require_no_acl"), \
             patch("ub_execute.context_bundle.qualified_host_crypto.compose_qualified_host_crypto",
                   return_value=(lambda *_args: signing_key, object())), \
             patch.object(HostPlanningRuntimeComposition, "compose_configured", return_value=self.planning), \
             patch("ub_execute.context_bundle.host_event_service.compose_host_event_server", return_value=server), \
             patch("ub_execute.context_bundle.host_event_service.compose_host_delivery_observer",
                   return_value=(recipients, registry)) as compose:
            self.assertIs(server, compose_configured_host_event_server(path, digest))
            self.assertIs(recipients, server._delivery_recipients)
            self.assertIs(registry, server._delivery_read_registry)
            self.assertEqual(("plan:1", ("tests",)), server._task_map_runs["run-1"])
            compose.assert_called_once_with(self.planning, server.service, signer=signing_key)
            compose.side_effect = AuthorityError("Observer unavailable.")
            with self.assertRaises(AuthorityError):
                compose_configured_host_event_server(path, digest)
            server.close.assert_called_once_with()
            compose.side_effect = None
            server._task_map_admission = None
            with self.assertRaisesRegex(AuthorityError, "task-map admission permissions"):
                compose_configured_host_event_server(path, digest)
            self.assertEqual(2, server.close.call_count)

    def test_configured_client_installs_run_scoped_event_adapter(self):
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        base = AtomicAuthorityTransitionTests()._target("planning_freeze")
        target = replace(base, workflow_stream="context-run:run-1", policy_sha256=self.policy_sha,
                         classification_target_sha256=classification_target_sha256_for(
                             base.target_record_ref, base.source_record_refs, base.graph_binding_sha256,
                             self.policy_sha, base.prior_manifest_sha256, base.classification_context))
        key = self.root / "event-client.key"
        key.write_bytes(b"k" * 32)
        key.chmod(0o600)
        config = {"socket_path": "/private/tmp/spec-relay-events.sock", "server_uid": self.client_uid,
                  "key_path": str(key), "key_sha256": hashlib.sha256(key.read_bytes()).hexdigest(),
                  "proof_public_key_path": str(self.proof_public),
                  "proof_public_key_sha256": hashlib.sha256(self.proof_public.read_bytes()).hexdigest(),
                  "history_target": target.to_claim()}
        runtime = SimpleNamespace(context_authority_provider=self.provider)
        _compose_host_event_ipc(runtime, config, self.openssl, "a" * 64, self.grant, None)
        self.assertEqual(runtime.context_host_event_ipc.client.server_uid, self.client_uid)
        with self.assertRaises(AuthorityError):
            runtime.context_host_event_ipc.authorize_history_binding("another-run")
        with self.assertRaises(ValidationError):
            _compose_host_event_ipc(runtime, {**config, "server_uid": self.host_uid},
                                    self.openssl, "a" * 64, self.grant, None)
        key.chmod(0o644)
        with self.assertRaises(AuthorityError):
            _compose_host_event_ipc(runtime, config, self.openssl, "a" * 64, self.grant, None)

    def test_rejects_planning_composition_without_protected_workspace_host(self):
        fixture = object.__new__(HostPlanningRuntimeComposition)
        fixture.run_host = SimpleNamespace()
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer") as server:
            with self.assertRaises(AuthorityError):
                self._compose(planning=fixture)
        server.assert_not_called()

    def test_rejects_unqualified_authority_or_proof_keys(self):
        unqualified = OpenSSLEd25519Key(public_key_path=self.host_public, openssl=self.openssl)
        self.planning.runtime.context_authority_provider = UnixSocketPlanningFreezeProvider(
            self.root / "authority.sock", unqualified,
        )
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer") as server:
            with self.assertRaises(AuthorityError):
                self._compose()
        server.assert_not_called()

    def test_rejects_provider_different_from_planning_authority(self):
        self.planning.runtime.context_authority_provider = self._provider(self.grant)
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer") as server:
            with self.assertRaises(AuthorityError):
                self._compose()
        server.assert_not_called()

    def test_rejects_unpinned_authority_socket(self):
        self.provider.socket_owner_uid = None
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer") as server:
            with self.assertRaises(AuthorityError):
                self._compose()
        server.assert_not_called()

    def test_rejects_incomplete_host_event_scope_set(self):
        reduced_scopes = [scope for scope in self.scopes if scope != "host-event-ipc:context_history.read"]
        reduced_grant = self._grant(self.actions, reduced_scopes)
        self.planning.runtime.context_authority_provider = self._provider(reduced_grant)
        self.planning.authority._host_verifier = self.planning.runtime.context_authority_provider
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer") as server:
            with self.assertRaisesRegex(AuthorityError, "permissions"):
                self._compose()
        server.assert_not_called()

    def test_rejects_missing_host_event_action(self):
        reduced_grant = self._grant([action for action in self.actions if action != "context_task_accept"], self.scopes)
        self.planning.runtime.context_authority_provider = self._provider(reduced_grant)
        self.planning.authority._host_verifier = self.planning.runtime.context_authority_provider
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer") as server:
            with self.assertRaisesRegex(AuthorityError, "permissions"):
                self._compose()
        server.assert_not_called()

    def test_rejects_host_uid_client_and_duplicate_client_principal(self):
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer") as server:
            with self.assertRaises(ValidationError):
                self._compose(client_keys={self.host_uid: b"x" * 32},
                              principal_ids_by_uid={self.host_uid: "local-key:" + "b" * 64})
            with self.assertRaises(ValidationError):
                self._compose(
                    client_keys={self.client_uid: b"x" * 32, self.client_uid + 1: b"y" * 32},
                    principal_ids_by_uid={self.client_uid: "local-key:" + "b" * 64,
                                          self.client_uid + 1: "local-key:" + "b" * 64},
                )
        server.assert_not_called()

    def test_rejects_mismatched_proof_key_pair(self):
        other_private, other_public = self._key_files("other-proof")
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer") as server:
            with self.assertRaisesRegex(AuthorityError, "proof key pair"):
                self._compose(proof_verifier=self._qualified_marker(other_public, None))
        server.assert_not_called()

    def test_rejects_proof_key_used_as_client_principal(self):
        principal = "local-key:" + hashlib.sha256(
            bytes.fromhex("302a300506032b6570032100") + self.proof_signer.public_key).hexdigest()
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer") as server:
            with self.assertRaisesRegex(AuthorityError, "proof key"):
                self._compose(principal_ids_by_uid={self.client_uid: principal})
        server.assert_not_called()

    def test_valid_composition_wires_authenticated_admissions_and_stays_unstarted(self):
        server_result = SimpleNamespace()
        with patch("ub_execute.context_bundle.host_event_commit._libc", return_value=object()), \
                patch("ub_execute.context_bundle.host_event_commit._require_no_acl"), \
                patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer",
                      return_value=server_result) as server_factory:
            result = self._compose()
        self.assertIs(server_result, result)
        self.assertTrue(result._owns_service)
        server_factory.assert_called_once()
        positional, kwargs = server_factory.call_args
        service = positional[1]
        self.addCleanup(service.close)
        self.assertIs(self.planning.authority, service.authority_verifier)
        self.assertEqual(self.provider.receipt_revoked, service.receipt_revoked)
        self.assertEqual(self.planning.admit_event, service.admit_event)
        self.assertIsInstance(kwargs["admit_request"], LocalAuthorityHostEventRequestAdmission)
        self.assertIsInstance(kwargs["admit_history"], LocalAuthorityHostHistoryAdmission)
        self.assertEqual(self.client_keys, positional[2])

    def test_configured_task_map_scope_composes_host_only_admission(self):
        grant = self._grant(self.actions + ["context_task_map_amend"],
                            self.scopes + ["host-event-ipc:context_task_map.binding"])
        provider = self._provider(grant)
        self.planning.runtime.context_authority_provider = provider
        self.planning.authority._host_verifier = provider
        server_result = SimpleNamespace()
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer",
                   return_value=server_result) as factory:
            result = self._compose()
        service = factory.call_args.args[1]
        self.addCleanup(service.close)
        self.assertIsInstance(result._task_map_admission, LocalTaskMapHistoryAdmission)
        self.assertIs(result._task_map_admission.planning, self.planning)
        self.assertIs(result._task_map_admission.event_service, service)
        failed_server = SimpleNamespace(close=Mock())
        with patch("ub_execute.context_bundle.host_event_service.HostEventStoreIPCServer",
                   return_value=failed_server) as factory, \
             patch("ub_execute.context_bundle.host_event_service.LocalTaskMapHistoryAdmission",
                   side_effect=AuthorityError("No task-map admission.")):
            with self.assertRaises(AuthorityError):
                self._compose()
        self.addCleanup(factory.call_args.args[1].close)
        failed_server.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
