"""Real socket tests for independently pinned local key principals."""
import base64
import json
import socket
import shutil
import time
import unittest

import test_bundle_core  # noqa: F401
import test_local_authority as local_fixture
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import canonical_json
from ub_execute.context_bundle.local_authority import OpenSSLEd25519Key, UnixAuthorityService, UnixSocketPlanningFreezeProvider
from ub_execute.context_bundle.principal import PrincipalKeyGrantV1


class KeyPrincipalSocketTests(unittest.TestCase):
    _key = local_fixture.LocalAuthoritySocketTests._key
    _service = local_fixture.LocalAuthoritySocketTests._service
    _target = local_fixture.LocalAuthoritySocketTests._target
    tearDown = local_fixture.LocalAuthoritySocketTests.tearDown

    def setUp(self):
        self.openssl = shutil.which("openssl")
        if not self.openssl:
            self.skipTest("OpenSSL is required for disposable signing keys.")
        local_fixture.LocalAuthoritySocketTests.setUp(self)
        self.service.close()
        self.service = None
        self.keys = [self._key("principal-" + str(i)) for i in range(6)]
        self.grants = [PrincipalKeyGrantV1.issue(public_key_path=key.public_key_path,
            principal_uid=self.policy.principal_uid, parent_policy_sha256=self.policy.policy_sha256,
            allowed_actions=self.policy.allowed_actions, allowed_scopes=self.policy.allowed_scopes,
            expires_at=self.policy.expires_at - 1, bootstrap_signer=self.bootstrap) for key in self.keys]
        self.pairs = [(grant, OpenSSLEd25519Key(public_key_path=key.public_key_path, openssl=self.openssl))
                      for grant, key in zip(self.grants, self.keys)]
        self.key_db = self.root / "key-authority.sqlite"
        self.service = self._key_service().start()
        self.providers = [UnixSocketPlanningFreezeProvider(self.socket_path, self.host,
            principal_grant=grant, principal_signer=key) for grant, key in zip(self.grants, self.keys)]

    def _key_service(self, grants=None):
        return UnixAuthorityService(self.socket_path, self.key_db, signer=self.host,
            bootstrap_verifier=self.bootstrap, bootstrap_policy=self.policy,
            principal_grants=self.pairs if grants is None else grants)

    def test_service_config_requires_signed_pinned_key_grants(self):
        import hashlib
        from dataclasses import asdict
        from pathlib import Path
        from ub_execute.context_bundle.host_service_config import compose_authority_service
        self.service.close()
        self.service = None
        executable = Path(self.openssl).resolve()
        digest = lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
        config = {"version": 1, "socket_path": str(self.socket_path), "database_path": str(self.key_db),
            "openssl_path": str(executable), "openssl_sha256": digest(executable),
            "host_public_key_path": str(self.host.public_key_path), "host_public_key_sha256": digest(self.host.public_key_path),
            "host_private_key_path": str(self.host.private_key_path),
            "bootstrap_public_key_path": str(self.bootstrap.public_key_path),
            "bootstrap_public_key_sha256": digest(self.bootstrap.public_key_path), "policy": asdict(self.policy),
            "identity_mode": "keys", "principal_grants": [
                {"grant": asdict(grant), "public_key_path": str(key.public_key_path),
                 "public_key_sha256": digest(key.public_key_path)} for grant, key in zip(self.grants, self.keys)]}
        path = self.root / "service-config.json"
        def write():
            path.write_text(json.dumps(config))
            path.chmod(0o600)
            return digest(path)
        self.service = compose_authority_service(config_path=path, config_sha256=write()).start()
        receipt = self.providers[0].issue_authority_receipt(self._target(), operation_id="configured-key", operation_sha256="a" * 64)
        self.assertEqual(self.grants[0].principal_id, self.providers[0].verify_receipt(receipt).principal_id)
        self.service.close()
        self.service = None
        config["principal_grants"][0]["grant"]["signature"] = "invalid"
        with self.assertRaises(AuthorityError):
            compose_authority_service(config_path=path, config_sha256=write())

    def test_distinct_signed_receipts_cross_principal_denial_and_no_uid_downgrade(self):
        self.assertEqual(6, len({grant.principal_id for grant in self.grants}))
        target = self._target()
        first = self.providers[0].issue_authority_receipt(target, operation_id="key-op-0", operation_sha256="a" * 64)
        second = self.providers[1].issue_authority_receipt(target, operation_id="key-op-1", operation_sha256="b" * 64)
        self.assertEqual(self.grants[0].principal_id, self.providers[0].verify_receipt(first).principal_id)
        self.assertEqual(self.grants[1].principal_id, self.providers[1].verify_receipt(second).principal_id)
        import hashlib
        from dataclasses import asdict
        from pathlib import Path
        from ub_execute.context_bundle.contracts import CheckCatalog
        from ub_execute.context_bundle.host_config import compose_host_runtime
        executable = Path(self.openssl).resolve()
        public = self.host.public_key_path
        config = {"version": 1, "socket_path": str(self.socket_path), "host_public_key_path": str(public),
            "host_public_key_sha256": hashlib.sha256(public.read_bytes()).hexdigest(), "openssl_path": str(executable),
            "openssl_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(), "check_catalog": [],
            "check_catalog_sha256": CheckCatalog(()).content_sha256,
            "principal": {"grant": asdict(self.grants[0]), "public_key_path": str(self.keys[0].public_key_path),
                          "private_key_path": str(self.keys[0].private_key_path)},
            "delivery_witness": {"public_key_path": str(public),
                "public_key_sha256": hashlib.sha256(public.read_bytes()).hexdigest(), "max_age_seconds": 120}}
        path = self.root / "principal-host.json"
        path.write_text(json.dumps(config))
        path.chmod(0o600)
        configured = compose_host_runtime(self.root / "configured-runtime", False, config_path=path,
                                          config_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertIsNotNone(configured.context_delivery_verifier)
        from dataclasses import replace
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        from ub_execute.context_bundle.identity import classification_target_sha256_for
        event_target = AtomicAuthorityTransitionTests()._target("planning_freeze")
        event_target = replace(event_target, workflow_stream="context-run:run-1", policy_sha256=self.policy.policy_sha256,
                         classification_target_sha256=classification_target_sha256_for(
                             event_target.target_record_ref, event_target.source_record_refs, event_target.graph_binding_sha256,
                             self.policy.policy_sha256, event_target.prior_manifest_sha256, event_target.classification_context))
        ipc_key = self.root / "event-client.key"
        ipc_key.write_bytes(b"e" * 32)
        ipc_key.chmod(0o600)
        config["host_event_ipc"] = {
            "socket_path": "/private/tmp/spec-relay-events.sock", "server_uid": self.policy.principal_uid + 1000,
            "key_path": str(ipc_key), "key_sha256": hashlib.sha256(ipc_key.read_bytes()).hexdigest(),
            "proof_public_key_path": str(public),
            "proof_public_key_sha256": hashlib.sha256(public.read_bytes()).hexdigest(),
            "history_target": event_target.to_claim(),
        }
        config["baseline_capture_policy"] = {"policy_id": "test-baseline", "allowed_paths": ["src/main.py"]}
        path.write_text(json.dumps(config))
        routed = compose_host_runtime(self.root / "routed-runtime", False, config_path=path,
                                      config_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(routed.context_host_event_ipc.client.server_uid, self.policy.principal_uid + 1000)
        self.assertTrue(routed.context_baseline_capture_policy.admit_paths(("src/main.py",)))
        self.assertFalse(routed.context_baseline_capture_policy.admit_paths(("private.env",)))
        del config["host_event_ipc"]
        del config["baseline_capture_policy"]
        path.write_text(json.dumps(config))
        from types import SimpleNamespace
        from ub_execute.context_bundle.local_observed_read import LocalObservedReadHost
        recipient = SimpleNamespace(verify_delivery_recipient=lambda *args, **kwargs: True,
                                    verify_delivery_witness=lambda *args, **kwargs: True,
                                    admit_delivery_verification=lambda *args, **kwargs: None)
        composed = compose_host_runtime(self.root / "configured-observer", False, config_path=path,
            config_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            host_delivery_recipient_verifier=recipient, context_recipient_authority=recipient)
        self.assertIs(composed.context_delivery_verifier.recipient_verifier, recipient)
        self.assertIsInstance(composed.context_observed_read_host, LocalObservedReadHost)
        self.assertEqual(self.grants[0].principal_id, configured.context_authority_provider.verify_receipt(first).principal_id)
        with self.assertRaises(AuthorityError):
            self.providers[1].acquire_operation_lease(first, {**target, "operation_sha256": "a" * 64}, operation_id="key-op-0")
        with self.assertRaises(AuthorityError):
            self.provider.issue_authority_receipt(target, operation_id="unsigned", operation_sha256="c" * 64)
        self.service.close()
        self.service = None
        with self.assertRaises(AuthorityError):
            self._key_service(grants=())
        self.service = self._key_service().start()
        self.assertEqual(self.grants[0].principal_id, self.providers[0].verify_receipt(first).principal_id)

    def test_observed_read_separates_host_and_recipient_principals(self):
        from ub_execute.context_bundle.local_observed_read import LocalObservedReadHost
        from ub_execute.context_bundle.identity import RecordRef
        target = self._target("context_page_read", ("context:page:" + "f" * 64,))
        target["workflow_stream"] = "plan"
        target["target_record_ref"] = RecordRef("task", 1, "task", 1, "a" * 64).to_mapping()
        receipt = self.providers[0].issue_authority_receipt(target, operation_id="page-read", operation_sha256="d" * 64)
        request = {"run_id": "run", "page": {"stream": "plan", "task_id": "task", "revision_sha256": "b" * 64,
                   "packet_sha256": "c" * 64, "page_index": 0, "page_bytes": 1024, "target": target,
                   "operation_id": "page-read", "receipt": receipt}}
        with self.assertRaises(AuthorityError):
            with LocalObservedReadHost(self.providers[0]).admit_observed_read("page", request):
                pass
        with LocalObservedReadHost(self.providers[1]).admit_observed_read("page", request) as lease:
            self.assertTrue(lease.current())
            self.assertEqual(self.grants[0].principal_id, lease.recipient_principal_id)
            self.assertEqual(self.grants[1].principal_id, lease.host_lease["principal_id"])
            with self.assertRaisesRegex(AuthorityError, "capacity"):
                with LocalObservedReadHost(self.providers[1]).admit_observed_read("page", request):
                    pass

    def test_observed_read_fences_receipt_until_release(self):
        self.provider = self.providers[0]
        local_fixture.LocalAuthoritySocketTests._assert_observed_read_fence(self, self.providers[1])

    def test_mcp_observer_uses_the_real_signed_read_fence(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from unittest.mock import patch
        import test_codex_host_channel as channel_fixture
        from ub_execute.context_bundle.authority import VerifiedPrincipal
        from ub_execute.context_bundle.codex_host_channel import CodexHostChannel
        from ub_execute.context_bundle.codex_recipient_authority import CodexRecipientAuthority
        from ub_execute.context_bundle.delivery_witness import HostBoundDeliveryWitnessVerifier
        from ub_execute.context_bundle.identity import RecordRef, sha256_bytes
        from ub_execute.context_bundle.local_observed_read import LocalObservedReadHost
        from ub_execute.runtime import Runtime
        from ub_execute.tools import call

        fixture = channel_fixture.CodexHostChannelTest("test_inserts_exact_page_without_starting_a_turn")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        executable, binary_sha = fixture.server()
        channel = CodexHostChannel(executable, binary_sha, cwd=fixture.root, model="fixture-model",
                                   launcher=channel_fixture.FakeLauncher())
        self.addCleanup(channel.close)
        channel.start()
        recipient = VerifiedPrincipal(self.grants[0].principal_id, self.policy.issuer)
        base = {"run_id": "run", "stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                "packet_sha256": "b" * 64, "page_bytes": 1024, "principal_id": recipient.principal_id,
                "issuer": recipient.issuer}
        content = {"text": "authorized context"}
        identity = {**base, "page_index": 0, "page_sha256": sha256_bytes(canonical_json(content))}
        class Dependencies:
            @contextmanager
            def admit_binding(inner_self, supplied, thread):
                yield SimpleNamespace(guarantee="through_operation", identity_sha256=sha256_bytes(canonical_json(supplied)),
                                      thread_id=thread, current=lambda: True)
        authority = CodexRecipientAuthority(Dependencies(), self.host)
        authority.bind(identity, content, channel, "thread-test")
        verifier = HostBoundDeliveryWitnessVerifier(self.host, authority, max_age_seconds=300)
        runtime = Runtime(self.root / "mcp-observer", context_delivery_verifier=verifier,
                          context_recipient_authority=authority,
                          context_observed_read_host=LocalObservedReadHost(self.providers[1]))
        target = self._target("context_page_read", ("context:page:" + "f" * 64,))
        target["workflow_stream"] = "plan"
        target["target_record_ref"] = RecordRef("task", 1, "task", 1, "a" * 64).to_mapping()
        receipt = self.providers[0].issue_authority_receipt(target, operation_id="mcp-page-read", operation_sha256="d" * 64)
        page_request = {"stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                        "packet_sha256": "b" * 64, "page_index": 0, "page_bytes": 1024,
                        "target": target, "operation_id": "mcp-page-read", "receipt": receipt}
        page_result = {**identity, "content": content}
        provider = SimpleNamespace(_host_verifier=self.providers[1])
        packet = SimpleNamespace(task_id="task")
        original_inject = channel.inject_context_for_thread
        def during_delivery(*args):
            with self.assertRaisesRegex(AuthorityError, "held whole-operation lease"):
                self.providers[1].revoke_receipt(receipt["receipt_id"], operation_id="mcp-held-revocation")
            return original_inject(*args)
        with patch("ub_execute.context_bundle.public_observer._base",
                   return_value=(provider, recipient, base, "stream", object(), packet, object(), object())), \
             patch.object(runtime, "context_task_page", return_value=page_result), \
             patch.object(channel, "inject_context_for_thread", side_effect=during_delivery):
            result = call(runtime, "context_observe_page", {"request": {"run_id": "run", "page": page_request}})
        self.assertEqual(recipient, verifier.verify_delivery(result["witness"], identity))
        self.providers[1].revoke_receipt(receipt["receipt_id"], operation_id="mcp-after-revocation")

    def test_observed_read_requires_explicit_host_admission_permission(self):
        from ub_execute.context_bundle.local_observed_read import LocalObservedReadHost
        from ub_execute.context_bundle.identity import RecordRef
        self.service.close()
        self.service = None
        key = self.keys[0]
        grant = PrincipalKeyGrantV1.issue(public_key_path=key.public_key_path, principal_uid=self.policy.principal_uid,
            parent_policy_sha256=self.policy.policy_sha256,
            allowed_actions=tuple(item for item in self.policy.allowed_actions if item != "context_observed_read_admit"),
            allowed_scopes=self.policy.allowed_scopes, expires_at=self.policy.expires_at - 1,
            bootstrap_signer=self.bootstrap)
        public = OpenSSLEd25519Key(public_key_path=key.public_key_path, openssl=self.openssl)
        self.key_db = self.root / "limited-authority.sqlite"
        self.service = self._key_service(grants=[(grant, public), self.pairs[1]]).start()
        provider = UnixSocketPlanningFreezeProvider(self.socket_path, self.host, principal_grant=grant, principal_signer=key)
        target = self._target("context_page_read", ("context:page:" + "f" * 64,))
        target["workflow_stream"] = "plan"
        target["target_record_ref"] = RecordRef("task", 1, "task", 1, "a" * 64).to_mapping()
        receipt = self.providers[1].issue_authority_receipt(target, operation_id="page-read-no-host", operation_sha256="d" * 64)
        request = {"run_id": "run", "page": {"stream": "plan", "task_id": "task", "revision_sha256": "b" * 64,
                   "packet_sha256": "c" * 64, "page_index": 0, "page_bytes": 1024, "target": target,
                   "operation_id": "page-read-no-host", "receipt": receipt}}
        with self.assertRaises(AuthorityError):
            with LocalObservedReadHost(provider).admit_observed_read("page", request):
                pass

    def test_signed_request_nonce_cannot_replay_across_restart(self):
        target = self._target()
        request = {"version": 1, "request_id": "one-fixed-nonce", "command": "receipt.issue",
                   "payload": {"expected": target, "operation_id": "nonce-op", "operation_sha256": "d" * 64}}
        issued = time.time()
        signed = {**request, "key_sha256": self.grants[0].key_sha256, "issued_at": issued}
        request["principal_proof"] = {"key_sha256": self.grants[0].key_sha256, "issued_at": issued,
            "signature": base64.b64encode(self.keys[0].sign(canonical_json(signed))).decode("ascii")}
        def send(value):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
                channel.settimeout(5)
                channel.connect(str(self.socket_path))
                channel.sendall(canonical_json(value) + b"\n")
                return json.loads(channel.makefile("rb").readline())
        self.assertIn("result", send(request))
        self.assertIn("error", send(request))
        self.service.close()
        self.service = self._key_service().start()
        self.assertIn("error", send(request))
        modified = dict(request, payload={**request["payload"], "operation_id": "other"})
        self.assertIn("error", send(modified))
        expired = {**{key: value for key, value in request.items() if key != "principal_proof"},
                   "request_id": "expired-nonce"}
        issued = time.time() - 60
        signed = {**expired, "key_sha256": self.grants[0].key_sha256, "issued_at": issued}
        expired["principal_proof"] = {"key_sha256": self.grants[0].key_sha256, "issued_at": issued,
            "signature": base64.b64encode(self.keys[0].sign(canonical_json(signed))).decode("ascii")}
        self.assertIn("error", send(expired))

    def test_bootstrap_signed_narrow_grant_cannot_expand_scope(self):
        self.service.close()
        self.service = None
        narrow = PrincipalKeyGrantV1.issue(public_key_path=self.keys[0].public_key_path,
            principal_uid=self.policy.principal_uid, parent_policy_sha256=self.policy.policy_sha256,
            allowed_actions=("planning_update",), allowed_scopes=("planning:update",),
            expires_at=self.policy.expires_at - 1, bootstrap_signer=self.bootstrap)
        self.key_db = self.root / "narrow-authority.sqlite"
        verifier = OpenSSLEd25519Key(public_key_path=self.keys[0].public_key_path, openssl=self.openssl)
        self.service = self._key_service(grants=((narrow, verifier),)).start()
        client = UnixSocketPlanningFreezeProvider(self.socket_path, self.host,
                                                   principal_grant=narrow, principal_signer=self.keys[0])
        with self.assertRaises(AuthorityError):
            client.issue_authority_receipt(self._target(), operation_id="denied-source", operation_sha256="a" * 64)

    def test_same_key_with_different_pem_wrapping_is_not_another_principal(self):
        from ub_execute.context_bundle.principal import principal_public_key_sha256
        public = self.keys[0].public_key_path
        lines = public.read_text().strip().splitlines()
        encoded = "".join(lines[1:-1])
        rewritten = self.root / "same-public-key.pem"
        rewritten.write_text(lines[0] + "\n" + "\n".join(encoded[i:i + 12] for i in range(0, len(encoded), 12))
                             + "\n" + lines[-1] + "\n")
        self.assertEqual(principal_public_key_sha256(public), principal_public_key_sha256(rewritten))
        duplicate = PrincipalKeyGrantV1.issue(public_key_path=rewritten, principal_uid=self.policy.principal_uid,
            parent_policy_sha256=self.policy.policy_sha256, allowed_actions=self.policy.allowed_actions,
            allowed_scopes=self.policy.allowed_scopes, expires_at=self.policy.expires_at - 1,
            bootstrap_signer=self.bootstrap)
        verifier = OpenSSLEd25519Key(public_key_path=rewritten, openssl=self.openssl)
        with self.assertRaisesRegex(AuthorityError, "unique"):
            self._key_service(grants=(self.pairs[0], (duplicate, verifier)))

    def _freeze_public_plan(self):
        from test_bundle_planning import _ROLE_CHECKS, _concept
        from ub_execute.context_bundle.authority import AuthorityTarget, authority_operation_sha256
        from ub_execute.context_bundle.contracts import CheckCatalog, target_snapshot_sha256
        from ub_execute.context_bundle.identity import ClassificationContext, RecordRef, classification_target_sha256_for
        from ub_execute.context_bundle.planning import (_checkpoint_mapping, _planning_event_payload,
            _planning_typed_event, _report_mapping, compile_planning_snapshot)
        from ub_execute.context_bundle.reviews import REVIEW_ROLES, ReviewAssignment, ReviewCheckpoint, ReviewReport
        from ub_execute.runtime import Runtime

        catalog = CheckCatalog(())
        snapshot = compile_planning_snapshot((_concept(),), (), revision=1, check_catalog=catalog)
        self.assertEqual((), snapshot.foundation.blockers)
        state_dir = self.root / "shared-runtime"
        runtimes = [Runtime(state_dir, context_authority_provider=provider,
                            context_planning_validation_inputs={"check_catalog": catalog}) for provider in self.providers]
        stream = "workflow:real-key-review"
        bundle = RecordRef("BUNDLE-KEYS", 1, "bundle", 1, snapshot.review_content_sha256)
        review_ref = RecordRef("REVIEW-KEYS", 1, "review", 1, "f" * 64)
        graph = snapshot.foundation.strict_graph_sha256
        prior = snapshot.foundation.generic_validation.obligations.digest

        def target(action, report_sha):
            state = runtimes[0]._context_planning_state(stream)
            context = ClassificationContext((), target_snapshot_sha256({}), catalog.content_sha256, {},
                                            state["event_revision"], state["event_head_sha256"])
            return AuthorityTarget(action, stream, bundle, (), review_ref,
                classification_target_sha256_for(bundle, (), graph, self.policy.policy_sha256, prior, context),
                graph, prior, report_sha, self.policy.policy_sha256,
                ("planning:freeze" if action == "planning_freeze" else "planning:update",),
                state["event_revision"], state["event_head_sha256"], self.policy.delegation_id,
                self.policy.delegation_version, context)

        def receipt(index, target_value, event, body, operation):
            payload = _planning_typed_event(event, snapshot, body)
            digest = authority_operation_sha256(target_value, event, payload, ())
            return self.providers[index].issue_authority_receipt(target_value.to_claim(), operation_id=operation,
                                                                 operation_sha256=digest)

        body = _planning_event_payload(snapshot)
        initial = target("planning_update", "d" * 64)
        runtimes[0].context_planning_revision({"target": initial.to_claim(), "operation_id": "keyed-plan",
            "receipt": receipt(0, initial, "planning_revision", body, "keyed-plan"), "snapshot": body})
        assignments = tuple(ReviewAssignment(role, self.grants[i + 1].principal_id, f"key-assignment-{i}")
                            for i, role in enumerate(REVIEW_ROLES))
        checkpoint = ReviewCheckpoint.start(checkpoint_id="keyed-checkpoint", kind="planning_freeze", revision=1,
            review_content_sha256=snapshot.review_content_sha256, candidate_author=self.grants[0].principal_id,
            assignments=assignments)
        current = target("planning_update", checkpoint.report_set_sha256)
        checkpoint_body = {"checkpoint": _checkpoint_mapping(checkpoint)}
        runtimes[0].context_planning_checkpoint({"target": current.to_claim(), "operation_id": "keyed-checkpoint",
            "receipt": receipt(0, current, "review_checkpoint_started", checkpoint_body, "keyed-checkpoint"),
            "checkpoint": checkpoint_body["checkpoint"]})
        ref = snapshot.records[0].reference()
        for i, assignment in enumerate(assignments):
            report = ReviewReport.create(assignment, revision=1, review_content_sha256=snapshot.review_content_sha256,
                rubric_complete=True, interpretation="Reviewed the pinned record.",
                evidence=(f"record:{ref.id}@{ref.revision}:{ref.content_sha256}",),
                rubric_results={name: True for name in _ROLE_CHECKS[assignment.role]},
                inspected_artifact_sha256s=(ref.content_sha256,))
            checkpoint = checkpoint.record(report)
            current = target("planning_update", checkpoint.report_set_sha256)
            report_body = {"checkpoint_id": checkpoint.checkpoint_id, "report": _report_mapping(report)}
            operation = f"keyed-report-{i}"
            signed = receipt(i + 1, current, "review_report_recorded", report_body, operation)
            runtimes[i + 1].context_planning_report({"target": current.to_claim(), "operation_id": operation,
                                                     "receipt": signed, "report": report_body["report"]})
        current = target("planning_freeze", checkpoint.report_set_sha256)
        result = runtimes[0].context_planning_freeze({"target": current.to_claim(), "operation_id": "keyed-freeze",
                                                      "source_inventory": [], "validator_version": "planning-v1"})
        self.assertEqual(8, result["revision"])
        self.assertTrue(runtimes[0]._context_planning_state(stream)["frozen"])
        return snapshot, catalog, runtimes, stream

    def test_five_separate_socket_credentials_review_and_freeze_public_plan(self):
        self._freeze_public_plan()


    def test_frozen_plan_captured_baseline_and_host_fenced_lexical_query(self):
        import hashlib
        import subprocess
        from pathlib import Path
        from test_bundle_baseline import TestCapturePolicy, TestProfileArtifactWriter
        from ub_execute.context_bundle.authority import AuthorityVerifier
        from ub_execute.context_bundle.baseline import capture_repository_baseline, read_repository_baseline
        from ub_execute.context_bundle.contracts import ArtifactReference, CheckCatalog
        from ub_execute.context_bundle.history import RuntimeHistory
        from ub_execute.context_bundle.index_sources import (IndexSourceBudget, RepositoryIndexSourceLoader, baseline_file_record)
        from ub_execute.context_bundle.host_index import _FencedRetriever, _ProfiledAuthorizer
        from ub_execute.context_bundle.local_authority import DelegationPolicyV1, profile_artifact_access_sha256
        from ub_execute.context_bundle.local_retrieval_authority import (LocalIndexBuildAuthority, LocalProfileAdmission,
            LocalRetrievalAuthorizer, LocalSourceReadPolicy, capability_scope, index_build_digest,
            index_dependency_digest, index_source_digest, retrieval_query_digest, source_view_digest)
        from ub_execute.context_bundle.retrieval import (AuthorizedIndexBuilder, HybridContextRetriever, IndexBuildRequestV1,
            IndexInputV1, RetrievalNamespaceV1, RetrievalProfileV1, SQLiteRetrievalIndex, fenced_generation_id)
        from ub_execute.context_bundle.storage import BundleStore, ProfileArtifactAccessRequestV1, ProfileArtifactBudgetV1
        from test_bundle_planning import _concept
        from ub_execute.context_bundle.planning import compile_planning_snapshot

        self.service.close()
        self.service = None
        repo = self.root / "approved-repo"
        repo.mkdir()
        for command in (("init", "-q"), ("config", "user.email", "fixture@example.invalid"),
                        ("config", "user.name", "Fixture")):
            subprocess.run(["git", "-C", str(repo), *command], check=True, capture_output=True)
        (repo / "source.txt").write_text("approved repository source content\n")
        subprocess.run(["git", "-C", str(repo), "add", "source.txt"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "fixture"], check=True, capture_output=True)
        state_dir = self.root / "shared-runtime"
        state_dir.mkdir(mode=0o700)
        store = BundleStore(state_dir / "context-bundles.sqlite3")
        fixture_writer = TestProfileArtifactWriter(store)
        placeholder_budget = ProfileArtifactBudgetV1("baseline-budget", "a" * 64, 2 * 1024 * 1024, "baseline-profile")
        baseline = capture_repository_baseline(repo, store, fixture_writer, placeholder_budget, TestCapturePolicy(),
            baseline_id="key-baseline", operation_id="capture", idempotency_key="capture")
        baseline_view = read_repository_baseline(store, fixture_writer, baseline.manifest, placeholder_budget,
                                                 operation_id="read-fixture")
        entry = baseline_view.entries["source.txt"]
        catalog = CheckCatalog(())
        snapshot = compile_planning_snapshot((_concept(),), (), revision=1, check_catalog=catalog)
        namespace = RetrievalNamespaceV1("project", "BUNDLE-KEYS", "run", baseline.baseline_sha256)
        item = IndexInputV1(namespace, baseline_file_record(baseline.baseline_sha256, entry).reference(),
            baseline.baseline_sha256, "historical", "captured_repository_baseline", "source.txt",
            "approved repository source content\n", ("source.txt",))
        profile = RetrievalProfileV1("local-lexical", "reserved-model", "a" * 64, "b" * 64, "c" * 64,
                                     "l2_unit_v1", 3, "doc: ", "code: ", "query: ", "d" * 64)
        index_request = IndexBuildRequestV1(namespace, (item.ref,))
        index_digest = index_build_digest(index_request, profile, lexical_only=True)
        generation = fenced_generation_id("full-index-build", index_digest)
        query_digest = retrieval_query_digest(namespace, generation, profile.sha256, ("exact", "fts5"), 100)
        view_digest = source_view_digest(namespace, baseline.record.reference(), "workflow:real-key-review", "runtime:full")
        source_digest = index_source_digest(item)
        refs = [baseline.manifest]
        refs.extend(ArtifactReference(**row) for row in baseline_view.manifest["shards"])
        refs.extend(ArtifactReference(**row.artifact) for row in baseline_view.entries.values() if row.artifact is not None)
        refs = list({ref.digest: ref for ref in refs}.values())
        artifact_digests = {}
        for ref in refs:
            access = ProfileArtifactAccessRequestV1("read", ref, placeholder_budget.budget_id,
                placeholder_budget.policy_sha256, placeholder_budget.byte_ceiling, placeholder_budget.profile_scope,
                "profile_artifact", "calculate")
            artifact_digests[profile_artifact_access_sha256(access)] = ref
        scopes = ["planning:update", "planning:freeze", "retrieval:profile:" + profile.sha256,
            "retrieval:index:" + index_digest, "retrieval:query:" + query_digest,
            capability_scope("view", view_digest), capability_scope("source", source_digest)]
        scopes += ["profile:artifact:" + digest for digest in artifact_digests]
        actions = ("planning_update", "planning_freeze", "retrieval_source_read", "retrieval_profile_admission",
                   "retrieval_index_build", "retrieval_query", "retrieval_query_read",
                   "profile_artifact_grant", "profile_artifact_read")
        self.policy = DelegationPolicyV1.approved(principal_uid=self.policy.principal_uid, issuer="full-host",
            delegation_id="full-delegation", delegation_version=1, allowed_actions=actions,
            allowed_scopes=tuple(scopes), expires_at=time.time() + 3600, bootstrap_signer=self.bootstrap)
        self.grants = [PrincipalKeyGrantV1.issue(public_key_path=key.public_key_path,
            principal_uid=self.policy.principal_uid, parent_policy_sha256=self.policy.policy_sha256,
            allowed_actions=self.policy.allowed_actions, allowed_scopes=self.policy.allowed_scopes,
            expires_at=self.policy.expires_at - 1, bootstrap_signer=self.bootstrap) for key in self.keys]
        self.pairs = [(grant, OpenSSLEd25519Key(public_key_path=key.public_key_path, openssl=self.openssl))
                      for grant, key in zip(self.grants, self.keys)]
        self.key_db = self.root / "full-authority.sqlite"
        self.service = self._key_service().start()
        self.providers = [UnixSocketPlanningFreezeProvider(self.socket_path, self.host,
            principal_grant=grant, principal_signer=key) for grant, key in zip(self.grants, self.keys)]
        snapshot, catalog, runtimes, stream = self._freeze_public_plan()
        provider = self.providers[0]
        def issue(action, scope, operation, **extra):
            target = {"action": action, "workflow_stream": "host:full", "policy_sha256": self.policy.policy_sha256,
                "scope": [scope], "expected_parent_revision": 0, "expected_state_head_sha256": None,
                "delegation_id": self.policy.delegation_id, "delegation_version": self.policy.delegation_version, **extra}
            return provider.issue_authority_receipt(target, operation_id=operation,
                operation_sha256=hashlib.sha256(operation.encode()).hexdigest())
        artifact_receipts = {digest: issue("profile_artifact_grant", "profile:artifact:" + digest,
            "artifact-grant-" + str(i), artifact_access_sha256=digest) for i, digest in enumerate(artifact_digests)}
        provider.profile_artifact_receipts = artifact_receipts
        verifier = runtimes[0]._context_planning_store()
        store = verifier._store
        history = RuntimeHistory(store, "runtime:full")
        history.initialize(expected_revision=0, idempotency_key="runtime-init", baseline_sha256=baseline.baseline_sha256,
            approved_bundle_sha256=snapshot.review_content_sha256, starting_tree_sha256=baseline.tree_sha256,
            payload={"project_id": namespace.project_id, "run_id": namespace.run_id})
        view = issue("retrieval_source_read", capability_scope("view", view_digest), "view-grant",
                     source_scope_sha256=view_digest, source_scope_kind="view")
        source = issue("retrieval_source_read", capability_scope("source", source_digest), "source-grant",
                       source_scope_sha256=source_digest, source_scope_kind="source")
        admitted = issue("retrieval_profile_admission", "retrieval:profile:" + profile.sha256, "profile-grant",
                         profile_sha256=profile.sha256)
        freeze = next(row for row in store.bounded_authority_transitions(stream, max_rows=20, max_bytes=8 * 1024 * 1024)
                      if row["target"]["action"] == "planning_freeze")["receipt"]
        policy = LocalSourceReadPolicy(provider, {capability_scope("view", view_digest): view,
            capability_scope("source", source_digest): source}, approval_receipts=(freeze, admitted))
        loader = RepositoryIndexSourceLoader(namespace=namespace, store=store, baseline=baseline, artifact_reader=verifier,
            artifact_budget=ProfileArtifactBudgetV1(placeholder_budget.budget_id, self.policy.policy_sha256,
                placeholder_budget.byte_ceiling, placeholder_budget.profile_scope), planning_verifier=verifier,
            planning_stream=stream, planning_validation_inputs={"check_catalog": catalog}, runtime_history=history,
            source_budget=IndexSourceBudget(), source_policy=policy)
        dependencies_sha = index_dependency_digest(policy.dependency_receipts())
        build_receipt = issue("retrieval_index_build", "retrieval:index:" + index_digest, "full-index-build",
                              index_request_sha256=index_digest, dependency_receipts_sha256=dependencies_sha)
        index = SQLiteRetrievalIndex(state_dir / "context-retrieval.sqlite3")
        lock_dir = self.root / "index-locks"
        lock_dir.mkdir(mode=0o700)
        authority = LocalIndexBuildAuthority(provider, index, policy, build_receipt, lock_dir, lexical_only=True)
        admission = LocalProfileAdmission(provider, admitted)
        runtimes[0].context_index_builder = AuthorizedIndexBuilder(profile=profile, embedder=None, admission=admission,
            input_authority=loader, writer=index, source_loader=loader, build_authorizer=authority, lexical_only=True)
        built = runtimes[0].context_index_build({"namespace": namespace.__dict__, "source_refs": [item.ref.to_mapping()],
                                                 "expected_active_generation": None})
        self.assertEqual(generation, built["generation_id"])
        query_receipt = issue("retrieval_query", "retrieval:query:" + query_digest, "query-grant", query_policy_sha256=query_digest)
        authorizer = LocalRetrievalAuthorizer(provider, query_receipt, namespace=namespace, generation_id=generation,
                                             profile=profile, modes=("exact", "fts5"), max_candidates=100)
        inner = HybridContextRetriever(profile=profile, authorizer=_ProfiledAuthorizer(authorizer, admission, profile),
                                      index=index, embedder=None, admission=admission, source_is_current=loader.source_is_current)
        runtimes[0].context_retriever = _FencedRetriever(inner, authorizer, policy, provider)
        result = runtimes[0].context_retrieve({"namespace": namespace.__dict__, "generation_id": generation,
                                              "query": "approved repository", "query_kind": "document"})
        self.assertEqual("lexical_only", result["retrieval_mode"])
        self.assertEqual([item.ref.id], [row["record_id"] for row in result["hits"]])


if __name__ == "__main__":
    unittest.main()
