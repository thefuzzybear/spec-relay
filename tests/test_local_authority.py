import os
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import sqlite3
import time
import sys
import unittest
import select
from dataclasses import asdict
from contextlib import closing
from unittest.mock import patch

import test_bundle_core as _context_test_bootstrap  # noqa: F401

from ub_execute.context_bundle.authority import (
    AuthorityVerifier, PlanningFreezeApprovalRequest, PlanningFreezeOutcome,
)
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import RecordRef, context_identity_sha256
from ub_execute.context_bundle.storage import BundleStore
from ub_execute.context_bundle.local_authority import (
    DelegationPolicyV1, OpenSSLEd25519Key, UnixAuthorityService,
    UnixSocketPlanningFreezeProvider,
)
from ub_execute.context_bundle.host_event_admission import LocalAuthorityHostEventRequestAdmission


class LocalAuthoritySocketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl = shutil.which("openssl")
        if cls.openssl is None:
            raise unittest.SkipTest("OpenSSL is required for Ed25519 socket fixtures.")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ua-", dir="/private/tmp")
        self.root = Path(self.temp.name)
        self.bootstrap = self._key("bootstrap")
        self.host = self._key("host")
        actions = ("authority_delegation_revoke", "authority_receipt_revoke",
                   "planning_freeze", "planning_update", "source_approval", "task_review",
                   "context_frozen_bundle_publish", "context_run_create", "context_page_read", "context_source_read",
                   "context_observed_read_admit", "host_event_request.admit",
                   "host_event_request.acquire", "receipt.issue", "receipt.verify",
                   "operation.check", "operation.release", "receipt.revoke")
        scopes = ("authority:revoke", "feature:example", "planning:freeze", "planning:update", "source:approve",
                  "context:page:" + "f" * 64, "context:source:" + "e" * 64,
                  "host-event-ipc:context_event.commit", "host-event-ipc:context_history.binding",
                  "host-event-ipc:context_history.read")
        self.policy = DelegationPolicyV1.approved(
            principal_uid=os.geteuid(), issuer="test-host-authority",
            delegation_id="fixture-delegation", delegation_version=3,
            allowed_actions=actions, allowed_scopes=scopes,
            expires_at=time.time() + 3600, bootstrap_signer=self.bootstrap,
        )
        self.socket_path = self.root / "authority.sock"
        self.database_path = self.root / "authority.sqlite"
        self.service = self._service().start()
        self.provider = UnixSocketPlanningFreezeProvider(self.socket_path, self.host)

    def tearDown(self):
        if getattr(self, "service", None) is not None:
            self.service.close()
        self.temp.cleanup()

    def _key(self, name):
        private = self.root / (name + ".private.pem")
        public = self.root / (name + ".public.pem")
        subprocess.run(
            [self.openssl, "genpkey", "-algorithm", "ED25519", "-out", str(private)],
            check=True, capture_output=True,
        )
        os.chmod(private, 0o600)
        subprocess.run(
            [self.openssl, "pkey", "-in", str(private), "-pubout", "-out", str(public)],
            check=True, capture_output=True,
        )
        return OpenSSLEd25519Key(public_key_path=public, private_key_path=private,
                                 openssl=self.openssl)

    def _service(self, **kwargs):
        return UnixAuthorityService(
            self.socket_path, self.database_path, signer=self.host,
            bootstrap_verifier=self.bootstrap, bootstrap_policy=self.policy,
            **kwargs,
        )

    def test_host_composes_planning_source_authority_without_retrieval(self):
        from ub_execute.context_bundle.authority import AuthorityTarget, authority_operation_sha256
        from ub_execute.context_bundle.contracts import CheckCatalog, validate_graph_bundle
        from ub_execute.context_bundle.host_config import compose_host_runtime
        from ub_execute.context_bundle.identity import (CanonicalRecord, ClassificationContext, RawSourceIdentity,
            classification_target_sha256_for, graph_binding_sha256, target_snapshot_sha256)
        from ub_execute.runtime import Runtime

        state_root = self.root / "planning-runtime"
        runtime = Runtime(state_root, context_authority_provider=self.provider)
        verifier = runtime._context_planning_store()
        raw = b"Reviewed source for local planning."
        raw_sha = verifier._store.put_artifact(raw, "text/plain")
        source = CanonicalRecord("SRC-LOCAL-PLAN", 1, "source", 1, {
            "raw_artifact_ref": {"digest": raw_sha, "media_type": "text/plain", "byte_length": len(raw)},
            "authority": {"decision_status": "draft"}, "locator": "spec.md",
        })
        review = CanonicalRecord("REV-LOCAL-PLAN", 1, "review", 1, {"title": "Independent review"})
        catalog = CheckCatalog(())
        context = ClassificationContext((RawSourceIdentity(source.reference(), raw_sha, "text/plain", len(raw)),),
            target_snapshot_sha256({}), catalog.content_sha256, {}, 0, None)
        graph = graph_binding_sha256((source,), ())
        classification = classification_target_sha256_for(source.reference(), (), graph,
            self.policy.policy_sha256, None, context)
        target = AuthorityTarget("source_approval", "workflow:local-plan-source", source.reference(), (),
            review.reference(), classification, graph, None, "d" * 64, self.policy.policy_sha256,
            ("source:approve",), 0, None, self.policy.delegation_id, self.policy.delegation_version, context)
        payload = {"source_ref": source.reference().to_mapping(), "raw_source_sha256": raw_sha,
            "classification_target_sha256": classification, "policy_sha256": self.policy.policy_sha256,
            "scope": "source:approve", "independent_review_ref": review.reference().to_mapping()}
        operation_id = "local-plan-source"
        operation_sha = authority_operation_sha256(target, "source_approved", payload)
        receipt = self.provider.issue_authority_receipt(target.to_claim(), operation_id=operation_id,
                                                         operation_sha256=operation_sha)
        verifier.commit_transition(receipt, target, idempotency_key=operation_id,
                                   event_type="source_approved", payload=payload)
        openssl = Path(self.openssl).resolve()
        config = {"version": 1, "socket_path": str(self.socket_path),
            "host_public_key_path": str(self.host.public_key_path),
            "host_public_key_sha256": hashlib.sha256(self.host.public_key_path.read_bytes()).hexdigest(),
            "openssl_path": str(openssl), "openssl_sha256": hashlib.sha256(openssl.read_bytes()).hexdigest(),
            "check_catalog": [], "check_catalog_sha256": catalog.content_sha256,
            "planning_authority": {"policy_sha256": self.policy.policy_sha256,
                                   "classification_contexts": {source.id: context.to_mapping()}},
            "source_artifact_budget": {"budget_id": "local-source", "policy_sha256": self.policy.policy_sha256,
                                       "byte_ceiling": 65536, "profile_scope": "context-profile"}}
        config_path = self.root / "planning-host.json"
        config_path.write_text(json.dumps(config))
        config_path.chmod(0o600)
        composed = compose_host_runtime(state_root, False, config_path=config_path,
            config_sha256=hashlib.sha256(config_path.read_bytes()).hexdigest())
        self.assertIsNone(composed.context_retriever)
        self.assertEqual(composed.context_source_artifact_budget.byte_ceiling, 65536)
        validation = validate_graph_bundle((source,), (), mode="canonical", target_inputs={},
                                           **composed._context_planning_inputs())
        self.assertTrue(validation.authority_resolved, validation.findings)

    def test_configured_delivery_witness_checks_exact_host_record(self):
        import base64
        from types import SimpleNamespace
        from ub_execute.context_bundle.delivery_witness import _DOMAIN, delivery_public_key_sha256
        from ub_execute.context_bundle.host_config import _compose_delivery_witness
        from ub_execute.context_bundle.identity import canonical_json

        openssl = Path(self.openssl).resolve()
        config = {"public_key_path": str(self.host.public_key_path),
                  "public_key_sha256": hashlib.sha256(self.host.public_key_path.read_bytes()).hexdigest(),
                  "max_age_seconds": 120}
        caller = SimpleNamespace(key_sha256=delivery_public_key_sha256(self.bootstrap.public_key_path.read_bytes()))
        witness_verifier = _compose_delivery_witness(config, str(openssl),
            hashlib.sha256(openssl.read_bytes()).hexdigest(), caller)
        identity = {"run_id": "run-1", "stream": "stream-1", "task_id": "task-1",
                    "revision_sha256": "a" * 64, "packet_sha256": "b" * 64,
                    "page_bytes": 1024, "page_index": 0, "page_sha256": "c" * 64,
                    "principal_id": "agent-1", "issuer": "host-1"}
        now = time.time()
        claims = {"version": 1, "witness_id": "observation-1", "identity": identity,
                  "issued_at": now - 1, "expires_at": now + 60}
        witness = {**claims, "signature": base64.b64encode(self.host.sign(_DOMAIN + canonical_json(claims))).decode()}
        principal = witness_verifier.verify_delivery(witness, identity)
        self.assertEqual((principal.principal_id, principal.issuer), ("agent-1", "host-1"))
        with self.assertRaises(AuthorityError):
            witness_verifier.verify_delivery(witness, {**identity, "page_sha256": "d" * 64})
        with self.assertRaises(AuthorityError):
            witness_verifier.verify_delivery({**witness, "signature": base64.b64encode(b"x" * 64).decode()}, identity)
        expired = {**claims, "issued_at": now - 90, "expires_at": now - 1}
        expired["signature"] = base64.b64encode(self.host.sign(_DOMAIN + canonical_json(expired))).decode()
        with self.assertRaises(AuthorityError):
            witness_verifier.verify_delivery(expired, identity)
        historical = witness_verifier.verify_historical_delivery(expired, identity)
        self.assertEqual((historical.principal_id, historical.issuer), ("agent-1", "host-1"))
        with self.assertRaises(AuthorityError):
            witness_verifier.verify_historical_delivery(expired, {**identity, "page_index": 1})
        with self.assertRaises(AuthorityError):
            witness_verifier.verify_historical_delivery({**expired, "signature": witness["signature"]}, identity)
        same_key = SimpleNamespace(key_sha256=delivery_public_key_sha256(self.host.public_key_path.read_bytes()))
        with self.assertRaises(AuthorityError):
            _compose_delivery_witness(config, str(openssl), hashlib.sha256(openssl.read_bytes()).hexdigest(), same_key)
        with self.assertRaises(AuthorityError):
            _compose_delivery_witness(config, str(openssl), hashlib.sha256(openssl.read_bytes()).hexdigest(), None)

    def _target(self, action="source_approval", scope=("source:approve",)):
        return {
            "action": action,
            "workflow_stream": "workflow:socket-fixture",
            "target_record_ref": RecordRef("TARGET-SOCKET", 1, "source", 1, "a" * 64).to_mapping(),
            "source_record_refs": [],
            "independent_intent_review_ref": RecordRef("REVIEW-SOCKET", 1, "review", 1, "b" * 64).to_mapping(),
            "classification_target_sha256": "c" * 64,
            "graph_binding_sha256": "d" * 64,
            "prior_manifest_sha256": None,
            "report_set_sha256": "e" * 64,
            "policy_sha256": self.policy.policy_sha256,
            "scope": list(scope),
            "expected_parent_revision": 0,
            "expected_state_head_sha256": None,
            "delegation_id": self.policy.delegation_id,
            "delegation_version": self.policy.delegation_version,
        }

    def test_explicit_service_cli_prepares_starts_and_restarts(self):
        self.service.close()
        self.service = None
        executable = Path(self.openssl).resolve(strict=True)
        digest = lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
        config = {"version": 1, "socket_path": str(self.socket_path),
            "database_path": str(self.database_path), "openssl_path": str(executable),
            "openssl_sha256": digest(executable), "host_public_key_path": str(self.host.public_key_path),
            "host_public_key_sha256": digest(self.host.public_key_path),
            "host_private_key_path": str(self.host.private_key_path),
            "bootstrap_public_key_path": str(self.bootstrap.public_key_path),
            "bootstrap_public_key_sha256": digest(self.bootstrap.public_key_path),
            "policy": asdict(self.policy), "identity_mode": "uid", "principal_grants": []}
        path = self.root / "authority-config.json"
        path.write_text(json.dumps(config))
        path.chmod(0o600)
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join((str(Path(__file__).resolve().parents[1] / "src"), env["UB_P0_CONTEXT_DEPS"]))
        base = [sys.executable, "-m", "ub_execute.cli"]
        options = ["--config", str(path), "--config-sha256", digest(path)]
        prepared = subprocess.run(base + ["authority-prepare"] + options, env=env,
            text=True, capture_output=True, timeout=15, check=True)
        self.assertEqual("prepared", json.loads(prepared.stdout)["status"])
        rejected = subprocess.run(base + ["authority-prepare"] + options[:-1] + ["0" * 64],
            env=env, text=True, capture_output=True, timeout=15)
        self.assertNotEqual(0, rejected.returncode)
        for number in range(2):
            process = subprocess.Popen(base + ["authority-serve"] + options, env=env,
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                self.assertTrue(select.select([process.stdout], [], [], 15)[0], "Authority startup timed out")
                self.assertEqual("listening", json.loads(process.stdout.readline())["status"])
                provider = UnixSocketPlanningFreezeProvider(self.socket_path, self.host)
                receipt = provider.issue_authority_receipt(self._target(), operation_id=f"cli-{number}",
                    operation_sha256="f" * 64)
                self.assertTrue(receipt)
            finally:
                process.terminate()
                process.communicate(timeout=15)
            self.assertEqual(0, process.returncode)

    def test_public_revision_commits_with_host_signed_operation(self):
        from ub_execute.context_bundle.authority import AuthorityTarget, authority_operation_sha256
        from ub_execute.context_bundle.contracts import CheckCatalog, target_snapshot_sha256
        from ub_execute.context_bundle.identity import ClassificationContext, classification_target_sha256_for
        from ub_execute.context_bundle.planning import compile_planning_snapshot, _planning_event_payload, _planning_typed_event
        from ub_execute.runtime import Runtime
        from test_bundle_planning import _concept

        catalog = CheckCatalog(())
        snapshot = compile_planning_snapshot((_concept(),), (), revision=1, check_catalog=catalog)
        ref = RecordRef("BUNDLE-PUBLIC", 1, "bundle", 1, snapshot.review_content_sha256)
        context = ClassificationContext((), target_snapshot_sha256({}), catalog.content_sha256, {}, 0, None)
        prior = snapshot.foundation.generic_validation.obligations.digest
        graph = snapshot.foundation.strict_graph_sha256
        target = AuthorityTarget(
            action="planning_update", workflow_stream="workflow:public", target_record_ref=ref,
            source_record_refs=(), independent_intent_review_ref=RecordRef("REVIEW-PUBLIC", 1, "review", 1, "b" * 64),
            classification_target_sha256=classification_target_sha256_for(
                ref, (), graph, self.policy.policy_sha256, prior, context),
            graph_binding_sha256=graph, prior_manifest_sha256=prior, report_set_sha256="e" * 64,
            policy_sha256=self.policy.policy_sha256, scope=("planning:update",), expected_parent_revision=0,
            expected_state_head_sha256=None, delegation_id=self.policy.delegation_id,
            delegation_version=self.policy.delegation_version, classification_context=context,
        )
        body = _planning_event_payload(snapshot)
        payload = _planning_typed_event("planning_revision", snapshot, body)
        digest = authority_operation_sha256(target, "planning_revision", payload, ())
        receipt = self.provider.issue_authority_receipt(target.to_claim(), operation_id="public-plan", operation_sha256=digest)
        executable = Path(self.openssl).resolve(strict=True)
        public_key = self.host.public_key_path
        config = {"version": 1, "socket_path": str(self.socket_path),
                  "host_public_key_path": str(public_key),
                  "host_public_key_sha256": hashlib.sha256(public_key.read_bytes()).hexdigest(),
                  "openssl_path": str(executable),
                  "openssl_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
                  "check_catalog": [], "check_catalog_sha256": catalog.content_sha256}
        fixture_db = self.root / "walkthrough.sqlite"
        sqlite3.connect(fixture_db).close()
        config["walkthrough"] = {"artifact_directory": str(self.root / "evidence"),
            "fixture_directory": str(self.root), "database_path": str(fixture_db),
            "base_url": "http://127.0.0.1:19001", "timeout": 3, "browser": None}
        config_path = self.root / "host-config.json"
        config_path.write_text(json.dumps(config))
        config_path.chmod(0o600)
        config_sha = hashlib.sha256(config_path.read_bytes()).hexdigest()
        rpc = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
               {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                   "name": "context_planning_revision", "arguments": {"request": {
                       "target": target.to_claim(), "operation_id": "public-plan",
                       "receipt": receipt, "snapshot": body}}}}]
        command = [sys.executable, "-m", "ub_execute.cli", "--state", str(self.root / "runtime"),
                   "--context-host-config", str(config_path), "--context-host-config-sha256", config_sha, "serve"]
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join((str(Path(__file__).resolve().parents[1] / "src"), env["UB_P0_CONTEXT_DEPS"]))
        for replay in (False, True):
            process = subprocess.run(command, input="\n".join(map(json.dumps, rpc)) + "\n", text=True,
                                     capture_output=True, env=env, timeout=30, check=True)
            reply = json.loads(process.stdout.splitlines()[-1])["result"]
            self.assertFalse(reply["isError"], reply)
            self.assertEqual(replay, reply["structuredContent"]["replayed"])
        rejected = subprocess.run(command[:-2] + ["0" * 64, "serve"], input="", text=True,
                                  capture_output=True, env=env, timeout=10)
        self.assertNotEqual(0, rejected.returncode)
        runtime = Runtime(self.root / "runtime", context_authority_provider=self.provider,
                          context_planning_validation_inputs={"check_catalog": catalog})
        result = runtime.context_planning_revision({"target": target.to_claim(), "operation_id": "public-plan",
                                                     "receipt": receipt, "snapshot": body})
        self.assertEqual(1, result["revision"])
        self.assertTrue(result["replayed"])
        self.assertEqual(snapshot.review_content_sha256, runtime._context_planning_state(target.workflow_stream)["review_content_sha256"])
        self.assertEqual("committed", self.provider.recover_operation_lease("public-plan")["status"])
        retry = runtime.context_planning_revision({"target": target.to_claim(), "operation_id": "public-plan",
                                                    "receipt": receipt, "snapshot": body})
        self.assertTrue(retry["replayed"])
        with self.assertRaisesRegex(Exception, "exact typed fields"):
            runtime.context_planning_revision({"target": target.to_claim(), "operation_id": "public-plan",
                "receipt": receipt, "snapshot": {**body, "unexpected": True}})

        from dataclasses import replace
        from ub_execute.context_bundle.planning import _checkpoint_mapping, _report_mapping
        from ub_execute.context_bundle.reviews import REVIEW_ROLES, ReviewAssignment, ReviewCheckpoint, ReviewReport
        state = runtime._context_planning_state(target.workflow_stream)
        assignments = tuple(ReviewAssignment(role, f"reviewer-{i}", f"assignment-{i}")
                            for i, role in enumerate(REVIEW_ROLES))
        checkpoint = ReviewCheckpoint.start(checkpoint_id="cp", kind="planning_freeze", revision=1,
            review_content_sha256=snapshot.review_content_sha256,
            candidate_author=f"local-uid:{os.geteuid()}", assignments=assignments)
        context2 = replace(context, preparatory_parent_revision=state["event_revision"],
                           preparatory_state_head_sha256=state["event_head_sha256"])
        target2 = replace(target, expected_parent_revision=state["event_revision"],
                          expected_state_head_sha256=state["event_head_sha256"],
                          classification_context=context2,
                          classification_target_sha256=classification_target_sha256_for(
                              ref, (), graph, self.policy.policy_sha256, prior, context2),
                          report_set_sha256=checkpoint.report_set_sha256)
        cp_payload = _planning_typed_event("review_checkpoint_started", snapshot,
                                           {"checkpoint": _checkpoint_mapping(checkpoint)})
        cp_sha = authority_operation_sha256(target2, "review_checkpoint_started", cp_payload, ())
        cp_receipt = self.provider.issue_authority_receipt(target2.to_claim(), operation_id="public-checkpoint",
                                                           operation_sha256=cp_sha)
        cp_request = {"target": target2.to_claim(), "operation_id": "public-checkpoint",
                      "receipt": cp_receipt, "checkpoint": _checkpoint_mapping(checkpoint)}
        self.assertEqual(2, runtime.context_planning_checkpoint(cp_request)["revision"])
        self.assertTrue(runtime.context_planning_checkpoint(cp_request)["replayed"])

        report = ReviewReport.create(assignments[0], revision=1,
            review_content_sha256=snapshot.review_content_sha256, rubric_complete=False,
            interpretation="Partial review.")
        state = runtime._context_planning_state(target.workflow_stream)
        context3 = replace(context, preparatory_parent_revision=state["event_revision"],
                           preparatory_state_head_sha256=state["event_head_sha256"])
        target3 = replace(target, expected_parent_revision=state["event_revision"],
                          expected_state_head_sha256=state["event_head_sha256"],
                          classification_context=context3,
                          classification_target_sha256=classification_target_sha256_for(
                              ref, (), graph, self.policy.policy_sha256, prior, context3),
                          report_set_sha256=checkpoint.record(report).report_set_sha256)
        report_payload = _planning_typed_event("review_report_recorded", snapshot,
                            {"checkpoint_id": "cp", "report": _report_mapping(report)})
        report_sha = authority_operation_sha256(target3, "review_report_recorded", report_payload, ())
        report_receipt = self.provider.issue_authority_receipt(target3.to_claim(), operation_id="public-report",
                                                               operation_sha256=report_sha)
        with self.assertRaisesRegex(Exception, "admitted reviewer"):
            runtime.context_planning_report({"target": target3.to_claim(), "operation_id": "public-report",
                "receipt": report_receipt, "report": _report_mapping(report)})
        self.assertEqual(2, runtime._context_planning_state(target.workflow_stream)["event_revision"])
        lease = self.provider.acquire_operation_lease(report_receipt,
            {**target3.to_claim(), "operation_sha256": report_sha}, operation_id="public-report")
        recovered = runtime.context_planning_recover({"target": target3.to_claim(),
            "operation_id": "public-report", "receipt": report_receipt,
            "event_type": "review_report_recorded", "payload": report_payload})
        self.assertEqual({"status": "aborted", "event_sha256": None}, recovered)
        self.assertFalse(self.provider.check_operation_lease(lease))

    def test_recover_precommit_operation_releases_only_exact_lease(self):
        from dataclasses import replace
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.identity import classification_target_sha256_for

        target = AtomicAuthorityTransitionTests()._target("task_review")
        classification = classification_target_sha256_for(
            target.target_record_ref, target.source_record_refs, target.graph_binding_sha256,
            self.policy.policy_sha256, target.prior_manifest_sha256, target.classification_context)
        target = replace(target, policy_sha256=self.policy.policy_sha256,
                         delegation_id=self.policy.delegation_id, delegation_version=self.policy.delegation_version,
                         classification_target_sha256=classification)
        verifier = AuthorityVerifier(self.provider, BundleStore(self.root / "recovery-bundles.sqlite"))
        payload = {"ok": True}
        op = "precommit-recovery"
        sha = authority_operation_sha256(target, "reviewed", payload, ())
        receipt = self.provider.issue_authority_receipt(target.to_claim(), operation_id=op, operation_sha256=sha)
        lease = self.provider.acquire_operation_lease(receipt, {**target.to_claim(), "operation_sha256": sha}, operation_id=op)
        with self.assertRaises(AuthorityError):
            verifier.recover_operation_transition(receipt, target, idempotency_key=op,
                                                   event_type="reviewed", payload={"ok": False})
        self.assertTrue(self.provider.check_operation_lease(lease))
        from unittest.mock import patch
        with patch("ub_execute.context_bundle.local_authority.time.time", return_value=10**12):
            self.assertEqual({"status": "aborted", "event_sha256": None},
                verifier.recover_operation_transition(receipt, target, idempotency_key=op,
                                                      event_type="reviewed", payload=payload))
        self.assertFalse(self.provider.check_operation_lease(lease))
        self.assertEqual([], verifier._store.events(target.workflow_stream))
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-recovered")

    def test_generic_transition_recovers_after_commit_before_release(self):
        from dataclasses import replace
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.identity import classification_target_sha256_for

        target = AtomicAuthorityTransitionTests()._target("task_review")
        classification = classification_target_sha256_for(
            target.target_record_ref, target.source_record_refs, target.graph_binding_sha256,
            self.policy.policy_sha256, target.prior_manifest_sha256, target.classification_context,
        )
        target = replace(target, policy_sha256=self.policy.policy_sha256,
                         delegation_id=self.policy.delegation_id,
                         delegation_version=self.policy.delegation_version,
                         classification_target_sha256=classification)
        verifier = AuthorityVerifier(self.provider, BundleStore(self.root / "bundles.sqlite"))
        payload = {"ok": True}
        operation = "generic-commit"
        digest = authority_operation_sha256(target, "reviewed", payload, ())
        receipt = self.provider.issue_authority_receipt(target.to_claim(), operation_id=operation,
                                                         operation_sha256=digest)
        release = self.provider.release_operation_lease
        def interrupted_release(*args, **kwargs):
            raise RuntimeError("simulated crash before release")
        self.provider.release_operation_lease = interrupted_release
        with self.assertRaisesRegex(RuntimeError, "simulated crash") as interrupted:
            verifier.commit_transition(receipt, target, idempotency_key=operation,
                                       event_type="reviewed", payload=payload)
        self.assertIsNone(interrupted.exception.__context__, str(interrupted.exception.__context__))
        self.assertEqual("held", self.provider.recover_operation_lease(operation)["status"])
        self.provider.release_operation_lease = release
        retry = verifier.commit_transition(receipt, target, idempotency_key=operation,
                                            event_type="reviewed", payload=payload)
        self.assertTrue(retry.replayed)
        self.assertEqual("committed", self.provider.recover_operation_lease(operation)["status"])
        self.assertEqual(1, len(verifier._store.events(target.workflow_stream)))

    def test_generic_operation_lease_fences_revocation_until_release(self):
        target = self._target()
        operation_id = "generic-lease"
        operation_sha = "d" * 64
        receipt = self.provider.issue_authority_receipt(target, operation_id=operation_id,
                                                         operation_sha256=operation_sha)
        expected = {**target, "operation_sha256": operation_sha}
        lease = self.provider.acquire_operation_lease(receipt, expected, operation_id=operation_id)
        self.assertTrue(self.provider.check_operation_lease(lease))
        self.assertEqual("held", self.provider.recover_operation_lease(operation_id)["status"])
        with self.assertRaisesRegex(AuthorityError, "held whole-operation lease"):
            self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-held")
        self.provider.release_operation_lease(lease, status="aborted", event_sha256=None)
        self.assertFalse(self.provider.check_operation_lease(lease))
        self.assertEqual("aborted", self.provider.recover_operation_lease(operation_id)["status"])
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-after")

    def test_host_event_ipc_lease_binds_uid_receipt_request_and_blocks_revocation(self):
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.identity import canonical_json, sha256_bytes
        from ub_execute.context_bundle.principal import PrincipalKeyGrantV1

        principal_signer = self._key("host-event-principal")
        principal_verifier = OpenSSLEd25519Key(
            public_key_path=principal_signer.public_key_path, openssl=self.openssl,
        )
        grant_actions = (
            "authority_receipt_revoke", "context_run_create",
            "host_event_request.admit", "host_event_request.acquire",
            "operation.check", "operation.release", "receipt.issue", "receipt.revoke",
            "receipt.verify",
        )
        grant_scopes = ("authority:revoke", "feature:example",
                        "host-event-ipc:context_event.commit")
        grant = PrincipalKeyGrantV1.issue(
            public_key_path=principal_signer.public_key_path, principal_uid=os.geteuid(),
            parent_policy_sha256=self.policy.policy_sha256, allowed_actions=grant_actions,
            allowed_scopes=grant_scopes, expires_at=self.policy.expires_at - 1,
            bootstrap_signer=self.bootstrap,
        )
        key_socket = self.root / "key-authority.sock"
        key_database = self.root / "key-authority.sqlite"
        key_service = UnixAuthorityService(
            key_socket, key_database, signer=self.host, bootstrap_verifier=self.bootstrap,
            bootstrap_policy=self.policy, principal_grants=((grant, principal_verifier),),
        ).start()
        self.addCleanup(key_service.close)
        provider = UnixSocketPlanningFreezeProvider(
            key_socket, self.host, principal_grant=grant, principal_signer=principal_signer,
        )

        from dataclasses import replace
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        from ub_execute.context_bundle.identity import classification_target_sha256_for
        base = AtomicAuthorityTransitionTests()._target("planning_freeze")
        target = replace(
            base, action="context_run_create", workflow_stream="context-run:run-lease",
            policy_sha256=self.policy.policy_sha256, delegation_id=self.policy.delegation_id,
            delegation_version=self.policy.delegation_version,
            classification_target_sha256=classification_target_sha256_for(
                base.target_record_ref, base.source_record_refs, base.graph_binding_sha256,
                self.policy.policy_sha256, base.prior_manifest_sha256, base.classification_context,
            ),
        )
        payload = {"run_id": "run-lease", "schema": "context-run-initialized-v1"}
        operation_id = "host-event-request-receipt"
        operation_sha = authority_operation_sha256(target, "runtime_initialized", payload)
        target_claim = target.to_claim()
        receipt = provider.issue_authority_receipt(
            target_claim, operation_id=operation_id, operation_sha256=operation_sha,
        )
        request_payload = {"receipt": receipt, "target": target_claim,
                           "operation_id": operation_id, "event_type": "runtime_initialized",
                           "payload": payload, "operation_receipts": []}
        payload_sha = sha256_bytes(canonical_json(request_payload))
        uid = os.geteuid()
        admission = LocalAuthorityHostEventRequestAdmission(
            {uid: provider}, {uid: grant.principal_id},
        )
        request_id = "a" * 64

        with admission(peer_uid=uid, request_id=request_id, nonce="b" * 32,
                       operation="context_event.commit", payload_sha256=payload_sha,
                       payload=request_payload) as lease:
            self.assertTrue(lease.current())
            self.assertEqual(grant.principal_id, lease.bindings["authority_principal_id"])
            with self.assertRaisesRegex(AuthorityError, "earlier .* disclosure is still held"):
                with admission(peer_uid=uid, request_id=request_id, nonce="b" * 32,
                               operation="context_event.commit", payload_sha256=payload_sha,
                               payload=request_payload):
                    self.fail("A concurrent request must not reuse the held disclosure token.")
            with self.assertRaisesRegex(AuthorityError, "held whole-operation lease"):
                provider.revoke_receipt(receipt["receipt_id"], operation_id="blocked-ipc-revoke")
            with patch("ub_execute.context_bundle.local_authority.time.time",
                       return_value=lease.token["expires_at"] + 1000):
                self.assertTrue(lease.current())
                with self.assertRaisesRegex(AuthorityError, "held whole-operation lease"):
                    provider.revoke_receipt(receipt["receipt_id"], operation_id="blocked-ipc-expired-revoke")

        self.assertFalse(lease.current())
        second_payload = dict(request_payload, operation_receipts=[{"action": "source_approval"}])
        with self.assertRaisesRegex(AuthorityError, "another exact request"):
            admission(peer_uid=uid, request_id=request_id, nonce="b" * 32,
                      operation="context_event.commit",
                      payload_sha256=sha256_bytes(canonical_json(second_payload)),
                      payload=second_payload).__enter__()

        with admission(peer_uid=uid, request_id=request_id, nonce="b" * 32,
                       operation="context_event.commit", payload_sha256=payload_sha,
                       payload=request_payload) as retry:
            self.assertEqual(1, retry.token["generation"])
            self.assertTrue(retry.current())
        with patch("ub_execute.context_bundle.local_authority._HOST_EVENT_REQUEST_GENERATION_LIMIT", 2):
            with self.assertRaisesRegex(AuthorityError, "retry limit"):
                with admission(peer_uid=uid, request_id=request_id, nonce="b" * 32,
                               operation="context_event.commit", payload_sha256=payload_sha,
                               payload=request_payload):
                    self.fail("The host must bound token generations")
        provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-after-ipc")

    def test_host_event_request_rpc_rejects_uid_only_credential(self):
        from dataclasses import replace
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.identity import classification_target_sha256_for
        from test_bundle_core_authority import AtomicAuthorityTransitionTests

        base = AtomicAuthorityTransitionTests()._target("planning_freeze")
        target = replace(
            base, action="context_run_create", workflow_stream="context-run:run-uid-only",
            policy_sha256=self.policy.policy_sha256, delegation_id=self.policy.delegation_id,
            delegation_version=self.policy.delegation_version,
            classification_target_sha256=classification_target_sha256_for(
                base.target_record_ref, base.source_record_refs, base.graph_binding_sha256,
                self.policy.policy_sha256, base.prior_manifest_sha256, base.classification_context,
            ),
        )
        target_claim = target.to_claim()
        payload = {"run_id": "run-uid-only", "schema": "context-run-initialized-v1"}
        operation_id = "uid-only-event-request"
        receipt = self.provider.issue_authority_receipt(
            target_claim, operation_id=operation_id,
            operation_sha256=authority_operation_sha256(target, "runtime_initialized", payload),
        )
        with self.assertRaisesRegex(AuthorityError, "exact bounded request"):
            self.provider.acquire_host_event_request(
                peer_uid=os.geteuid(), principal_id=self.provider.verify_receipt(receipt).principal_id,
                request_id="c" * 64, nonce="d" * 32, operation="context_event.commit",
                payload_sha256="e" * 64, receipt=receipt, target=target_claim, permission="write",
                receipt_operation_id=operation_id, event_type="runtime_initialized",
                run_id="run-uid-only",
            )

    def _assert_observed_read_fence(self, reader_provider):
        from ub_execute.context_bundle.local_observed_read import LocalObservedReadHost
        target = self._target("context_page_read", ("context:page:" + "f" * 64,))
        target["workflow_stream"] = "plan"
        target["target_record_ref"] = RecordRef("task", 1, "task", 1, "a" * 64).to_mapping()
        receipt = reader_provider.issue_authority_receipt(target, operation_id="page-read", operation_sha256="d" * 64)
        request = {"run_id": "run", "page": {"stream": "plan", "task_id": "task", "revision_sha256": "b" * 64,
                   "packet_sha256": "c" * 64, "page_index": 0, "page_bytes": 1024, "target": target,
                   "operation_id": "page-read", "receipt": receipt}}
        host = LocalObservedReadHost(self.provider)
        changed = {**request, "page": {**request["page"], "task_id": "other-task"}}
        with self.assertRaises(AuthorityError):
            with host.admit_observed_read("page", changed):
                pass
        with host.admit_observed_read("page", request) as lease:
            self.assertTrue(lease.current())
            with self.assertRaisesRegex(AuthorityError, "held whole-operation lease"):
                self.provider.revoke_receipt(receipt["receipt_id"], operation_id="blocked-observed-revoke")
            self.assertTrue(self.provider.verify_receipt(receipt).principal_id)
            with patch("ub_execute.context_bundle.local_authority.time.time",
                       return_value=lease.host_lease["expires_at"] + 1):
                self.assertTrue(lease.current())
                with self.assertRaisesRegex(AuthorityError, "held whole-operation lease"):
                    self.provider.revoke_receipt(receipt["receipt_id"], operation_id="blocked-expired-observed-revoke")
        self.assertFalse(lease.current())
        with self.service._connect() as db:
            self.assertEqual(0, db.execute("SELECT COUNT(*) FROM local_authority_observed_reads").fetchone()[0])
            self.assertEqual("released", db.execute("SELECT status FROM local_authority_operations WHERE operation_id=?",
                                                     (lease.host_lease["operation_id"],)).fetchone()[0])
        self.provider.revoke_receipt(receipt["receipt_id"], operation_id="observed-revoke")
        with self.assertRaises(AuthorityError):
            with host.admit_observed_read("page", request):
                pass

    def test_observed_read_does_not_accept_uid_only_identity(self):
        from ub_execute.context_bundle.local_observed_read import LocalObservedReadHost
        target = self._target("context_page_read", ("context:page:" + "f" * 64,))
        target["workflow_stream"] = "plan"
        target["target_record_ref"] = RecordRef("task", 1, "task", 1, "a" * 64).to_mapping()
        receipt = self.provider.issue_authority_receipt(target, operation_id="uid-page", operation_sha256="d" * 64)
        request = {"run_id": "run", "page": {"stream": "plan", "task_id": "task", "revision_sha256": "b" * 64,
                   "packet_sha256": "c" * 64, "page_index": 0, "page_bytes": 1024, "target": target,
                   "operation_id": "uid-page", "receipt": receipt}}
        with self.assertRaisesRegex(AuthorityError, "separate host principal"):
            with LocalObservedReadHost(self.provider).admit_observed_read("page", request):
                pass

    def test_exact_receipts_are_signed_idempotent_and_revocation_is_audited(self):
        target = self._target()
        historical = self.provider.admit_historical_read(
            target, operation_id="historical-read-1", historical_result={"revision": 4},
        )
        self.assertEqual(historical, self.provider.admit_historical_read(
            target, operation_id="historical-read-1", historical_result={"revision": 4},
        ))
        with self.assertRaises(AuthorityError):
            self.provider.admit_historical_read(
                target, operation_id="historical-read-1", historical_result={"revision": 5},
            )
        operation_id, operation_sha = "source-operation-1", "f" * 64
        first = self.provider.issue_authority_receipt(
            target, operation_id=operation_id, operation_sha256=operation_sha,
        )
        second = self.provider.issue_authority_receipt(
            target, operation_id=operation_id, operation_sha256=operation_sha,
        )
        self.assertEqual(first, second)
        principal = self.provider.verify_receipt(first)
        self.assertEqual("local-uid:" + str(os.geteuid()), principal.principal_id)
        self.assertEqual("test-host-authority", principal.issuer)
        self.assertEqual(0o600, self.socket_path.stat().st_mode & 0o777)
        self.assertEqual(0o600, self.database_path.stat().st_mode & 0o777)

        expected = {**target, "operation_sha256": operation_sha}
        admission = self.provider.admit_current(
            first, expected, permission="read", operation_id=operation_id,
        )
        self.assertEqual(admission, self.provider.admit_current(
            first, expected, permission="read", operation_id=operation_id,
        ))
        self.assertEqual("through_operation", admission.lease_guarantee)
        with self.assertRaises(AuthorityError):
            self.provider.admit_current(
                first, expected, permission="write", operation_id=operation_id,
            )
        with self.assertRaises(AuthorityError):
            self.provider.admit_current(
                first, {**expected, "report_set_sha256": "9" * 64},
                permission="read", operation_id=operation_id,
            )

        audit = self.provider.revoke_receipt(first["receipt_id"], operation_id="revoke-1")
        self.assertTrue(self.provider.verify_revocation_audit(audit))
        with self.assertRaises(AuthorityError):
            self.provider.verify_receipt(first)
        other_receipt = self.provider.issue_authority_receipt(
            {**target, "report_set_sha256": "9" * 64},
            operation_id="source-operation-2", operation_sha256="0" * 64,
        )
        local_store = BundleStore(self.root / "bundle.sqlite")
        verifier = AuthorityVerifier(self.provider, local_store)
        verifier.revoke_authenticated(other_receipt["receipt_id"], operation_id="revoke-wrapper")
        self.assertTrue(local_store.authority_receipt_revoked(other_receipt["receipt_id"]))
        with self.assertRaises(AuthorityError):
            self.provider.revoke_receipt(other_receipt["receipt_id"], operation_id="revoke-1")

    def test_receipt_revocation_exact_retry_survives_delegation_revocation(self):
        receipt = self.provider.issue_authority_receipt(
            self._target(), operation_id="revoke-retry-receipt", operation_sha256="a" * 64)
        audit = self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-retry-op")
        self.provider.revoke_delegation(self.policy, operation_id="revoke-retry-policy")
        self.assertEqual(audit, self.provider.revoke_receipt(
            receipt["receipt_id"], operation_id="revoke-retry-op"))

    def test_authenticated_wrapper_rejects_wrong_or_malformed_revocation_audit(self):
        class ForgedAuditProvider:
            def __init__(self, result):
                self.result = result

            def revoke_receipt(self, receipt_id, *, operation_id):
                return self.result

            def verify_receipt(self, receipt):
                raise NotImplementedError

            def admit_current(self, receipt, expected, *, permission, operation_id):
                raise NotImplementedError

            def admit_historical_read(self, expected, *, operation_id, historical_result):
                raise NotImplementedError

            def verify_revocation_audit(self, audit):
                return True

        store = BundleStore(self.root / "forged-audit.sqlite")
        forged = {"action": "authority_receipt_revoke", "operation_id": "prior-operation",
                  "result": {"receipt_id": "receipt-1"}}
        verifier = AuthorityVerifier(ForgedAuditProvider(forged), store)
        with self.assertRaises(AuthorityError):
            verifier.revoke_authenticated("receipt-1", operation_id="requested-operation")
        self.assertFalse(store.authority_receipt_revoked("receipt-1"))
        verifier = AuthorityVerifier(ForgedAuditProvider({
            "action": "authority_receipt_revoke", "operation_id": "requested-operation",
            "result": None,
        }), store)
        with self.assertRaises(AuthorityError):
            verifier.revoke_authenticated("receipt-1", operation_id="requested-operation")

    def test_signed_orphan_receipt_is_rejected_without_ledger_row(self):
        target = self._target()
        receipt = self.provider.issue_authority_receipt(
            target, operation_id="orphan-receipt-operation", operation_sha256="a" * 64,
        )
        with closing(sqlite3.connect(self.database_path)) as db:
            db.execute("DELETE FROM local_authority_receipts WHERE receipt_id=?",
                       (receipt["receipt_id"],))
            db.commit()
        with self.assertRaises(AuthorityError):
            self.provider.verify_receipt(receipt)
        with self.assertRaises(AuthorityError):
            self.provider.admit_current(
                receipt, {**target, "operation_sha256": "a" * 64}, permission="read",
                operation_id="orphan-receipt-operation",
            )

    def test_freeze_lease_is_exact_durable_and_recovered_from_persistent_ledger(self):
        empty_dependencies = ()
        target_ref = RecordRef("PLAN-SOCKET", 1, "planning_bundle", 1, "2" * 64)
        target = self._target("planning_freeze", ("planning:freeze",))
        target.update({
            "target_record_ref": target_ref.to_mapping(),
            "graph_binding_sha256": "4" * 64,
            "prior_manifest_sha256": "5" * 64,
            "report_set_sha256": "3" * 64,
            # The live freeze head advances after its independent preparatory review.
            "expected_parent_revision": 3,
            "expected_state_head_sha256": "9" * 64,
        })
        request = PlanningFreezeApprovalRequest(
            "freeze-operation-1", "1" * 64,
            target_ref, context_identity_sha256("authority_target", target),
            self.policy.delegation_id, self.policy.delegation_version,
            "3" * 64, self.policy.policy_sha256, ("planning:freeze",),
            empty_dependencies,
            context_identity_sha256("freeze_dependencies", {"dependencies": []}),
            0, None, "4" * 64, "5" * 64, "fixture-validator-v1",
        )
        prepared = self.provider.approve_planning_freeze(request)
        self.assertTrue(self.provider.verify_planning_freeze_approval(prepared))
        mismatched_target = self._target("planning_freeze", ("planning:freeze",))
        with self.assertRaises(AuthorityError):
            self.provider.issue_planning_freeze_receipt(
                prepared, mismatched_target, operation_id=request.operation_id,
                operation_sha256="6" * 64,
            )
        operation_id, operation_sha = request.operation_id, "6" * 64
        receipt = self.provider.issue_planning_freeze_receipt(
            prepared, target, operation_id=operation_id, operation_sha256=operation_sha,
        )
        operation = {"operation_id": operation_id, "operation_sha256": operation_sha,
                     "target": target}
        lease = self.provider.admit_planning_freeze(prepared, receipt, operation, ())
        self.assertTrue(self.provider.check_planning_freeze_lease(lease))
        blocked = False
        try:
            self.provider.revoke_receipt(receipt["receipt_id"], operation_id="revoke-held")
        except AuthorityError:
            blocked = True
        self.assertTrue(blocked, "a held whole-operation lease must block receipt revocation")
        with self.assertRaises(AuthorityError):
            self.provider.revoke_delegation(self.policy, operation_id="revoke-delegation-held")

        self.service.close()
        self.service = None
        restarted = self._service().start()
        self.service = restarted
        provider = UnixSocketPlanningFreezeProvider(self.socket_path, self.host)
        recovered = provider.recover_planning_freeze_lease(operation_id, request.request_sha256)
        self.assertEqual("held_same_fence", recovered.status)
        self.assertTrue(provider.verify_recovered_planning_freeze_lease(recovered))
        self.assertEqual(lease.lease_id, recovered.lease.lease_id)
        current = provider.admit_current(
            receipt, {**target, "operation_sha256": operation_sha},
            permission="write", operation_id=operation_id,
        )
        self.assertEqual("through_commit", current.lease_guarantee)
        outcome = PlanningFreezeOutcome("committed", operation_id,
                                        request.request_sha256, "7" * 64)
        self.assertTrue(provider.release_planning_freeze_lease(lease, outcome))
        host_dependencies = provider.planning_freeze_dependencies(operation_id, receipt["receipt_id"])
        self.assertEqual([], host_dependencies["dependencies"])
        self.assertEqual(request.dependencies_sha256, host_dependencies["dependency_set_sha256"])
        publish_target = {**target, "action": "context_frozen_bundle_publish", "scope": ["feature:example"]}
        publish_sha = "a" * 64
        publish = provider.issue_authority_receipt(publish_target, operation_id="publish-after-freeze", operation_sha256=publish_sha)
        publish_lease = provider.acquire_index_lease(publish, {**publish_target, "operation_sha256": publish_sha},
                                                     operation_id="publish-after-freeze", dependencies=[receipt])
        with self.assertRaises(AuthorityError):
            provider.revoke_receipt(receipt["receipt_id"], operation_id="blocked-published-freeze-revocation")
        provider.release_operation_lease(publish_lease, status="committed", event_sha256="b" * 64)
        with self.assertRaises(AuthorityError):
            provider.planning_freeze_dependencies(operation_id, "wrong-receipt")
        with self.assertRaises(AuthorityError):
            provider.admit_current(
                receipt, {**target, "operation_sha256": operation_sha},
                permission="write", operation_id=operation_id,
            )
        recovered = provider.recover_planning_freeze_lease(operation_id, request.request_sha256)
        self.assertEqual("committed", recovered.status)
        self.assertEqual("7" * 64, recovered.committed_event_sha256)
        self.assertTrue(provider.verify_recovered_planning_freeze_lease(recovered))

    def test_expired_freeze_lease_is_not_current_but_stays_fenced_for_recovery(self):
        self.service.close()
        self.service = self._service(freeze_lease_ttl_seconds=0.02).start()
        provider = UnixSocketPlanningFreezeProvider(self.socket_path, self.host)
        target_ref = RecordRef("PLAN-SOCKET", 1, "planning_bundle", 1, "2" * 64)
        target = self._target("planning_freeze", ("planning:freeze",))
        target.update({"target_record_ref": target_ref.to_mapping(),
                       "graph_binding_sha256": "4" * 64,
                       "prior_manifest_sha256": "5" * 64,
                       "report_set_sha256": "3" * 64,
                       "expected_parent_revision": 3,
                       "expected_state_head_sha256": "9" * 64})
        request = PlanningFreezeApprovalRequest(
            "freeze-expiring-operation", "1" * 64, target_ref,
            context_identity_sha256("authority_target", target),
            self.policy.delegation_id, self.policy.delegation_version,
            "3" * 64, self.policy.policy_sha256, ("planning:freeze",), (),
            context_identity_sha256("freeze_dependencies", {"dependencies": []}),
            0, None, "4" * 64, "5" * 64, "fixture-validator-v1")
        prepared = provider.approve_planning_freeze(request)
        operation_sha = "6" * 64
        receipt = provider.issue_planning_freeze_receipt(
            prepared, target, operation_id=request.operation_id,
            operation_sha256=operation_sha)
        lease = provider.admit_planning_freeze(
            prepared, receipt, {"operation_id": request.operation_id,
                                "operation_sha256": operation_sha, "target": target}, ())
        time.sleep(0.04)
        self.assertFalse(provider.check_planning_freeze_lease(lease))
        recovered = provider.recover_planning_freeze_lease(request.operation_id,
                                                            request.request_sha256)
        self.assertEqual("held_same_fence", recovered.status)
        with self.assertRaises(AuthorityError):
            provider.revoke_receipt(receipt["receipt_id"], operation_id="expired-revoke")
        self.assertTrue(provider.release_planning_freeze_lease(
            lease, PlanningFreezeOutcome("aborted", request.operation_id,
                                         request.request_sha256, None)))

    def test_publication_fence_requires_exact_committed_source_receipts(self):
        from ub_execute.context_bundle.authority import SourceApprovalDependency
        from ub_execute.context_bundle.contracts import ArtifactReference
        source_ref = RecordRef("SOURCE-FENCE", 1, "source", 1, "a" * 64)
        review_ref = RecordRef("REVIEW-FENCE", 1, "review", 1, "b" * 64)
        source_target = self._target("source_approval", ("source:approve",))
        source_target["target_record_ref"] = source_ref.to_mapping()
        source = self.provider.issue_authority_receipt(source_target, operation_id="source-fence",
                                                       operation_sha256="c" * 64)
        dependency = SourceApprovalDependency(source_ref, ArtifactReference("d" * 64, "text/plain", 1),
            self.policy.policy_sha256, ("source:approve",), review_ref, "e" * 64, source["receipt_id"],
            "source-fence", self.policy.delegation_id, self.policy.delegation_version,
            "source:fixture", 1, "f" * 64, "1" * 64)
        target_ref = RecordRef("PLAN-FENCE", 1, "planning_bundle", 1, "2" * 64)
        target = self._target("planning_freeze", ("planning:freeze",))
        target.update({"target_record_ref": target_ref.to_mapping(), "source_record_refs": [source_ref.to_mapping()],
                       "graph_binding_sha256": "4" * 64, "prior_manifest_sha256": "5" * 64,
                       "report_set_sha256": "3" * 64})
        dependencies = (dependency,)
        request = PlanningFreezeApprovalRequest("freeze-with-source", "1" * 64, target_ref,
            context_identity_sha256("authority_target", target), self.policy.delegation_id,
            self.policy.delegation_version, "3" * 64, self.policy.policy_sha256, ("planning:freeze",),
            dependencies, context_identity_sha256("freeze_dependencies", {"dependencies": [dependency.to_mapping()]}),
            0, None, "4" * 64, "5" * 64, "fixture-validator-v1")
        prepared = self.provider.approve_planning_freeze(request)
        freeze = self.provider.issue_planning_freeze_receipt(prepared, target, operation_id=request.operation_id,
                                                             operation_sha256="6" * 64)
        lease = self.provider.admit_planning_freeze(prepared, freeze,
            {"operation_id": request.operation_id, "operation_sha256": "6" * 64, "target": target}, dependencies)
        self.provider.release_planning_freeze_lease(lease, PlanningFreezeOutcome("committed", request.operation_id,
                                                                               request.request_sha256, "7" * 64))
        publish_target = {**target, "action": "context_frozen_bundle_publish", "scope": ["feature:example"]}
        publish = self.provider.issue_authority_receipt(publish_target, operation_id="publish-with-source", operation_sha256="8" * 64)
        with self.assertRaises(AuthorityError):
            self.provider.acquire_index_lease(publish, {**publish_target, "operation_sha256": "8" * 64},
                operation_id="publish-with-source", dependencies=[freeze])
        receipts = sorted([freeze, source], key=lambda item: item["receipt_id"])
        publish_lease = self.provider.acquire_index_lease(publish, {**publish_target, "operation_sha256": "8" * 64},
                                                          operation_id="publish-with-source", dependencies=receipts)
        for receipt in receipts:
            with self.assertRaises(AuthorityError):
                self.provider.revoke_receipt(receipt["receipt_id"], operation_id="blocked-" + receipt["receipt_id"])
        self.provider.release_operation_lease(publish_lease, status="committed", event_sha256="9" * 64)
        run_target = {**target, "action": "context_run_create", "scope": ["feature:example"]}
        run = self.provider.issue_authority_receipt(run_target, operation_id="run-with-source", operation_sha256="a" * 64)
        with self.assertRaises(AuthorityError):
            self.provider.acquire_index_lease(run, {**run_target, "operation_sha256": "a" * 64},
                                               operation_id="run-with-source", dependencies=receipts)
        without_source = sorted([freeze, publish], key=lambda item: item["receipt_id"])
        with self.assertRaises(AuthorityError):
            self.provider.acquire_index_lease(run, {**run_target, "operation_sha256": "a" * 64},
                                               operation_id="run-with-source", dependencies=without_source)
        run_receipts = sorted([freeze, source, publish], key=lambda item: item["receipt_id"])
        run_lease = self.provider.acquire_index_lease(run, {**run_target, "operation_sha256": "a" * 64},
                                                      operation_id="run-with-source", dependencies=run_receipts)
        for receipt in run_receipts:
            with self.assertRaises(AuthorityError):
                self.provider.revoke_receipt(receipt["receipt_id"], operation_id="run-blocked-" + receipt["receipt_id"])
        self.provider.release_operation_lease(run_lease, status="committed", event_sha256="b" * 64)

    def test_delegation_revocation_is_durable_audited_and_idempotent(self):
        first = self.provider.revoke_delegation(self.policy, operation_id="revoke-policy-1")
        self.assertTrue(self.provider.verify_revocation_audit(first))
        replay = self.provider.revoke_delegation(self.policy, operation_id="revoke-policy-1")
        self.assertEqual(first, replay)
        with self.assertRaises(AuthorityError):
            self.provider.issue_authority_receipt(
                self._target(), operation_id="after-revoke", operation_sha256="9" * 64,
            )
        self.service.close()
        self.service = self._service().start()
        with self.assertRaises(AuthorityError):
            self.provider.issue_authority_receipt(
                self._target(), operation_id="after-restart", operation_sha256="8" * 64,
            )

    def test_policy_bootstrap_requires_independent_signature_and_socket_peer_uid(self):
        with self.assertRaises(AuthorityError):
            UnixAuthorityService(
                self.root / "no-signer.sock", self.root / "no-signer.sqlite",
                signer=None, bootstrap_verifier=self.bootstrap,
                bootstrap_policy=self.policy,
            )
        untrusted_bootstrap = self._key("untrusted")
        with self.assertRaises(AuthorityError):
            UnixAuthorityService(
                self.root / "other.sock", self.root / "other.sqlite",
                signer=self.host, bootstrap_verifier=untrusted_bootstrap,
                bootstrap_policy=self.policy,
            )

        wrong_uid_policy = DelegationPolicyV1.approved(
            principal_uid=os.geteuid() + 1, issuer="test-host-authority",
            delegation_id="wrong-uid-delegation", delegation_version=1,
            allowed_actions=("source_approval",), allowed_scopes=("source:approve",),
            expires_at=time.time() + 3600, bootstrap_signer=self.bootstrap,
        )
        self.service.close()
        self.service = None
        service = UnixAuthorityService(
            self.socket_path, self.root / "wrong-uid.sqlite", signer=self.host,
            bootstrap_verifier=self.bootstrap, bootstrap_policy=wrong_uid_policy,
        ).start()
        self.service = service
        provider = UnixSocketPlanningFreezeProvider(self.socket_path, self.host)
        with self.assertRaises(AuthorityError):
            provider.issue_authority_receipt(
                self._target(), operation_id="wrong-peer", operation_sha256="8" * 64,
            )

    def test_service_rejects_group_or_world_accessible_state_directory(self):
        public_directory = self.root / "public"
        public_directory.mkdir(mode=0o755)
        os.chmod(public_directory, 0o755)
        with self.assertRaises(AuthorityError):
            UnixAuthorityService(
                public_directory / "authority.sock", public_directory / "authority.sqlite",
                signer=self.host, bootstrap_verifier=self.bootstrap,
                bootstrap_policy=self.policy,
            )


if __name__ == "__main__":
    unittest.main()
