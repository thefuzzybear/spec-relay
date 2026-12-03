"""Public planning lifecycle with independently keyed test identities."""

import hashlib
import hmac
import json
import subprocess
import threading
import time
from pathlib import Path
from http.server import ThreadingHTTPServer
import unittest
from dataclasses import replace
from contextlib import contextmanager
from unittest.mock import patch

import test_bundle_core  # noqa: F401
import test_bundle_core_authority as core_authority
from test_bundle_planning import _ROLE_CHECKS
from ub_execute.context_bundle.authority import AuthorityTarget, SourceApprovalDependency, VerifiedPrincipal, authority_operation_sha256
from ub_execute.context_bundle.contracts import CheckCatalog
from ub_execute.context_bundle.identity import (CanonicalRecord, ClassificationContext, GraphEdge, RawSourceIdentity, RecordRef, canonical_json,
    classification_target_sha256_for, context_identity_sha256, graph_binding_sha256, json_value, target_snapshot_sha256)
from ub_execute.context_bundle.planning import (_checkpoint_mapping, _planning_event_payload,
    _planning_typed_event, _report_mapping, compile_planning_snapshot)
from ub_execute.context_bundle.reviews import REVIEW_ROLES, ReviewAssignment, ReviewCheckpoint, ReviewReport
from ub_execute.runtime import Runtime


class KeyedTestProvider(core_authority.HostVerifier):
    """Test-only host with one distinct pinned HMAC key per principal."""

    def __init__(self, fixture):
        super().__init__()
        self.fixture = fixture
        self.keys = {name: hashlib.sha256(("fixture-key:" + name).encode()).digest()
                     for name in ["host:user-42"] + [f"host:reviewer-{i}" for i in range(5)]}
        self.leases = {}
        self.actors = {}

    @contextmanager
    def admit_profile_artifact_access(self, request):
        from ub_execute.context_bundle.storage import ProfileArtifactAdmissionV1
        yield ProfileArtifactAdmissionV1(request=request, lease_id="fixture-artifact-lease",
                                          expires_at=time.time() + 60, lease_guarantee="through_operation")

    def sign(self, receipt, actor, operation_id, operation_sha):
        value = {**receipt, "credential_id": actor, "operation_id": operation_id,
                 "operation_sha256": operation_sha}
        value.pop("host_signature", None)
        value["host_signature"] = hmac.new(self.keys[actor], canonical_json(value), hashlib.sha256).hexdigest()
        self.actors[operation_id] = actor
        return value

    def verify_receipt(self, receipt):
        body = json_value(receipt)
        signature = body.pop("host_signature", None)
        actor = body.get("credential_id")
        key = self.keys.get(actor)
        if key is None or not isinstance(signature, str) or not hmac.compare_digest(
                signature, hmac.new(key, canonical_json(body), hashlib.sha256).hexdigest()):
            raise ValueError("Invalid test credential.")
        return VerifiedPrincipal(actor, "test-host")

    def admit_current(self, receipt, expected, *, permission, operation_id):
        principal = self.verify_receipt(receipt)
        admission = super().admit_current({**dict(receipt), "host_signature": "valid-signature"},
                                          expected, permission=permission, operation_id=operation_id)
        return replace(admission, principal_id=principal.principal_id)

    def admit_historical_read(self, expected, *, operation_id, historical_result):
        return replace(super().admit_historical_read(expected, operation_id=operation_id,
                                                     historical_result=historical_result),
                       principal_id=self.actors[operation_id])

    def acquire_operation_lease(self, receipt, expected, *, operation_id):
        principal = self.verify_receipt(receipt)
        lease = {"operation_id": operation_id, "receipt_id": receipt["receipt_id"],
                 "operation_sha256": receipt["operation_sha256"],
                 "target_sha256": context_identity_sha256("authority_target", {
                     k: v for k, v in expected.items() if k != "operation_sha256"}),
                 "lease_id": "test-lease:" + operation_id, "expires_at": 10**12,
                 "principal_id": principal.principal_id, "issuer": principal.issuer}
        self.leases[operation_id] = {"status": "held", "lease": lease}
        return lease

    def acquire_index_lease(self, receipt, expected, *, operation_id, dependencies):
        for dependency in dependencies:
            self.verify_receipt(dependency)
        lease = self.acquire_operation_lease(receipt, expected, operation_id=operation_id)
        self.leases[operation_id]["dependencies"] = [item["receipt_id"] for item in dependencies]
        return lease

    def planning_freeze_dependencies(self, operation_id, receipt_id):
        rows = self.fixture.store.bounded_authority_transitions("workflow:keyed-public", max_rows=32,
                                                                max_bytes=8 * 1024 * 1024)
        row = next(item for item in rows if item["idempotency_key"] == operation_id and item["receipt_id"] == receipt_id)
        intent = row["operation_intent"]
        return {"dependencies": intent["source_dependencies"], "dependency_set_sha256": intent["dependency_set_sha256"]}

    def check_operation_lease(self, lease):
        return self.leases[lease["operation_id"]]["status"] == "held"

    def release_operation_lease(self, lease, *, status, event_sha256):
        self.leases[lease["operation_id"]].update(status=status, event_sha256=event_sha256)

    def recover_operation_lease(self, operation_id):
        return self.leases.get(operation_id, {"status": "not_admitted"})

    def issue_planning_freeze_receipt(self, prepared, expected, *, operation_id, operation_sha256):
        from ub_execute.context_bundle.public_planning import _target
        target = _target(expected)
        return self.sign(self.fixture._receipt(target, operation_id + "-receipt"),
                         "host:user-42", operation_id, operation_sha256)


class PublicPlanningCredentialsTest(unittest.TestCase):
    def test_five_keyed_reviews_freeze_exact_revision(self):
        fixture = core_authority.AtomicAuthorityTransitionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        provider = KeyedTestProvider(fixture)
        from ub_execute.context_bundle.authority import AuthorityVerifier
        verifier = AuthorityVerifier(provider, fixture.store)
        catalog = CheckCatalog(())
        policy = "c" * 64
        raw = b"Reviewed source for this public planning test."
        raw_sha = fixture.store.put_artifact(raw, "text/plain")
        raw_ref = fixture.store.artifact_reference(raw_sha)
        source = CanonicalRecord("SRC-PUBLIC", 1, "source", 1, {
            "authority": {"source_type": "approved_spec", "decision_status": "approved",
                          "approval_refs": [], "applicability": None},
            "locator": "spec.md#public", "inclusion_reason": "Defines the task.",
            "raw_artifact_ref": {"digest": raw_sha, "media_type": "text/plain", "byte_length": len(raw)},
        })
        source_review = CanonicalRecord("REV-SOURCE", 1, "review", 1, {"title": "review"})
        raw_identity = RawSourceIdentity(source.reference(), raw_sha, "text/plain", len(raw))
        source_context = ClassificationContext((raw_identity,), target_snapshot_sha256({}), catalog.content_sha256,
                                               {}, 0, None)
        requirement = CanonicalRecord("REQ-PUBLIC", 1, "requirement", 1, {
            "observable_outcome": "The task context is available.", "criterion_ids": ["AC-PUBLIC"],
            "source_refs": [source.id]})
        criterion = CanonicalRecord("AC-PUBLIC", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Read the task.", "expected_observations": ["Context appears."],
            "negative_conditions": [], "evidence_needs": [], "requirement_ids": [requirement.id],
            "scenario_ids": ["SC-PUBLIC"], "accountable_task": "TASK-PUBLIC"})
        scenario = CanonicalRecord("SC-PUBLIC", 1, "scenario", 1, {
            "steps": ["Read the task."], "assertions": ["Context appears."], "criterion_ids": [criterion.id]})
        task = CanonicalRecord("TASK-PUBLIC", 1, "task", 1, {
            "accountable_owner": "agent", "criterion_ids": [criterion.id], "requirement_ids": [requirement.id],
            "context_refs": [], "scope": "Build context.", "depends_on": [], "checks": [], "tdd_contract": "Check context."})
        records = (source, requirement, criterion, scenario, task)
        refs = {item.id: item.reference() for item in records}
        links = (("requirement.criterion_ids.v1", requirement.id, criterion.id),
                 ("requirement.source_refs.v1", requirement.id, source.id),
                 ("criterion.requirement_ids.v1", criterion.id, requirement.id),
                 ("criterion.scenario_ids.v1", criterion.id, scenario.id),
                 ("criterion.accountable_task.v1", criterion.id, task.id),
                 ("scenario.criterion_ids.v1", scenario.id, criterion.id),
                 ("task.requirement_ids.v1", task.id, requirement.id),
                 ("task.criterion_ids.v1", task.id, criterion.id))
        edges = tuple(GraphEdge(kind, refs[left], refs[right], {}) for kind, left, right in links)
        source_graph = graph_binding_sha256(records, edges)
        source_classification = classification_target_sha256_for(source.reference(), (), source_graph,
                                                                  policy, None, source_context)
        source_target = replace(fixture._target("source_approval"), target_record_ref=source.reference(),
            independent_intent_review_ref=source_review.reference(), graph_binding_sha256=source_graph,
            prior_manifest_sha256=None, classification_context=source_context,
            classification_target_sha256=source_classification)
        source_body = {"source_ref": source.reference().to_mapping(), "raw_source_sha256": raw_sha,
            "classification_target_sha256": source_classification, "policy_sha256": policy,
            "scope": "source:approve", "independent_review_ref": source_review.reference().to_mapping()}
        source_op = "grant-public-source"
        source_sha = authority_operation_sha256(source_target, "source_approved", source_body, ())
        source_receipt = provider.sign(fixture._receipt(source_target, "source-receipt"), "host:user-42", source_op, source_sha)
        verifier.commit_transition(source_receipt, source_target, idempotency_key=source_op,
                                   event_type="source_approved", payload=source_body)
        authority_index = verifier.load_verified_authority_index(policy_sha256=policy)
        proof = authority_index.matching_source_approval(source.reference(), raw_sha)[0]
        proof_sha = next(key for key, item in authority_index.proofs.items() if item == proof)
        source_event = next(item for item in fixture.store.events(proof.workflow_stream)
                            if item["event_sha256"] == proof.event_sha256)
        dependency = SourceApprovalDependency(source.reference(), raw_ref, policy, ("source:approve",),
            source_review.reference(), proof.classification_target_sha256, proof.receipt_id, source_op,
            source_target.delegation_id, source_target.delegation_version, proof.workflow_stream,
            source_event["revision"], proof.event_sha256, proof_sha)
        validation = {"check_catalog": catalog, "authority_index": authority_index,
                      "classification_contexts": {source.id: source_context}, "artifact_store": fixture.store}
        snapshot = compile_planning_snapshot(records, edges, revision=1, **validation)
        self.assertEqual((), snapshot.foundation.blockers)
        runtime = Runtime(fixture.store.path.parent, context_authority_provider=provider,
                          context_planning_validation_inputs=validation)
        runtime._context_authority_verifier = verifier
        ref = RecordRef("BUNDLE-KEYS", 1, "bundle", 1, snapshot.review_content_sha256)
        review = RecordRef("REVIEW-KEYS", 1, "review", 1, "f" * 64)
        graph = snapshot.foundation.strict_graph_sha256
        prior = snapshot.foundation.generic_validation.obligations.digest
        stream = "workflow:keyed-public"

        def target(action, report_sha):
            state = runtime._context_planning_state(stream)
            context = ClassificationContext((raw_identity,), target_snapshot_sha256({}), catalog.content_sha256, {},
                                            state["event_revision"], state["event_head_sha256"])
            return AuthorityTarget(action, stream, ref, (source.reference(),), review,
                classification_target_sha256_for(ref, (source.reference(),), graph, policy, prior, context), graph, prior,
                report_sha, policy, ("planning:freeze" if action == "planning_freeze" else "planning:update",),
                state["event_revision"], state["event_head_sha256"], "delegation-1", 7, context)

        def signed(t, event, body, actor, op):
            payload = _planning_typed_event(event, snapshot, body)
            sha = authority_operation_sha256(t, event, payload, ())
            return provider.sign(fixture._receipt(t, op + "-receipt"), actor, op, sha)

        body = _planning_event_payload(snapshot)
        t = target("planning_update", "d" * 64)
        runtime.context_planning_revision({"target": t.to_claim(), "operation_id": "plan",
            "receipt": signed(t, "planning_revision", body, "host:user-42", "plan"), "snapshot": body})
        assignments = tuple(ReviewAssignment(role, f"host:reviewer-{i}", f"assignment-{i}")
                            for i, role in enumerate(REVIEW_ROLES))
        checkpoint = ReviewCheckpoint.start(checkpoint_id="keyed-checkpoint", kind="planning_freeze", revision=1,
            review_content_sha256=snapshot.review_content_sha256, candidate_author="host:user-42", assignments=assignments)
        t = target("planning_update", checkpoint.report_set_sha256)
        cp_body = {"checkpoint": _checkpoint_mapping(checkpoint)}
        runtime.context_planning_checkpoint({"target": t.to_claim(), "operation_id": "checkpoint",
            "receipt": signed(t, "review_checkpoint_started", cp_body, "host:user-42", "checkpoint"),
            "checkpoint": cp_body["checkpoint"]})
        record = snapshot.records[0].reference()
        evidence = (f"record:{record.id}@{record.revision}:{record.content_sha256}",)
        for i, assignment in enumerate(assignments):
            report = ReviewReport.create(assignment, revision=1, review_content_sha256=snapshot.review_content_sha256,
                rubric_complete=True, interpretation="Reviewed assigned checks.", evidence=evidence,
                rubric_results={name: True for name in _ROLE_CHECKS[assignment.role]},
                inspected_artifact_sha256s=(record.content_sha256,))
            checkpoint = checkpoint.record(report)
            t = target("planning_update", checkpoint.report_set_sha256)
            report_body = {"checkpoint_id": checkpoint.checkpoint_id, "report": _report_mapping(report)}
            op = f"report-{i}"
            if i == 0:
                with self.assertRaisesRegex(Exception, "admitted reviewer"):
                    runtime.context_planning_report({"target": t.to_claim(), "operation_id": op,
                        "receipt": signed(t, "review_report_recorded", report_body, assignments[1].reviewer_id, op),
                        "report": report_body["report"]})
            runtime.context_planning_report({"target": t.to_claim(), "operation_id": op,
                "receipt": signed(t, "review_report_recorded", report_body, assignment.reviewer_id, op),
                "report": report_body["report"]})
        t = target("planning_freeze", checkpoint.report_set_sha256)
        freeze_request = {"target": t.to_claim(), "operation_id": "freeze",
                          "source_inventory": [dependency.to_mapping()], "validator_version": "planning-v1"}
        result = runtime.context_planning_freeze(freeze_request)
        self.assertEqual(8, result["revision"])
        self.assertTrue(runtime.context_planning_freeze(freeze_request)["replayed"])
        self.assertEqual(snapshot.review_content_sha256,
                         runtime._context_planning_snapshot(stream).review_content_sha256)
        self.assertTrue(runtime._context_planning_state(stream)["frozen"])
        runtime.context_planning_authority_policy = policy
        state_value = runtime._context_planning_state(stream)
        from ub_execute.context_bundle.identity import frozen_bundle_sha256
        freeze_event = fixture.store.events(stream)[-1]
        approval_sha = freeze_event["payload"]["approval_content_sha256"]
        envelope = frozen_bundle_sha256(snapshot.review_content_sha256, checkpoint.report_set_sha256, approval_sha,
                                         policy, metadata={"freeze_event_sha256": freeze_event["event_sha256"]})
        bundle_identity = {"stream": stream, "freeze_event_sha256": freeze_event["event_sha256"],
                           "planning_revision": snapshot.revision, "review_content_sha256": snapshot.review_content_sha256,
                           "report_set_sha256": checkpoint.report_set_sha256, "approval_content_sha256": approval_sha,
                           "policy_sha256": policy, "derived_envelope_sha256": envelope}
        bundle_scope = "context:frozen-bundle:" + hashlib.sha256(canonical_json(bundle_identity)).hexdigest()
        bundle_target = replace(target("planning_update", checkpoint.report_set_sha256),
                                action="context_frozen_bundle_read", scope=(bundle_scope,))
        bundle_op = "read-frozen-bundle"
        bundle_sha = authority_operation_sha256(bundle_target, "context_frozen_bundle_read", bundle_identity)
        bundle_receipt = provider.sign(fixture._receipt(bundle_target, bundle_op + "-receipt"),
                                       "host:user-42", bundle_op, bundle_sha)
        bundle_request = {"stream": stream, "revision_sha256": freeze_event["event_sha256"],
                          "target": bundle_target.to_claim(), "operation_id": bundle_op, "receipt": bundle_receipt}
        bundle_result = runtime.context_frozen_bundle_identity(bundle_request)
        self.assertEqual(envelope, bundle_result["derived_envelope_sha256"])
        self.assertEqual("derived_not_published", bundle_result["envelope_status"])
        from ub_execute.tools import call
        self.assertEqual(bundle_result, call(runtime, "context_frozen_bundle_identity", {"request": bundle_request}))
        from ub_execute.context_bundle.storage import ProfileArtifactBudgetV1
        runtime.context_bundle_artifact_budget = ProfileArtifactBudgetV1("bundle-test", policy, 65536, "bundle-profile")
        envelope_bytes = canonical_json({"schema": "frozen-envelope-v1", "identity": bundle_identity})
        envelope_digest = hashlib.sha256(envelope_bytes).hexdigest()
        artifact = {"digest": envelope_digest, "media_type": "application/json", "byte_length": len(envelope_bytes)}
        publish_payload = {"schema": "frozen-envelope-publication-v1", "identity": bundle_identity, "artifact": artifact}
        publish_target = replace(bundle_target, action="context_frozen_bundle_publish",
            workflow_stream="context-frozen-envelope:" + envelope,
            scope=("context:frozen-publish:" + envelope_digest,), expected_parent_revision=0,
            expected_state_head_sha256=None)
        publish_op = "publish-frozen-envelope"
        publish_sha = authority_operation_sha256(publish_target, "frozen_envelope_published", publish_payload)
        publish_receipt = provider.sign(fixture._receipt(publish_target, "publish-receipt"),
                                        "host:user-42", publish_op, publish_sha)
        publish_request = {"identity_read": bundle_request, "target": publish_target.to_claim(),
                           "operation_id": publish_op, "receipt": publish_receipt}
        with patch.object(runtime, "context_bundle_artifact_budget", None):
            with self.assertRaises(Exception):
                runtime.context_frozen_bundle_publish(publish_request)
        with patch.object(provider, "planning_freeze_dependencies", return_value={"dependencies": [], "dependency_set_sha256": "0" * 64}):
            with self.assertRaises(Exception):
                runtime.context_frozen_bundle_publish(publish_request)
        changed_review = replace(publish_target, independent_intent_review_ref=RecordRef("OTHER", 1, "review", 1, "e" * 64))
        with self.assertRaises(Exception):
            runtime.context_frozen_bundle_publish({**publish_request, "target": changed_review.to_claim()})
        from ub_execute.context_bundle import public_frozen
        original_identity = public_frozen.read_frozen_identity
        calls = {"count": 0}

        def revoked_before_commit(runtime_value, request_value):
            calls["count"] += 1
            if calls["count"] == 2:
                raise PermissionError("freeze revoked")
            return original_identity(runtime_value, request_value)

        rejected_op = "publish-revoked"
        rejected_receipt = provider.sign(fixture._receipt(publish_target, "rejected-publish-receipt"),
                                         "host:user-42", rejected_op, publish_sha)
        with patch.object(public_frozen, "read_frozen_identity", side_effect=revoked_before_commit):
            with self.assertRaises(Exception):
                runtime.context_frozen_bundle_publish({**publish_request, "operation_id": rejected_op,
                                                      "receipt": rejected_receipt})
        self.assertIsNone(fixture.store.read_head(publish_target.workflow_stream))
        used_artifact_operations = set()
        original_artifact_admission = provider.admit_profile_artifact_access

        @contextmanager
        def one_use_artifact_lease(access):
            if access.operation_id in used_artifact_operations:
                raise PermissionError("artifact lease was already released")
            used_artifact_operations.add(access.operation_id)
            with original_artifact_admission(access) as admission:
                yield admission

        with patch.object(provider, "admit_profile_artifact_access", side_effect=one_use_artifact_lease):
            result = call(runtime, "context_frozen_bundle_publish", {"request": publish_request})
            self.assertTrue(runtime.context_frozen_bundle_publish(publish_request)["replayed"])
        self.assertEqual(artifact, result["artifact"])
        self.assertEqual(envelope_bytes, fixture.store.read_artifact(envelope_digest))
        # Exercise host reconstruction against the real signed test ledger.
        # The fixture does not qualify the host filesystem or workspace lease.
        from ub_execute.context_bundle.host_planning_runtime import HostPlanningRuntimeComposition
        host = object.__new__(HostPlanningRuntimeComposition)
        host.runtime, host.authority = runtime, verifier
        freeze_rows = fixture.store.bounded_authority_transitions(stream, max_rows=32,
                                                                   max_bytes=8 * 1024 * 1024)
        freeze_receipt = next(row["receipt"] for row in freeze_rows
                              if row["event_sha256"] == freeze_event["event_sha256"])
        dependencies = tuple(sorted((source_receipt, freeze_receipt, publish_receipt),
                                    key=lambda item: item["receipt_id"]))
        host_plan, host_envelope, host_dependencies = host._resolve_frozen_publication(dependencies)
        self.assertEqual(snapshot.review_content_sha256, host_plan.review_content_sha256)
        self.assertEqual(bundle_identity, host_envelope["identity"])
        self.assertEqual(dependencies, host_dependencies)
        with self.assertRaises(Exception):
            host._resolve_frozen_publication(dependencies[:-1])
        get_target = replace(publish_target, action="context_frozen_bundle_get",
            scope=("context:frozen-get:" + envelope_digest,), expected_parent_revision=1,
            expected_state_head_sha256=result["event_sha256"])
        baseline = {"baseline_sha256": "a" * 64, "starting_tree_sha256": "b" * 64,
                    "head_commit": "c" * 40, "object_format": "sha1", "capture_gaps": []}
        run_payload = {"schema": "context-run-initialized-v1", "project_id": "project-1",
                       "run_id": "run-1", "baseline_sha256": baseline["baseline_sha256"],
                       "starting_tree_sha256": baseline["starting_tree_sha256"],
                       "baseline_git_sha": baseline["head_commit"], "git_object_format": "sha1",
                       "capture_gaps": [], "approved_bundle_sha256": snapshot.review_content_sha256,
                       "frozen_bundle_sha256": envelope, "freeze_event_sha256": freeze_event["event_sha256"],
                       "publication_event_sha256": result["event_sha256"]}
        run_target = replace(get_target, action="context_run_create", workflow_stream="context-run:run-1",
                             scope=("context:run-create-run:run-1",), expected_parent_revision=0,
                             expected_state_head_sha256=None)
        run_op = "host-test-run"
        run_receipt = provider.sign(fixture._receipt(run_target, "run-receipt"), "host:user-42", run_op,
                                    authority_operation_sha256(run_target, "runtime_initialized", run_payload))
        workspace_lease = type("TestWorkspaceLease", (), {"guarantee": "through_commit",
                                                          "current": lambda self: True})()
        @contextmanager
        def admit_workspace(*args):
            yield workspace_lease
        host.run_host = type("TestWorkspaceHost", (), {"admit_run_start": staticmethod(admit_workspace)})()
        host._check_state = lambda: None
        with patch.object(host, "_inspect_workspace", return_value=baseline):
            with host.admit_event(event_type="runtime_initialized", receipt=run_receipt, target=run_target,
                                  payload=run_payload, operation_id=run_op,
                                  operation_receipts=dependencies) as lease:
                self.assertTrue(lease.validate_event(receipt=run_receipt, target=run_target,
                    event_type="runtime_initialized", payload=run_payload, operation_receipts=dependencies))
                self.assertTrue(lease.precommit_check())
                with patch.object(host, "_inspect_workspace", return_value={**baseline, "head_commit": "d" * 40}):
                    self.assertFalse(lease.precommit_check())
            self.assertFalse(lease.current())
            # Exercise the actual commit core with this ledger. Filesystem
            # isolation and the workspace lease remain fixture-only here.
            from test_host_event_commit import TestKey
            from ub_execute.context_bundle.host_event_commit import HostContextEventCommitService
            key = TestKey()
            with patch.object(HostContextEventCommitService, "_pin_store_path"), \
                    patch.object(HostContextEventCommitService, "_check_store_protection"):
                service = HostContextEventCommitService(
                    fixture.store.path, verifier, signer=key, verifier=key,
                    receipt_revoked=lambda _: False, admit_event=host.admit_event)
                try:
                    committed = service.commit_context_event(
                        run_receipt, run_target, operation_id=run_op, event_type="runtime_initialized",
                        payload=run_payload, operation_receipts=dependencies)
                    self.assertEqual("runtime_initialized", committed["event"]["event_type"])
                    self.assertTrue(service.verify_proof(committed["proof"]))

                    # Connect the public run adapter to the real event core.
                    # The direct transport and workspace isolation are fixtures.
                    from ub_execute.context_bundle.host_event_runtime import HostEventRuntimeIPC
                    from ub_execute.context_bundle.public_planning import _target
                    from ub_execute.context_bundle.public_run import create_run
                    remote_payload = {**run_payload, "run_id": "run-2"}
                    remote_target = replace(run_target, workflow_stream="context-run:run-2",
                                            scope=("context:run-create-run:run-2",))
                    remote_op = "host-test-run-2"
                    remote_receipt = provider.sign(fixture._receipt(remote_target, "run-receipt-2"),
                        "host:user-42", remote_op,
                        authority_operation_sha256(remote_target, "runtime_initialized", remote_payload))
                    held = {"value": False, "count": 0}
                    for name, value in {"repository_root": "/fixture", "snapshot": object(),
                                        "budget": object(), "policy": object(), "baseline": object(),
                                        "max_paths": 10, "max_inventory_bytes": 1024}.items():
                        setattr(workspace_lease, name, value)

                    @contextmanager
                    def exclusive_workspace(*args):
                        if held["value"]:
                            raise PermissionError("Another writer holds this workspace.")
                        held["value"], held["count"] = True, held["count"] + 1
                        try:
                            yield workspace_lease
                        finally:
                            held["value"] = False

                    host.run_host = type("ExclusiveHost", (),
                                         {"admit_run_start": staticmethod(exclusive_workspace)})()

                    class DirectClient:
                        def commit_context_event(self, receipt, target, **kwargs):
                            return service.commit_context_event(receipt, _target(target), **kwargs)
                        def history_read_binding(self, *args, **kwargs):
                            raise AssertionError("History is not used during creation.")
                        read_authenticated_history = history_read_binding

                    remote = HostEventRuntimeIPC(DirectClient(), key,
                        authorize_history_binding=lambda _: None, authorize_history_read=lambda _: None)
                    remote_request = {"run_id": "run-2", "project_id": "project-1",
                        "envelope_read": {"target": get_target.to_claim()}, "target": remote_target.to_claim(),
                        "operation_id": remote_op, "receipt": remote_receipt}
                    with patch.object(runtime, "context_run_host", host.run_host), \
                            patch.object(runtime, "context_host_event_ipc", remote, create=True), \
                            patch("ub_execute.context_bundle.public_run.read_published_envelope", return_value=host_envelope), \
                            patch("ub_execute.context_bundle.public_run.inspect_starting_tree", return_value=object()), \
                            patch("ub_execute.context_bundle.public_run.validate_run_start_baseline", return_value=baseline):
                        created = create_run(runtime, remote_request)
                    self.assertEqual(remote_payload, created["identity"])
                    self.assertEqual(3, held["count"])
                    self.assertFalse(created["dispatch_ready"])
                finally:
                    service.close()
        get_body = {"identity": bundle_identity, "artifact": artifact,
                    "publication_event_sha256": result["event_sha256"]}
        get_op = "get-frozen-envelope"
        get_sha = authority_operation_sha256(get_target, "context_frozen_bundle_get", get_body)
        get_receipt = provider.sign(fixture._receipt(get_target, "get-envelope-receipt"),
                                    "host:user-42", get_op, get_sha)
        get_request = {"identity_read": bundle_request, "target": get_target.to_claim(),
                       "operation_id": get_op, "receipt": get_receipt}
        self.assertEqual(bundle_identity, call(runtime, "context_frozen_bundle_get", {"request": get_request})["envelope"]["identity"])
        with patch.object(verifier, "read_profile_artifact", return_value=b"changed"):
            with self.assertRaises(Exception):
                runtime.context_frozen_bundle_get(get_request)
        with patch.object(fixture.store, "authority_receipt_revoked", return_value=True):
            with self.assertRaises(Exception):
                runtime.context_frozen_bundle_get(get_request)
        with self.assertRaises(Exception):
            runtime.context_frozen_bundle_publish({**publish_request, "receipt": {**publish_receipt, "operation_sha256": "0" * 64}})
        with patch.object(runtime, "context_planning_authority_policy", None):
            with self.assertRaises(Exception):
                runtime.context_frozen_bundle_identity(bundle_request)
        with self.assertRaises(Exception):
            runtime.context_frozen_bundle_identity({**bundle_request, "revision_sha256": "0" * 64})
        freeze_receipt_id = next(item["receipt_id"] for item in fixture.store.bounded_authority_transitions(
            stream, max_rows=16, max_bytes=8 * 1024 * 1024) if item["event_sha256"] == freeze_event["event_sha256"])
        original_revoked_check = fixture.store.authority_receipt_revoked
        freeze_checks = {"count": 0}

        def revoke_freeze_during_read(receipt_id):
            if receipt_id == freeze_receipt_id:
                freeze_checks["count"] += 1
                if freeze_checks["count"] > 1:
                    return True
            return original_revoked_check(receipt_id)

        with patch.object(fixture.store, "authority_receipt_revoked", side_effect=revoke_freeze_during_read):
            with self.assertRaises(Exception):
                runtime.context_frozen_bundle_identity(bundle_request)
        state_sha = hashlib.sha256(canonical_json(state_value)).hexdigest()
        state_target = replace(target("planning_update", checkpoint.report_set_sha256),
                               action="context_planning_state_read",
                               scope=("context:planning-state:" + state_sha,))
        state_identity = {"stream": stream, "state_sha256": state_sha}
        state_op = "read-frozen-state"
        state_digest = authority_operation_sha256(state_target, "context_planning_state_read", state_identity)
        state_receipt = provider.sign(fixture._receipt(state_target, "state-read-receipt"),
                                      "host:user-42", state_op, state_digest)
        state_request = {**state_identity, "target": state_target.to_claim(),
                         "operation_id": state_op, "receipt": state_receipt}
        self.assertEqual(state_value, runtime.context_planning_state(state_request))
        from ub_execute.tools import call
        self.assertEqual(state_value, json.loads(json.dumps(call(runtime, "context_planning_state", {"request": state_request}))))
        with self.assertRaises(Exception):
            runtime.context_planning_state({**state_request, "state_sha256": "0" * 64})
        with self.assertRaises(Exception):
            runtime.context_planning_state({**state_request, "receipt": {**state_receipt, "host_signature": "invalid"}})
        self.assertEqual(8, len(fixture.store.bounded_authority_transitions(
            stream, max_rows=8, max_bytes=8 * 1024 * 1024)))
        with self.assertRaisesRegex(Exception, "traversal limits"):
            fixture.store.bounded_authority_transitions(stream, max_rows=7, max_bytes=8 * 1024 * 1024)
        with self.assertRaisesRegex(Exception, "traversal limits"):
            fixture.store.bounded_authority_transitions(stream, max_rows=8, max_bytes=10)
        briefing = runtime._context_task_briefing(stream, task.id, "b" * 64)
        self.assertEqual(task.id, json.loads(json.dumps(briefing))["task_id"])
        self.assertTrue(briefing["required_complete"])
        self.assertIn(source.id, briefing["required_record_ids"])

        from ub_execute.context_bundle.context import ContextDeliveryPolicyV1, build_task_briefing
        state = runtime._context_planning_state(stream)
        frozen_sha = state["event_head_sha256"]
        from ub_execute.context_bundle.storage import ProfileArtifactBudgetV1
        runtime.context_planning_authority_policy = policy
        runtime.context_source_artifact_budget = ProfileArtifactBudgetV1("source-budget", policy, 65536, "context-profile")
        source_identity = {"stream": stream, "source_ref": source.reference().to_mapping(),
                           "revision_sha256": frozen_sha, "artifact_ref": json_value(source.body["raw_artifact_ref"])}
        source_scope = "context:source:" + hashlib.sha256(canonical_json(source_identity)).hexdigest()
        source_context_current = ClassificationContext((raw_identity,), target_snapshot_sha256({}), catalog.content_sha256,
                                                       {}, state["event_revision"], frozen_sha)
        source_read_target = AuthorityTarget("context_source_read", stream, source.reference(), (), review,
            classification_target_sha256_for(source.reference(), (), graph, policy, prior,
                                              source_context_current),
            graph, prior, checkpoint.report_set_sha256, policy, (source_scope,), state["event_revision"], frozen_sha,
            "delegation-1", 7, source_context_current)
        source_op = "read-frozen-source"
        source_read_sha = authority_operation_sha256(source_read_target, "context_source_read", source_identity)
        source_read_receipt = provider.sign(fixture._receipt(source_read_target, "read-source-receipt"),
                                            "host:user-42", source_op, source_read_sha)
        source_request = {"stream": stream, "source_id": source.id, "revision_sha256": frozen_sha,
                          "target": source_read_target.to_claim(), "operation_id": source_op, "receipt": source_read_receipt}
        import io
        from ub_execute.mcp import serve
        source_rpc = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": "context_source_read", "arguments": {"request": source_request}}}
        initialize_rpc = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        with patch.object(provider, "admit_profile_artifact_access", side_effect=one_use_artifact_lease):
            source_result = call(runtime, "context_source_read", {"request": source_request})
            self.assertEqual(raw.decode(), source_result["content"])
            source_sink = io.StringIO()
            serve(runtime, io.StringIO(json.dumps(initialize_rpc) + "\n" + json.dumps(source_rpc) + "\n"), source_sink)
            self.assertEqual(raw.decode(), json.loads(source_sink.getvalue().splitlines()[1])["result"]["structuredContent"]["content"])
        with self.assertRaises(Exception):
            call(runtime, "context_source_read", {"request": {**source_request, "source_id": "other"}})
        with patch.object(verifier, "read_profile_artifact", return_value=b"tampered"):
            with self.assertRaises(Exception):
                call(runtime, "context_source_read", {"request": source_request})
        with patch.object(verifier, "read_profile_artifact", side_effect=PermissionError("denied")):
            with self.assertRaises(Exception):
                call(runtime, "context_source_read", {"request": source_request})
        original_read = verifier.read_profile_artifact

        def revoke_during_source_read(*args, **kwargs):
            content = original_read(*args, **kwargs)
            fixture.store.revoke_authority_receipt("read-source-receipt")
            return content

        with patch.object(verifier, "read_profile_artifact", side_effect=revoke_during_source_read):
            with self.assertRaises(Exception):
                call(runtime, "context_source_read", {"request": source_request})
        packet = build_task_briefing(snapshot, task.id, revision_sha256=frozen_sha,
            policy=ContextDeliveryPolicyV1(page_bytes=1024, max_pages=1024))
        self.assertGreater(packet.total_pages, 1)
        for page in packet.pages:
            identity = {"stream": stream, "task_id": task.id, "revision_sha256": frozen_sha,
                        "packet_sha256": packet.packet_sha256, "page_index": page.index,
                        "page_bytes": 1024, "page_sha256": page.content_sha256}
            context = ClassificationContext((raw_identity,), target_snapshot_sha256({}), catalog.content_sha256, {},
                                            state["event_revision"], frozen_sha)
            scope = "context:page:" + hashlib.sha256(canonical_json(identity)).hexdigest()
            target_page = AuthorityTarget("context_page_read", stream, task.reference(), (source.reference(),), review,
                classification_target_sha256_for(task.reference(), (source.reference(),), graph, policy, prior, context),
                graph, prior, checkpoint.report_set_sha256, policy, (scope,), state["event_revision"], frozen_sha,
                "delegation-1", 7, context)
            op = f"page-{page.index}"
            op_sha = authority_operation_sha256(target_page, "context_page_read", identity)
            receipt = provider.sign(fixture._receipt(target_page, op + "-receipt"), "host:user-42", op, op_sha)
            request = {key: identity[key] for key in ("stream", "task_id", "revision_sha256", "packet_sha256", "page_index", "page_bytes")}
            request.update({"target": target_page.to_claim(), "operation_id": op, "receipt": receipt})
            result = call(runtime, "context_task_page", {"request": request})
            self.assertEqual(page.content_sha256, json.loads(json.dumps(result))["page_sha256"])
            if page.index == 0:
                from types import SimpleNamespace
                from ub_execute.context_bundle.index_sources import RepositoryIndexSourceLoader
                from ub_execute.context_bundle.partition_retrieval import PartitionedAdvisoryRetriever
                from ub_execute.context_bundle.retrieval import RetrievalNamespaceV1
                from ub_execute.context_bundle.host_index import _FencedRetriever

                namespace = RetrievalNamespaceV1("project", "bundle", "run", "a" * 64)
                profile = SimpleNamespace(sha256="c" * 64)
                client = SimpleNamespace(profile=profile)
                loader = object.__new__(RepositoryIndexSourceLoader)
                loader.planning = SimpleNamespace(stream=stream)
                loader.store = fixture.store
                loader.namespace = namespace
                child = object.__new__(_FencedRetriever)
                child.partition_sha256 = "d" * 64
                child.query = SimpleNamespace(namespace=namespace, generation_id="synthetic-generation")
                child.inner = SimpleNamespace(profile=profile, source_is_current=loader.source_is_current)
                runtime.context_partition_retriever = PartitionedAdvisoryRetriever(((child, object()),), client)
                advisory = {"qualification": "unsandboxed_unqualified", "evidence_eligible": False,
                    "repository_complete": False, "hits": [{"record_id": "ADVISORY-1", "text": "extra context"}]}
                combined_request = {"page": request, "query": {"namespace": namespace.__dict__,
                    "query": "extra context", "query_kind": "document"}}
                with patch.object(runtime, "context_retrieve_partitions_user_managed", return_value=advisory) as query_call:
                    combined = call(runtime, "context_task_page_with_advisory", {"request": combined_request})
                self.assertEqual(result, combined["task_page"])
                self.assertEqual(advisory, combined["advisory_context"])
                self.assertEqual(page.content_sha256, combined["task_page"]["page_sha256"])
                self.assertFalse(combined["evidence_eligible"])
                self.assertEqual("mixed_authorized_page_unqualified_advisory", combined["qualification"])
                self.assertEqual(64, len(combined["combined_content_sha256"]))
                query_call.assert_called_once_with(combined_request["query"])

                loader.planning.stream = stream + ":other"
                with patch.object(runtime, "context_retrieve_partitions_user_managed", return_value=advisory) as query_call:
                    with self.assertRaises(Exception):
                        call(runtime, "context_task_page_with_advisory", {"request": combined_request})
                    query_call.assert_not_called()
                loader.planning.stream = stream

                frozen_state = runtime._context_planning_state(stream)
                stale_state = {**frozen_state, "event_revision": frozen_state["event_revision"] + 1,
                               "event_head_sha256": "e" * 64}
                with patch.object(runtime, "_context_planning_state",
                                  side_effect=(frozen_state, frozen_state, stale_state)), \
                     patch.object(runtime, "context_retrieve_partitions_user_managed", return_value=advisory) as query_call:
                    with self.assertRaises(Exception):
                        call(runtime, "context_task_page_with_advisory", {"request": combined_request})
                    query_call.assert_called_once_with(combined_request["query"])
            with self.assertRaises(Exception):
                runtime.context_task_page({**request, "packet_sha256": "0" * 64})
            with self.assertRaises(Exception):
                runtime.context_task_page({**request, "revision_sha256": "0" * 64})
            bad = {**receipt, "host_signature": "invalid"}
            with self.assertRaises(Exception):
                runtime.context_task_page({**request, "receipt": bad})
        import io
        from ub_execute.mcp import serve
        output = io.StringIO()
        rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "context_task_page", "arguments": {"request": request}}}
        initialize = {"jsonrpc": "2.0", "id": 2, "method": "initialize",
                      "params": {"protocolVersion": "2025-11-25"}}
        serve(runtime, io.StringIO(json.dumps(initialize) + "\n" + json.dumps(rpc) + "\n"), output)
        self.assertEqual(page.content_sha256,
                         json.loads(output.getvalue().splitlines()[-1])["result"]["structuredContent"]["page_sha256"])

        from ub_execute.context_bundle.context import _page_refs
        from ub_execute.context_bundle.public_delivery import _hash
        witness_key = b"fixture-only-independent-delivery-key"

        class WitnessVerifier:
            historical_calls = 0

            def verify_delivery(self, witness, identity):
                signature = hmac.new(witness_key, canonical_json(identity), hashlib.sha256).hexdigest()
                if not isinstance(witness, dict) or not hmac.compare_digest(witness.get("signature", ""), signature):
                    raise ValueError("Invalid delivery witness.")
                return VerifiedPrincipal("host:user-42", "test-host")

            def verify_historical_delivery(self, witness, identity):
                self.historical_calls += 1
                return self.verify_delivery(witness, identity)

        witness_verifier = WitnessVerifier()
        runtime.context_delivery_verifier = witness_verifier
        base = {"run_id": "run-public", "stream": stream, "task_id": task.id,
                "revision_sha256": frozen_sha, "packet_sha256": packet.packet_sha256,
                "page_bytes": 1024, "principal_id": "host:user-42", "issuer": "test-host"}
        history_stream = "context-delivery:" + _hash(base)
        common = {key: base[key] for key in ("run_id", "stream", "task_id", "revision_sha256", "packet_sha256", "page_bytes")}

        def delivery_target(action, scope):
            head = fixture.store.read_head(history_stream)
            revision, digest = (0, None) if head is None else (head.revision, head.event_sha256)
            context = ClassificationContext((raw_identity,), target_snapshot_sha256({}), catalog.content_sha256, {}, revision, digest)
            return AuthorityTarget(action, history_stream, task.reference(), (source.reference(),), review,
                classification_target_sha256_for(task.reference(), (source.reference(),), graph, policy, prior, context),
                graph, prior, checkpoint.report_set_sha256, policy, (scope,), revision, digest, "delegation-1", 7, context)

        def readiness_request(op):
            target_read = delivery_target("context_readiness", "context:readiness:" + _hash(base))
            digest = authority_operation_sha256(target_read, "context_readiness", base)
            receipt = provider.sign(fixture._receipt(target_read, op + "-receipt"), "host:user-42", op, digest)
            return {**common, "target": target_read.to_claim(), "operation_id": op, "receipt": receipt}

        def readiness(op):
            return runtime.context_task_readiness(readiness_request(op))

        self.assertFalse(readiness("ready-before")["ready"])
        for delivered in packet.pages:
            identity = {**base, "page_index": delivered.index, "page_sha256": delivered.content_sha256}
            witness = {"signature": hmac.new(witness_key, canonical_json(identity), hashlib.sha256).hexdigest()}
            target_delivery = delivery_target("context_delivery", "context:delivery:" + _hash(identity))
            payload = {"schema": "task-context-supplied-v1", "task_id": task.id,
                "plan_revision": packet.plan_revision, "plan_sha256": packet.plan_sha256,
                "packet_sha256": packet.packet_sha256, "page_index": delivered.index,
                "page_sha256": delivered.content_sha256, "record_refs": [ref.to_mapping() for ref in _page_refs(delivered)],
                "delivery_identity": identity, "witness": witness}
            op = f"delivery-{delivered.index}"
            digest = authority_operation_sha256(target_delivery, "context_packet_supplied", payload)
            receipt = provider.sign(fixture._receipt(target_delivery, op + "-receipt"), "host:user-42", op, digest)
            delivery = {**common, "page_index": delivered.index, "target": target_delivery.to_claim(),
                        "operation_id": op, "receipt": receipt, "witness": witness}
            with self.assertRaises(Exception):
                runtime.context_task_delivery({**delivery, "witness": {"signature": "0" * 64}})
            if delivered.index == 0:
                class ExpiresBeforeCommit(WitnessVerifier):
                    calls = 0

                    def verify_delivery(self, supplied, supplied_identity):
                        self.calls += 1
                        if self.calls > 1:
                            raise ValueError("Witness expired before commit.")
                        return super().verify_delivery(supplied, supplied_identity)

                expired_op = "delivery-expired-before-commit"
                expired_receipt = provider.sign(fixture._receipt(target_delivery, expired_op + "-receipt"),
                    "host:user-42", expired_op, digest)
                runtime.context_delivery_verifier = ExpiresBeforeCommit()
                with self.assertRaises(Exception):
                    runtime.context_task_delivery({**delivery, "operation_id": expired_op,
                                                   "receipt": expired_receipt})
                self.assertIsNone(fixture.store.read_head(history_stream))

                lease_op = "delivery-lease-expires-during-witness"

                class LeaseExpiresDuringWitness(WitnessVerifier):
                    calls = 0

                    def verify_delivery(self, supplied, supplied_identity):
                        self.calls += 1
                        if self.calls > 1:
                            provider.leases[lease_op]["status"] = "expired"
                        return super().verify_delivery(supplied, supplied_identity)

                lease_receipt = provider.sign(fixture._receipt(target_delivery, lease_op + "-receipt"),
                    "host:user-42", lease_op, digest)
                runtime.context_delivery_verifier = LeaseExpiresDuringWitness()
                with self.assertRaises(Exception):
                    runtime.context_task_delivery({**delivery, "operation_id": lease_op, "receipt": lease_receipt})
                self.assertIsNone(fixture.store.read_head(history_stream))
                runtime.context_delivery_verifier = witness_verifier
                mutable_delivery = {**delivery, "witness": dict(witness)}
                acquire = provider.acquire_operation_lease

                def mutate_after_payload_snapshot(*args, **kwargs):
                    mutable_delivery["witness"]["signature"] = "0" * 64
                    return acquire(*args, **kwargs)

                with patch.object(provider, "acquire_operation_lease", side_effect=mutate_after_payload_snapshot):
                    runtime.context_task_delivery(mutable_delivery)
            else:
                runtime.context_task_delivery(delivery)
            if delivered.index < packet.total_pages - 1:
                self.assertFalse(readiness(f"ready-{delivered.index}")["ready"])
        self.assertTrue(readiness("ready-after")["ready"])
        self.assertGreater(witness_verifier.historical_calls, 0)

        source_history_stream = "context-source-delivery:" + _hash(base)

        def source_target(action, scope):
            head = fixture.store.read_head(source_history_stream)
            revision, head_sha = (0, None) if head is None else (head.revision, head.event_sha256)
            context = ClassificationContext((raw_identity,), target_snapshot_sha256({}), catalog.content_sha256,
                                            {}, revision, head_sha)
            return AuthorityTarget(action, source_history_stream, task.reference(), (source.reference(),), review,
                classification_target_sha256_for(task.reference(), (source.reference(),), graph, policy, prior, context),
                graph, prior, checkpoint.report_set_sha256, policy, (scope,), revision, head_sha,
                "delegation-1", 7, context)

        def full_readiness(op):
            target_read = source_target("context_source_readiness", "context:source-readiness:" + _hash(base))
            digest = authority_operation_sha256(target_read, "context_source_readiness", base)
            receipt = provider.sign(fixture._receipt(target_read, op + "-receipt"), "host:user-42", op, digest)
            source_part = {**common, "target": target_read.to_claim(), "operation_id": op, "receipt": receipt}
            return call(runtime, "context_task_delivery_readiness", {"request": {
                "page": readiness_request(op + "-pages"), "source": source_part}})

        before_source = full_readiness("full-before-source")
        self.assertFalse(before_source["ready"])
        self.assertEqual([source.id], before_source["required_source_ids"])
        self.assertIn("source_delivery:" + source.id, before_source["blockers"])
        source_identity = {**base, "source_ref": source.reference().to_mapping(),
                           "artifact_ref": json_value(source.body["raw_artifact_ref"])}
        source_witness = {"signature": hmac.new(witness_key, canonical_json(source_identity), hashlib.sha256).hexdigest()}
        source_delivery_target = source_target("context_source_delivery", "context:source-delivery:" + _hash(source_identity))
        source_delivery_payload = {"schema": "task-source-supplied-v1", "identity": source_identity, "witness": source_witness}
        source_delivery_op = "deliver-required-source"
        source_delivery_sha = authority_operation_sha256(source_delivery_target, "context_source_supplied", source_delivery_payload)
        source_delivery_receipt = provider.sign(fixture._receipt(source_delivery_target, source_delivery_op + "-receipt"),
                                                "host:user-42", source_delivery_op, source_delivery_sha)
        source_delivery = {**common, "source_id": source.id, "target": source_delivery_target.to_claim(),
                           "operation_id": source_delivery_op, "receipt": source_delivery_receipt, "witness": source_witness}
        with self.assertRaises(Exception):
            call(runtime, "context_task_source_delivery", {"request": {**source_delivery, "witness": {"signature": "0" * 64}}})
        with self.assertRaises(Exception):
            call(runtime, "context_task_source_delivery", {"request": {**source_delivery, "source_id": "unrelated-source"}})
        self.assertIsNone(fixture.store.read_head(source_history_stream))
        source_delivery_rpc = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "context_task_source_delivery", "arguments": {"request": source_delivery}}}
        delivery_sink = io.StringIO()
        serve(runtime, io.StringIO(json.dumps(initialize_rpc) + "\n" + json.dumps(source_delivery_rpc) + "\n"), delivery_sink)
        self.assertFalse(json.loads(delivery_sink.getvalue().splitlines()[1])["result"]["isError"])
        after_source = full_readiness("full-after-source")
        self.assertTrue(after_source["ready"], after_source)
        self.assertFalse(after_source["run_lifecycle_verified"])
        self.assertEqual([source.id], after_source["delivered_source_ids"])

        def revoke_during_readiness(*args, **kwargs):
            content = original_read(*args, **kwargs)
            fixture.store.revoke_authority_receipt(source_delivery_op + "-receipt")
            return content

        with patch.object(verifier, "read_profile_artifact", side_effect=revoke_during_readiness):
            with self.assertRaises(Exception):
                full_readiness("full-source-revoked-during-read")
        runtime.context_delivery_verifier = None
        with self.assertRaises(Exception):
            readiness("ready-without-host-witness")
        runtime.context_delivery_verifier = WitnessVerifier()
        from ub_execute.context_bundle.history import RuntimeHistory
        history = RuntimeHistory(fixture.store, history_stream)
        head = fixture.store.read_head(history_stream)
        history.append("context_packet_supplied", {"schema": "task-context-supplied-v1"},
                       expected_revision=head.revision, idempotency_key="unsigned-delivery")
        with self.assertRaisesRegex(Exception, "unauthenticated"):
            readiness("ready-with-unsigned-history")

        # Exercise the repository adapters with a captured Git baseline and
        # exact runtime lineage, then query the generation through Runtime.
        from test_bundle_baseline import TestCapturePolicy, TestProfileArtifactWriter
        import test_rapid_mlx_client as mock_mlx
        from ub_execute.context_bundle.baseline import capture_repository_baseline, read_repository_baseline
        from ub_execute.context_bundle.history import RuntimeHistory
        from ub_execute.context_bundle.index_sources import (IndexSourceBudget, RepositoryIndexSourceLoader, baseline_file_record,
            compose_repository_index, history_event_record)
        from ub_execute.context_bundle.rapid_mlx import RapidMlxEmbeddingClient
        from ub_execute.context_bundle.retrieval import RetrievalNamespaceV1, RetrievalPermitV1, RetrievalProfileV1
        from ub_execute.context_bundle.storage import ProfileArtifactBudgetV1
        repo = Path(fixture._temporary.name) / "repo"
        repo.mkdir()
        def git(*args):
            subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
        git("init", "-q")
        git("config", "user.email", "fixture@example.invalid")
        git("config", "user.name", "Fixture")
        (repo / "module.txt").write_text("Frozen repository source for search.\n")
        (repo / "extra.txt").write_text("A separate source for another partition.\n")
        git("add", "module.txt", "extra.txt")
        git("commit", "-qm", "fixture")
        artifact_access = TestProfileArtifactWriter(fixture.store)
        budget = ProfileArtifactBudgetV1("index-budget", "b" * 64, 1024 * 1024, "test")
        baseline = capture_repository_baseline(repo, fixture.store, artifact_access, budget, TestCapturePolicy(),
            baseline_id="baseline-public", operation_id="capture", idempotency_key="capture")
        captured = read_repository_baseline(fixture.store, artifact_access, baseline.manifest, budget, operation_id="read")
        history = RuntimeHistory(fixture.store, "runtime:public")
        history.initialize(expected_revision=0, idempotency_key="init", baseline_sha256=baseline.baseline_sha256,
            approved_bundle_sha256=snapshot.review_content_sha256, starting_tree_sha256=baseline.tree_sha256,
            payload={"project_id": "project-public", "run_id": "run-public"})
        history.append("diagnosis_recorded", {"note": "Historical search evidence."},
                       expected_revision=1, idempotency_key="diagnosis")
        history_view = history.traverse(target_revision=2)
        namespace = RetrievalNamespaceV1("project-public", ref.id, "run-public", baseline.baseline_sha256,
                                          history_view.head.digest)
        file_ref = baseline_file_record(baseline.baseline_sha256, captured.entries["module.txt"]).reference()
        history_ref = history_event_record(history_view.events[-1]).reference()
        profile = RetrievalProfileV1("test", "pinned-local-model", hashlib.sha256(b"weights").hexdigest(),
            hashlib.sha256(b"tokenizer").hexdigest(), hashlib.sha256(b"inference").hexdigest(),
            "l2_unit_v1", 3, "title: none | text: ", "task: code | query: ", "task: search | query: ",
            hashlib.sha256(b"chunker").hexdigest(), max_batch=2, timeout_ms=1000)
        mock_mlx.Handler.requests, mock_mlx.Handler.delay = [], 0
        mock_mlx.Handler.model_override, mock_mlx.Handler.vector_override, mock_mlx.Handler.trickle = None, None, False
        server = ThreadingHTTPServer(("127.0.0.1", 0), mock_mlx.Handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        embedder = RapidMlxEmbeddingClient(profile, host="127.0.0.1", port=server.server_port,
                                           attestor=mock_mlx.Attestor(profile, server))
        class Policy:
            allowed = True
            def require_source_view(inner, requested_namespace, baseline_ref, plan_stream, history_stream):
                if not inner.allowed or requested_namespace != namespace:
                    raise ValueError("Source view denied.")
                return True
            def require_indexable(inner, item):
                if not inner.allowed:
                    raise ValueError("Source policy denied access.")
        class Lease:
            lease_guarantee = "through_publish"
            def __init__(inner, req, selected_profile):
                inner.request, inner.profile = req, selected_profile
            def __enter__(inner): return inner
            def __exit__(inner, *args): pass
            def check(inner, req, selected_profile):
                return inner.request == req and inner.profile == selected_profile and policy_gate.allowed
        class BuildAuthority:
            def authorize_index(inner, req, selected_profile):
                if req.namespace != namespace: return None
                return Lease(req, selected_profile)
        class Admission:
            def require_admitted(inner, selected_profile, generation):
                if selected_profile != profile: raise ValueError("Profile denied.")
        class SearchAuthority:
            def authorize(inner, req):
                if req.namespace != namespace: raise ValueError("Namespace denied.")
                return RetrievalPermitV1(namespace, req.generation_id,
                    frozenset({"exact", "fts5", "dense"}), 100, time.monotonic() + 60)
        policy_gate = Policy()
        builder, retriever, loader = compose_repository_index(
            state_directory=Path(fixture._temporary.name) / "index.sqlite", namespace=namespace,
            store=fixture.store, baseline=baseline, artifact_reader=artifact_access, artifact_budget=budget,
            planning_verifier=verifier, planning_stream=stream, planning_validation_inputs=validation,
            runtime_history=history, source_budget=IndexSourceBudget(), source_policy=policy_gate,
            build_authorizer=BuildAuthority(), profile=profile, embedder=embedder,
            profile_admission=Admission(), retrieval_authorizer=SearchAuthority())
        runtime.context_index_builder, runtime.context_retriever = builder, retriever
        request = {"namespace": namespace.__dict__, "source_refs": [
            file_ref.to_mapping(), task.reference().to_mapping(), history_ref.to_mapping()],
            "expected_active_generation": None}
        built = runtime.context_index_build(request)
        query = {"namespace": namespace.__dict__, "generation_id": built["generation_id"],
                 "query": "repository source", "query_kind": "document", "require_semantic": True}
        found = runtime.context_retrieve(query)
        self.assertEqual("hybrid", found["retrieval_mode"])
        self.assertEqual({file_ref.id, task.id, history_ref.id}, {hit["record_id"] for hit in found["hits"]})
        from ub_execute.context_bundle.retrieval import IndexBuildRequestV1
        chunk_loader = RepositoryIndexSourceLoader(namespace=namespace, store=fixture.store, baseline=baseline,
            artifact_reader=artifact_access, artifact_budget=budget, planning_verifier=verifier,
            planning_stream=stream, planning_validation_inputs=validation, runtime_history=history,
            source_budget=IndexSourceBudget(), source_policy=policy_gate, repository_chunk_bytes=16)
        chunked = tuple(item for item in chunk_loader._verified_inputs()
                        if item.ref.kind == "repository_file_chunk" and item.source_anchor.startswith("module.txt@"))
        self.assertGreater(len(chunked), 1)
        self.assertEqual((repo / "module.txt").read_bytes(), b"".join(item.text.encode() for item in chunked))
        self.assertEqual(chunked, chunk_loader.load_index_inputs(
            IndexBuildRequestV1(namespace, tuple(item.ref for item in chunked))))
        with self.assertRaisesRegex(Exception, "absent or differs"):
            chunk_loader.load_index_inputs(IndexBuildRequestV1(namespace, (file_ref,)))
        partition_loader = RepositoryIndexSourceLoader(namespace=namespace, store=fixture.store, baseline=baseline,
            artifact_reader=artifact_access, artifact_budget=budget, planning_verifier=verifier,
            planning_stream=stream, planning_validation_inputs=validation, runtime_history=history,
            source_budget=IndexSourceBudget(), source_policy=policy_gate, repository_chunk_bytes=16,
            repository_partition_paths=("module.txt",))
        artifact_access.operations.clear()
        partition_rows = partition_loader._verified_inputs()
        self.assertEqual(chunked, tuple(item for item in partition_rows if item.ref.kind == "repository_file_chunk"))
        self.assertFalse(any(":raw:extra.txt" in operation for operation in artifact_access.operations))
        from dataclasses import asdict
        from ub_execute.context_bundle.baseline import read_repository_baseline_inventory
        from ub_execute.context_bundle.index_sources import plan_repository_partitions
        inventory = read_repository_baseline_inventory(fixture.store, artifact_access, baseline.manifest,
            budget, operation_id="partition-plan")
        plans = plan_repository_partitions(inventory, chunk_bytes=16, max_sources=256,
            max_bytes=2 * 1024 * 1024, reserved_sources=252)
        plan_config = {"partitions": [asdict(item) for item in plans], "reserved_sources": 252, "reserved_bytes": 0}
        for item in plan_config["partitions"]:
            item["paths"] = list(item["paths"])
        checked_loader = RepositoryIndexSourceLoader(namespace=namespace, store=fixture.store, baseline=baseline,
            artifact_reader=artifact_access, artifact_budget=budget, planning_verifier=verifier,
            planning_stream=stream, planning_validation_inputs=validation, runtime_history=history,
            source_budget=IndexSourceBudget(), source_policy=policy_gate, repository_chunk_bytes=16,
            repository_partition_paths=("module.txt",), repository_partition_plan=plan_config)
        self.assertEqual(partition_rows, checked_loader._verified_inputs())
        checked_loader.repository_partition_plan = (tuple(plans[:-1]), 252, 0)
        artifact_access.operations.clear()
        with self.assertRaisesRegex(Exception, "does not match"):
            checked_loader._verified_inputs()
        self.assertFalse(any(":raw:" in operation for operation in artifact_access.operations))
        checked_loader.repository_partition_plan = (tuple(plans), 252, 0)
        checked_loader.repository_partition_paths = ("extra.txt", "module.txt")
        artifact_access.operations.clear()
        with self.assertRaisesRegex(Exception, "not in the verified partition plan"):
            checked_loader._verified_inputs()
        self.assertFalse(any(":raw:" in operation for operation in artifact_access.operations))
        requests_before = len(mock_mlx.Handler.requests)
        tight_builder, _, _ = compose_repository_index(
            state_directory=Path(fixture._temporary.name) / "tight-index.sqlite", namespace=namespace,
            store=fixture.store, baseline=baseline, artifact_reader=artifact_access, artifact_budget=budget,
            planning_verifier=verifier, planning_stream=stream, planning_validation_inputs=validation,
            runtime_history=history, source_budget=IndexSourceBudget(max_history_records=1), source_policy=policy_gate,
            build_authorizer=BuildAuthority(), profile=profile, embedder=embedder,
            profile_admission=Admission(), retrieval_authorizer=SearchAuthority())
        with self.assertRaisesRegex(Exception, "record or byte traversal bound"):
            tight_builder.build(IndexBuildRequestV1(namespace, (file_ref,)))
        self.assertEqual(requests_before, len(mock_mlx.Handler.requests))
        wrong_ref = replace(file_ref, content_sha256="f" * 64)
        with self.assertRaisesRegex(Exception, "absent or differs"):
            runtime.context_index_build({"namespace": namespace.__dict__,
                "source_refs": [wrong_ref.to_mapping()], "expected_active_generation": built["generation_id"]})
        self.assertEqual(requests_before, len(mock_mlx.Handler.requests))
        wrong_namespace = {**namespace.__dict__, "project_id": "other-project"}
        with self.assertRaises(Exception):
            runtime.context_index_build({"namespace": wrong_namespace,
                "source_refs": [file_ref.to_mapping()], "expected_active_generation": None})
        self.assertEqual(requests_before, len(mock_mlx.Handler.requests))
        policy_gate.allowed = False
        read_count = len(artifact_access.operations)
        with self.assertRaisesRegex(ValueError, "Source view denied"):
            loader.load_index_inputs(IndexBuildRequestV1(namespace, (file_ref,)))
        self.assertEqual(read_count, len(artifact_access.operations))
        with self.assertRaisesRegex(Exception, "stale source"):
            runtime.context_retrieve(query)
        policy_gate.allowed = True
        # A later runtime event invalidates the pinned overlay before search.
        history.append("diagnosis_recorded", {"note": "Later evidence."}, expected_revision=2, idempotency_key="later")
        with self.assertRaisesRegex(Exception, "stale source"):
            runtime.context_retrieve(query)


if __name__ == "__main__":
    unittest.main()
