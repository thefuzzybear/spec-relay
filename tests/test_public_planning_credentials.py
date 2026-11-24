"""Public planning lifecycle with independently keyed test identities."""

import hashlib
import hmac
import json
import unittest
from dataclasses import replace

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
            state = runtime.context_planning_state(stream)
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
                         runtime.context_planning_snapshot(stream)["review_content_sha256"])
        self.assertTrue(runtime.context_planning_state(stream)["frozen"])
        briefing = runtime.context_task_briefing(stream, task.id, "b" * 64)
        self.assertEqual(task.id, json.loads(json.dumps(briefing))["task_id"])
        self.assertTrue(briefing["required_complete"])
        self.assertIn(source.id, briefing["required_record_ids"])


if __name__ == "__main__":
    unittest.main()
