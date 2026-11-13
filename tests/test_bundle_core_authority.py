import unittest
import tempfile
from pathlib import Path

from ub_execute.context_bundle.authority import AuthorityVerifier
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.storage import BundleStore


class HostVerifier:
    """Test host boundary. Production composition must supply its admitted verifier."""

    def __init__(self):
        self.admissions = []
        self.mode = None

    def verify_receipt(self, receipt):
        if receipt.get("host_signature") != "valid-signature":
            raise AuthorityError("The host receipt is not valid.")
        return VerifiedPrincipal(principal_id="host:user-42", issuer="test-host")

    def admit_current(self, receipt, expected, *, permission, operation_id):
        from ub_execute.context_bundle.authority import CurrentAdmission

        if receipt.get("host_signature") != "valid-signature":
            raise AuthorityError("The host receipt is not valid.")
        scope = ("other:scope",) if self.mode == "wrong_scope" else tuple(expected["scope"])
        target_sha = "f" * 64 if self.mode == "wrong_target" else __import__("ub_execute.context_bundle.identity", fromlist=["sha256_json"]).sha256_json(dict(expected))
        permission_value = "read" if self.mode in {"missing_write", "read_only"} else permission
        lease_guarantee = "before_callback_only" if self.mode == "short_lease" else "through_commit"
        delegation_id = "other-delegation" if self.mode == "stale_delegation" else receipt.get("delegation_id", "delegation-1")
        bound_operation = "other-operation" if self.mode == "wrong_operation" else operation_id
        lease_id = "" if self.mode == "missing_lease" else "lease:" + operation_id
        admission = CurrentAdmission(
            principal_id="host:user-42", issuer="test-host",
            receipt_id=receipt["receipt_id"], delegation_id=delegation_id,
            delegation_version=receipt.get("delegation_version", 7) + (1 if self.mode == "stale_version" else 0),
            delegation_status="revoked" if self.mode == "inactive_delegation" else "active", action=expected["action"],
            scope=scope, policy_sha256=expected["policy_sha256"],
            expected_parent_revision=expected.get("expected_parent_revision", 0),
            expected_state_head_sha256=expected.get("expected_state_head_sha256"),
            exact_target_sha256=target_sha,
            permission=permission_value, operation_id=bound_operation,
            lease_id=lease_id, lease_guarantee=lease_guarantee,
            expires_at=0 if self.mode == "expired" else 10**12,
        )
        self.admissions.append(admission)
        return admission


class DifferentPrincipalVerifier(HostVerifier):
    def admit_current(self, receipt, expected, *, permission, operation_id):
        from dataclasses import replace
        return replace(super().admit_current(receipt, expected, permission=permission, operation_id=operation_id), principal_id="host:user-99", issuer="other-host")


class MalformedPrincipalVerifier(HostVerifier):
    def admit_current(self, receipt, expected, *, permission, operation_id):
        from dataclasses import replace
        return replace(super().admit_current(receipt, expected, permission=permission, operation_id=operation_id), principal_id=42)


class PartialPrincipalVerifier(HostVerifier):
    def admit_current(self, receipt, expected, *, permission, operation_id):
        from dataclasses import replace
        return replace(super().admit_current(receipt, expected, permission=permission, operation_id=operation_id), issuer=" ")


class BundleAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.host = HostVerifier()
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.store_path = Path(self._temporary.name) / "bundle.sqlite3"
        self.authority = AuthorityVerifier(self.host, BundleStore(self.store_path))
        self.receipt = {
            "host_signature": "valid-signature",
            "principal_id": "attacker-claim",
            "action": "planning_freeze",
            "target": {"content_sha256": "a" * 64, "report_set_sha256": "b" * 64},
            "policy_sha256": "c" * 64,
            "scope": ["feature:example"],
            "expected_parent_revision": 3,
            "receipt_id": "host-receipt-1",
        }
        self.expected = {
            "action": "planning_freeze",
            "target": {"content_sha256": "a" * 64, "report_set_sha256": "b" * 64},
            "policy_sha256": "c" * 64,
            "scope": ["feature:example"],
            "expected_parent_revision": 3,
        }

    def test_admitted_host_principal_overrides_caller_claim(self):
        grant = self.authority.verify(self.receipt, self.expected, idempotency_key="op-1")
        self.assertEqual("host:user-42", grant.principal_id)
        self.assertNotEqual(self.receipt["principal_id"], grant.principal_id)

    def test_missing_forged_revoked_stale_and_retargeted_receipts_fail(self):
        for receipt in (None, {**self.receipt, "host_signature": "forged"}):
            with self.subTest(receipt=receipt), self.assertRaises(AuthorityError):
                self.authority.verify(receipt, self.expected, idempotency_key="op-x")
        self.authority.revoke("host-receipt-1")
        with self.assertRaises(AuthorityError):
            self.authority.verify(self.receipt, self.expected, idempotency_key="op-y")

        stale = AuthorityVerifier(self.host, BundleStore(self.store_path))
        with self.assertRaises(AuthorityError):
            stale.verify(self.receipt, {**self.expected, "expected_parent_revision": 4}, idempotency_key="op-z")
        with self.assertRaises(AuthorityError):
            stale.verify(self.receipt, {**self.expected, "target": {"content_sha256": "d" * 64}}, idempotency_key="op-q")

    def test_exact_idempotent_retry_reuses_grant_but_changed_operation_fails(self):
        first = self.authority.verify(self.receipt, self.expected, idempotency_key="op-1")
        retry = self.authority.verify(self.receipt, self.expected, idempotency_key="op-1")
        self.assertEqual(("write", False), (first.permission, first.replayed))
        self.assertEqual(("read", True), (retry.permission, retry.replayed))
        self.assertEqual(first.request_digest, retry.request_digest)
        with self.assertRaises(AuthorityError):
            self.authority.verify(self.receipt, {**self.expected, "action": "task_adjust"}, idempotency_key="op-1")

    def test_verifier_cannot_be_selected_in_receipt_data(self):
        receipt = {**self.receipt, "verifier": {"principal_id": "admin", "verified": True}}
        grant = self.authority.verify(receipt, self.expected, idempotency_key="op-1")
        self.assertEqual("host:user-42", grant.principal_id)

    def test_idempotency_key_cannot_reuse_grant_for_another_principal(self):
        self.authority.verify(self.receipt, self.expected, idempotency_key="principal-bound")
        other = AuthorityVerifier(DifferentPrincipalVerifier(), BundleStore(self.store_path))
        with self.assertRaises(AuthorityError):
            other.verify(self.receipt, self.expected, idempotency_key="principal-bound")

    def test_empty_expected_target_cannot_authorize_operation(self):
        with self.assertRaises(AuthorityError):
            self.authority.verify(self.receipt, {}, idempotency_key="empty-target")

    def test_durable_grant_retry_and_revocation_survive_new_instances(self):
        with tempfile.TemporaryDirectory() as directory:
            store_path = Path(directory) / "bundle.sqlite3"
            first = AuthorityVerifier(self.host, BundleStore(store_path))
            grant = first.verify(self.receipt, self.expected, idempotency_key="durable-op")
            second = AuthorityVerifier(self.host, BundleStore(store_path))
            retry = second.verify(self.receipt, self.expected, idempotency_key="durable-op")
            self.assertEqual(grant.request_digest, retry.request_digest)
            self.assertEqual(("read", True), (retry.permission, retry.replayed))
            second.revoke("host-receipt-1")
            third = AuthorityVerifier(self.host, BundleStore(store_path))
            with self.assertRaises(AuthorityError):
                third.verify(self.receipt, self.expected, idempotency_key="durable-op")

    def test_expected_authority_contract_rejects_each_missing_or_malformed_binding(self):
        variants = (
            {**self.expected, "action": " "},
            {**self.expected, "policy_sha256": "not-a-sha"},
            {**self.expected, "target": {"content_sha256": "bad", "report_set_sha256": "b" * 64}},
            {**self.expected, "target": {"content_sha256": "a" * 64}},
            {**self.expected, "scope": []},
            {**self.expected, "expected_parent_revision": -1},
            {**self.expected, "expected_parent_revision": True},
            {key: value for key, value in self.expected.items() if key != "scope"},
        )
        for expected in variants:
            receipt = {**self.receipt, **expected}
            with self.subTest(expected=expected), self.assertRaises(AuthorityError):
                self.authority.verify(receipt, expected, idempotency_key="bad-contract")
        zero_parent = {**self.expected, "expected_parent_revision": 0}
        zero_receipt = {**self.receipt, "expected_parent_revision": 0}
        self.assertEqual("host:user-42", self.authority.verify(zero_receipt, zero_parent, idempotency_key="zero-parent").principal_id)

    def test_host_verifier_must_return_nonempty_string_identity_fields(self):
        for verifier in (MalformedPrincipalVerifier(), PartialPrincipalVerifier()):
            malformed = AuthorityVerifier(verifier, BundleStore(self.store_path))
            with self.subTest(verifier=verifier), self.assertRaises(AuthorityError):
                malformed.verify(self.receipt, self.expected, idempotency_key="malformed-principal")

    def test_missing_receipt_id_and_invalid_revocation_ids_fail_closed(self):
        receipt = {key: value for key, value in self.receipt.items() if key != "receipt_id"}
        with self.assertRaises(AuthorityError):
            self.authority.verify(receipt, self.expected, idempotency_key="missing-receipt-id")
        for receipt_id in (None, ""):
            with self.subTest(receipt_id=receipt_id), self.assertRaises(AuthorityError):
                self.authority.revoke(receipt_id)

    def test_scope_type_and_blank_members_are_rejected(self):
        for scope in ("feature:example", [" "]):
            expected = {**self.expected, "scope": scope}
            receipt = {**self.receipt, "scope": scope}
            with self.subTest(scope=scope), self.assertRaises(AuthorityError):
                self.authority.verify(receipt, expected, idempotency_key="bad-scope")

    def test_idempotency_key_and_receipt_id_guards_have_specific_errors(self):
        for key in (1, ""):
            with self.subTest(key=key), self.assertRaisesRegex(AuthorityError, "complete operation target and idempotency key"):
                self.authority.verify(self.receipt, self.expected, idempotency_key=key)
        missing_id = {key: value for key, value in self.receipt.items() if key != "receipt_id"}
        with self.assertRaisesRegex(AuthorityError, "host receipt has no stable ID"):
            self.authority.verify(missing_id, self.expected, idempotency_key="receipt-id-error")
        numeric_id = {**self.receipt, "receipt_id": 123}
        with self.assertRaisesRegex(AuthorityError, "host receipt has no stable ID"):
            self.authority.verify(numeric_id, self.expected, idempotency_key="receipt-id-type-error")

    def test_invalid_receipt_object_has_the_receipt_boundary_error(self):
        with self.assertRaisesRegex(AuthorityError, "An admitted host receipt is required"):
            self.authority.verify(["not", "a", "receipt"], self.expected, idempotency_key="bad-receipt-shape")

    def test_invalid_action_and_policy_are_rejected_before_exact_claim_comparison(self):
        invalid_targets = (
            ({**self.expected, "action": " "}, "expected authority action is invalid"),
            ({**self.expected, "policy_sha256": "bad"}, "expected policy identity must be a full SHA-256"),
        )
        for expected, message in invalid_targets:
            receipt = {**self.receipt, **expected}
            with self.subTest(message=message), self.assertRaisesRegex(AuthorityError, message):
                self.authority.verify(receipt, expected, idempotency_key="invalid-contract-exact")


class AtomicAuthorityTransitionTests(unittest.TestCase):
    def setUp(self):
        self.host = HostVerifier()
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.store = BundleStore(Path(self._temporary.name) / "authority.sqlite3")
        self.authority = AuthorityVerifier(self.host, self.store)

    def _target(self, action="planning_freeze"):
        from ub_execute.context_bundle.authority import AuthorityTarget
        from ub_execute.context_bundle.identity import classification_target_sha256_for

        target_ref = {"id": "B-1", "revision": 1, "kind": "bundle", "schema_version": 1, "content_sha256": "a" * 64}
        policy_sha = "c" * 64
        graph_sha = "e" * 64
        prior_sha = "d" * 64
        classification_sha = classification_target_sha256_for(target_ref, (), graph_sha, policy_sha, prior_sha)

        return AuthorityTarget(
            action=action,
            workflow_stream="workflow:" + action,
            target_record_ref=target_ref,
            source_record_refs=(),
            independent_intent_review_ref={"id": "REV-1", "revision": 1, "kind": "review", "schema_version": 1, "content_sha256": "b" * 64},
            classification_target_sha256=classification_sha,
            graph_binding_sha256=graph_sha,
            prior_manifest_sha256=prior_sha,
            report_set_sha256="e" * 64,
            policy_sha256=policy_sha,
            scope=("feature:example",),
            expected_parent_revision=0,
            expected_state_head_sha256=None,
            delegation_id="delegation-1",
            delegation_version=7,
        )

    def _receipt(self, target, receipt_id="receipt-atomic"):
        return {
            "host_signature": "valid-signature", "receipt_id": receipt_id,
            "action": target.action, "target": target.to_claim(),
            "policy_sha256": target.policy_sha256, "scope": list(target.scope),
            "expected_parent_revision": target.expected_parent_revision,
            "expected_state_head_sha256": target.expected_state_head_sha256,
            "delegation_id": target.delegation_id, "delegation_version": 7,
            "workflow_stream": target.workflow_stream,
            "report_set_sha256": target.report_set_sha256,
            "classification_target_sha256": target.classification_target_sha256,
            "graph_binding_sha256": target.graph_binding_sha256,
            "prior_manifest_sha256": target.prior_manifest_sha256,
            "independent_intent_review_ref": dict(target.independent_intent_review_ref),
            "source_record_refs": [dict(item) for item in target.source_record_refs],
        }

    def test_atomic_transition_persists_grant_event_and_head_and_exact_retry_reads(self):
        target = self._target()
        receipt = self._receipt(target)
        first = self.authority.commit_transition(
            receipt, target, idempotency_key="freeze-1", event_type="planning_frozen",
            payload={"bundle_sha256": "e" * 64},
            state_writes=(("context-v1", "frozen_bundle", {"sha256": "e" * 64}),),
        )
        self.assertEqual(1, first.head.revision)
        self.assertFalse(first.replayed)
        self.assertEqual({"sha256": "e" * 64}, self.store.read_context_state("context-v1", "frozen_bundle"))
        replay = self.authority.commit_transition(
            receipt, target, idempotency_key="freeze-1", event_type="planning_frozen",
            payload={"bundle_sha256": "e" * 64},
            state_writes=(("context-v1", "frozen_bundle", {"sha256": "e" * 64}),),
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(first.event.event_sha256, replay.event.event_sha256)
        self.assertEqual(1, len(self.store.events("workflow:planning_freeze")))
        for changed in (
            self._receipt(target, "different-receipt"),
            {**receipt, "principal_id": "claimed-admin"},
            {**receipt, "target": {**target.to_claim(), "target_record_ref": {"id": "other"}}},
        ):
            with self.subTest(receipt=changed), self.assertRaises(AuthorityError):
                self.authority.commit_transition(
                    changed, target, idempotency_key="freeze-1", event_type="planning_frozen",
                    payload={"bundle_sha256": "e" * 64},
                )

    def test_transition_rechecks_revocation_and_one_current_parent_wins(self):
        target = self._target("task_review")
        receipt = self._receipt(target)
        result = self.authority.commit_transition(
            receipt, target, idempotency_key="review-1", event_type="reviewed", payload={"ok": True},
        )
        self.assertEqual(1, result.head.revision)
        self.authority.revoke(receipt["receipt_id"])
        with self.assertRaises(AuthorityError):
            self.authority.commit_transition(
                receipt, target, idempotency_key="review-1", event_type="reviewed", payload={"ok": True},
            )
        with self.assertRaises(AuthorityError):
            self.authority.commit_transition(
                receipt, target, idempotency_key="review-2", event_type="reviewed", payload={"ok": True},
            )

    def test_committed_transition_rejects_changed_payload_without_second_event(self):
        target = self._target("task_check")
        receipt = self._receipt(target)
        self.authority.commit_transition(
            receipt, target, idempotency_key="check-1", event_type="checked", payload={"result": "pass"},
        )
        with self.assertRaises(AuthorityError):
            self.authority.commit_transition(
                receipt, target, idempotency_key="check-1", event_type="checked", payload={"result": "fail"},
            )
        self.assertEqual(1, len(self.store.events("workflow:task_check")))

    def test_new_operation_with_stale_parent_is_atomic_and_does_not_leave_a_grant(self):
        target = self._target("task_review")
        first_receipt = self._receipt(target, "receipt-first")
        committed = self.authority.commit_transition(
            first_receipt, target, idempotency_key="review-first", event_type="reviewed", payload={"version": 1},
        )
        stale = self._target("task_review")
        second_receipt = self._receipt(stale, "receipt-stale")
        with self.assertRaises(AuthorityError):
            self.authority.commit_transition(
                second_receipt, stale, idempotency_key="review-stale", event_type="reviewed", payload={"version": 2},
            )
        self.assertEqual(committed.head, self.store.read_head("workflow:task_review"))
        self.assertIsNone(self.store.authority_grant("review-stale"))
        self.assertEqual(1, len(self.store.events("workflow:task_review")))

    def test_exact_target_request_rejects_a_different_current_principal(self):
        target = self._target("planning_freeze")
        receipt = self._receipt(target, "receipt-principal")
        first = self.authority.commit_transition(
            receipt, target, idempotency_key="principal-key", event_type="frozen", payload={"v": 1},
        )
        other = AuthorityVerifier(DifferentPrincipalVerifier(), self.store)
        with self.assertRaises(AuthorityError):
            other.commit_transition(
                receipt, target, idempotency_key="principal-key", event_type="frozen", payload={"v": 1},
            )
        self.assertEqual(1, len(self.store.events("workflow:planning_freeze")))

    def test_current_admission_binds_permission_lease_delegation_and_exact_workflow_stream(self):
        target = self._target("task_review")
        receipt = self._receipt(target)
        first = self.authority.commit_transition(
            receipt, target, idempotency_key="current-lease", event_type="reviewed", payload={"ok": True},
        )
        self.assertEqual("workflow:task_review", first.event.stream)
        self.assertEqual("write", self.host.admissions[-1].permission)
        retry = self.authority.commit_transition(
            receipt, target, idempotency_key="current-lease", event_type="reviewed", payload={"ok": True},
        )
        self.assertTrue(retry.replayed)
        self.assertEqual("read", self.host.admissions[-1].permission)
        self.assertEqual(first.event.event_sha256, retry.event.event_sha256)

    def test_authority_target_recursively_copies_all_reference_mappings(self):
        target = self._target()
        source = {"id": "SRC-1", "revision": 1, "kind": "source", "schema_version": 1, "content_sha256": "f" * 64}
        from dataclasses import replace
        copied = replace(target, source_record_refs=(source,))
        source["id"] = "MUTATED"
        self.assertEqual("SRC-1", copied.to_claim()["source_record_refs"][0]["id"])
        with self.assertRaises(TypeError):
            copied.source_record_refs[0]["id"] = "forbidden"

    def test_stale_delegation_version_or_missing_write_permission_rejects_without_transition(self):
        target = self._target("task_review")
        receipt = self._receipt(target)
        for mode in ("stale_version", "stale_delegation", "missing_write", "read_only", "wrong_scope", "wrong_target", "short_lease", "missing_lease", "wrong_operation", "expired", "inactive_delegation"):
            self.host.mode = mode
            with self.subTest(mode=mode), self.assertRaises(AuthorityError):
                self.authority.commit_transition(
                    receipt, target, idempotency_key="denied-" + mode, event_type="reviewed", payload={"ok": True},
                )
            self.assertIsNone(self.store.authority_grant("denied-" + mode))
            self.assertEqual([], self.store.events(target.workflow_stream))
        self.host.mode = None

    def test_changed_report_set_or_stream_is_not_an_exact_retry(self):
        target = self._target("task_review")
        receipt = self._receipt(target)
        self.authority.commit_transition(receipt, target, idempotency_key="bound-target", event_type="reviewed", payload={"ok": True})
        for changed in (
            self._target_variant(target, report_set_sha256="f" * 64),
            self._target_variant(target, workflow_stream="workflow:other"),
            self._target_variant(target, delegation_version=8),
        ):
            with self.subTest(target=changed), self.assertRaises(AuthorityError):
                self.authority.commit_transition(receipt, changed, idempotency_key="bound-target", event_type="reviewed", payload={"ok": True})

    def test_store_loaded_current_review_proof_authorizes_informative_root_only(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge, classification_target_sha256_for, graph_binding_sha256

        source = CanonicalRecord("SRC-1", 1, "source", 1, {"authority": {"decision_status": "approved"}, "locator": "spec.md#req"})
        requirement = CanonicalRecord("REQ-1", 1, "requirement", 1, {
            "obligation": "informative", "source_refs": ["SRC-1"],
        })
        edge = GraphEdge("requirement.source_refs.v1", requirement.reference(), source.reference(), {})
        target = self._target("classification_amendment")
        from dataclasses import replace
        source_ref = {"id": source.id, "revision": source.revision, "kind": source.kind,
                      "schema_version": source.schema_version, "content_sha256": source.content_sha256}
        requirement_ref = {"id": requirement.id, "revision": requirement.revision, "kind": requirement.kind,
                           "schema_version": requirement.schema_version, "content_sha256": requirement.content_sha256}
        first_graph_sha = graph_binding_sha256((source, requirement), (edge,))
        first_classification_sha = classification_target_sha256_for(
            requirement_ref, (source_ref,), first_graph_sha, target.policy_sha256, target.prior_manifest_sha256,
        )
        target = replace(
            target, workflow_stream="workflow:classification_amendment",
            target_record_ref=requirement_ref, source_record_refs=(source_ref,),
            graph_binding_sha256=first_graph_sha, classification_target_sha256=first_classification_sha,
        )
        receipt = self._receipt(target, "classification-receipt")
        payload = {
            "record_ref": dict(target.target_record_ref),
            "classification_target_sha256": target.classification_target_sha256,
            "graph_binding_sha256": target.graph_binding_sha256,
            "policy_sha256": target.policy_sha256, "report_set_sha256": target.report_set_sha256,
            "prior_manifest_sha256": target.prior_manifest_sha256,
            "independent_intent_review_ref": dict(target.independent_intent_review_ref),
        }
        self.authority.commit_transition(
            receipt, target, idempotency_key="classification-proof", event_type="classification_amended", payload=payload,
        )
        index = AuthorityVerifier(self.host, BundleStore(self.store.path)).load_verified_authority_index(policy_sha256=target.policy_sha256)
        result = validate_graph_bundle((source, requirement), (edge,), mode="canonical", authority_index=index)
        self.assertTrue(result.valid, result.findings)
        self.assertNotIn("REQ-1", result.obligations.required_ids)

        required_parent = CanonicalRecord("REQ-2", 1, "requirement", 1, {
            "criterion_ids": ["AC-2"], "source_refs": ["SRC-1"],
        })
        criterion = CanonicalRecord("AC-2", 1, "acceptance_criterion", 1, {
            "obligation": "informative", "requirement_ids": ["REQ-2"],
            "scenario_ids": ["SC-2"], "accountable_task": "TASK-2",
        })
        scenario = CanonicalRecord("SC-2", 1, "scenario", 1, {"criterion_ids": ["AC-2"], "applicability": {}})
        task = CanonicalRecord("TASK-2", 1, "task", 1, {"requirement_ids": ["REQ-2"], "criterion_ids": ["AC-2"], "depends_on": []})
        refs = {item.id: item.reference() for item in (source, required_parent, criterion, scenario, task)}
        graph_edges = (
            GraphEdge("requirement.source_refs.v1", refs["REQ-2"], refs["SRC-1"], {}),
            GraphEdge("requirement.criterion_ids.v1", refs["REQ-2"], refs["AC-2"], {}),
            GraphEdge("criterion.requirement_ids.v1", refs["AC-2"], refs["REQ-2"], {}),
            GraphEdge("criterion.scenario_ids.v1", refs["AC-2"], refs["SC-2"], {}),
            GraphEdge("criterion.accountable_task.v1", refs["AC-2"], refs["TASK-2"], {}),
            GraphEdge("scenario.criterion_ids.v1", refs["SC-2"], refs["AC-2"], {}),
            GraphEdge("task.requirement_ids.v1", refs["TASK-2"], refs["REQ-2"], {}),
            GraphEdge("task.criterion_ids.v1", refs["TASK-2"], refs["AC-2"], {}),
        )
        second_graph_sha = graph_binding_sha256((source, required_parent, criterion, scenario, task), graph_edges)
        criterion_ref = {"id": criterion.id, "revision": criterion.revision, "kind": criterion.kind,
                         "schema_version": criterion.schema_version, "content_sha256": criterion.content_sha256}
        source_ref = {"id": source.id, "revision": source.revision, "kind": source.kind,
                      "schema_version": source.schema_version, "content_sha256": source.content_sha256}
        second_classification_sha = classification_target_sha256_for(
            criterion_ref, (source_ref,), second_graph_sha, target.policy_sha256, target.prior_manifest_sha256,
        )
        parent_target = replace(
            target, action="classification_amendment", workflow_stream="workflow:classification_child",
            target_record_ref=criterion_ref, source_record_refs=(source_ref,),
            graph_binding_sha256=second_graph_sha, classification_target_sha256=second_classification_sha,
        )
        parent_receipt = self._receipt(parent_target, "child-classification")
        child_payload = {**payload, "record_ref": dict(parent_target.target_record_ref),
                         "classification_target_sha256": parent_target.classification_target_sha256,
                         "graph_binding_sha256": parent_target.graph_binding_sha256}
        self.authority.commit_transition(
            parent_receipt, parent_target, idempotency_key="child-classification-proof",
            event_type="classification_amended", payload=child_payload,
        )
        fresh_index = self.authority.load_verified_authority_index(policy_sha256=target.policy_sha256)
        inherited = validate_graph_bundle(
            (source, required_parent, criterion, scenario, task), graph_edges,
            mode="canonical", authority_index=fresh_index,
        )
        self.assertIn("inherited_obligation", {finding.code for finding in inherited.findings})
        self.assertIn("REQ-2", inherited.obligations.required_ids)

    @staticmethod
    def _target_variant(target, **changes):
        from dataclasses import replace
        return replace(target, **changes)


if __name__ == "__main__":
    unittest.main()
