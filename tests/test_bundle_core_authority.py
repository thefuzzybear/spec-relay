import unittest
import tempfile
import sqlite3
from pathlib import Path

from ub_execute.context_bundle.authority import AuthorityVerifier
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.storage import BundleStore


class HostVerifier:
    """Test host boundary. Production composition must supply its admitted verifier."""

    def __init__(self):
        self.admissions = []
        self.mode = None

    def verify_receipt(self, receipt):
        from ub_execute.context_bundle.authority import VerifiedPrincipal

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
        if self.mode == "deny_read" and permission == "read":
            permission_value = "write"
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

    def admit_historical_read(self, expected, *, operation_id, historical_result):
        from ub_execute.context_bundle.authority import CurrentAdmission
        from ub_execute.context_bundle.identity import sha256_json

        read_id = "current-read:" + operation_id
        principal = "host:user-99" if self.mode == "read_wrong_principal" else "host:user-42"
        issuer = "other-host" if self.mode == "read_wrong_issuer" else "test-host"
        scope = ("other:scope",) if self.mode == "read_wrong_scope" else tuple(expected["scope"])
        admission = CurrentAdmission(
            principal_id=principal, issuer=issuer, receipt_id=read_id,
            delegation_id="read-delegation", delegation_version=2,
            delegation_status="active", action=expected["action"], scope=scope,
            policy_sha256=expected["policy_sha256"],
            expected_parent_revision=expected["expected_parent_revision"],
            expected_state_head_sha256=expected["expected_state_head_sha256"],
            exact_target_sha256=sha256_json(dict(expected)),
            permission="write" if self.mode == "deny_read" else "read",
            operation_id=operation_id, lease_id="read-lease:" + operation_id,
            lease_guarantee="through_commit", expires_at=0 if self.mode == "read_expired" else 10**12,
        )
        self.admissions.append(admission)
        return admission


class DifferentPrincipalVerifier(HostVerifier):
    def admit_current(self, receipt, expected, *, permission, operation_id):
        from dataclasses import replace
        return replace(super().admit_current(receipt, expected, permission=permission, operation_id=operation_id), principal_id="host:user-99", issuer="other-host")


class DifferentIssuerVerifier(HostVerifier):
    def admit_current(self, receipt, expected, *, permission, operation_id):
        from dataclasses import replace
        return replace(super().admit_current(receipt, expected, permission=permission, operation_id=operation_id), issuer="other-host")


class MalformedPrincipalVerifier(HostVerifier):
    def admit_current(self, receipt, expected, *, permission, operation_id):
        from dataclasses import replace
        return replace(super().admit_current(receipt, expected, permission=permission, operation_id=operation_id), principal_id=42)


class PartialPrincipalVerifier(HostVerifier):
    def admit_current(self, receipt, expected, *, permission, operation_id):
        from dataclasses import replace
        return replace(super().admit_current(receipt, expected, permission=permission, operation_id=operation_id), issuer=" ")


class AlternatePrincipalVerifier(HostVerifier):
    def verify_receipt(self, receipt):
        from ub_execute.context_bundle.authority import VerifiedPrincipal

        if receipt.get("host_signature") != "signature-b":
            raise AuthorityError("The host receipt is not valid for principal B.")
        return VerifiedPrincipal("host:user-99", "test-host-b")

    def admit_current(self, receipt, expected, *, permission, operation_id):
        from dataclasses import replace

        if receipt.get("host_signature") != "signature-b":
            raise AuthorityError("No current delegation exists for this receipt.")
        base = super().admit_current(
            {**receipt, "host_signature": "valid-signature"}, expected,
            permission=permission, operation_id=operation_id,
        )
        return replace(base, principal_id="host:user-99", issuer="test-host-b")

    def admit_historical_read(self, expected, *, operation_id, historical_result):
        from dataclasses import replace
        current = super().admit_historical_read(expected, operation_id=operation_id, historical_result=historical_result)
        return replace(current, principal_id="host:user-99", issuer="test-host-b")


class BundleAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.host = HostVerifier()
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.store_path = Path(self._temporary.name) / "bundle.sqlite3"
        self.store = BundleStore(self.store_path)
        self.authority = AuthorityVerifier(self.host, self.store)
        self.expected = self._target()
        self.receipt = self._receipt(self.expected)

    def _target(self):
        from ub_execute.context_bundle.authority import AuthorityTarget
        from ub_execute.context_bundle.identity import RecordRef, classification_target_sha256_for
        target_ref = RecordRef("B-1", 1, "bundle", 1, "a" * 64)
        source_ref = RecordRef("SRC-0", 1, "source", 1, "f" * 64)
        review_ref = RecordRef("REV-1", 1, "review", 1, "b" * 64)
        graph_sha, policy_sha, prior_sha = "d" * 64, "c" * 64, "e" * 64
        return AuthorityTarget(
            "planning_freeze", "workflow:planning_freeze", target_ref, (source_ref,), review_ref,
            classification_target_sha256_for(target_ref, (source_ref,), graph_sha, policy_sha, prior_sha),
            graph_sha, prior_sha, "f" * 64, policy_sha, ("feature:example",), 0, None,
            "delegation-1", 7,
        )

    @staticmethod
    def _receipt(target):
        return {
            "host_signature": "valid-signature", "receipt_id": "host-receipt-1",
            "target": target.to_claim(), "action": target.action,
            "workflow_stream": target.workflow_stream, "policy_sha256": target.policy_sha256,
            "scope": list(target.scope), "expected_parent_revision": target.expected_parent_revision,
            "expected_state_head_sha256": target.expected_state_head_sha256,
            "delegation_id": target.delegation_id, "delegation_version": target.delegation_version,
            "classification_target_sha256": target.classification_target_sha256,
            "graph_binding_sha256": target.graph_binding_sha256,
            "report_set_sha256": target.report_set_sha256,
            "prior_manifest_sha256": target.prior_manifest_sha256,
            "independent_intent_review_ref": target.independent_intent_review_ref.to_mapping(),
            "source_record_refs": [item.to_mapping() for item in target.source_record_refs],
        }

    def test_typed_target_rejects_invalid_identity_fields(self):
        from dataclasses import replace
        invalid = (
            {"action": " "}, {"workflow_stream": ""}, {"report_set_sha256": "bad"},
            {"policy_sha256": "bad"}, {"scope": ()}, {"expected_parent_revision": True},
            {"expected_state_head_sha256": "bad"}, {"delegation_version": 0},
            {"target_record_ref": {"id": "unbound"}},
        )
        for change in invalid:
            with self.subTest(change=change), self.assertRaises((AuthorityError, ValidationError)):
                replace(self.expected, **change)

    def test_verification_uses_current_host_identity_and_never_creates_a_grant(self):
        claimed = {**self.receipt, "principal_id": "caller-claim"}
        with self.assertRaises(AuthorityError):
            self.authority.verify(claimed, self.expected, idempotency_key="self-asserted-principal")
        evidence = self.authority.verify(self.receipt, self.expected, idempotency_key="read-only")
        self.assertEqual(("host:user-42", "test-host", "read"),
                         (evidence.principal_id, evidence.issuer, evidence.permission))
        self.assertIsNone(self.store.authority_grant("read-only"))

    def test_receipt_shape_signature_and_target_bindings_fail_closed(self):
        for receipt in (None, ["not", "a", "receipt"],
                        {**self.receipt, "host_signature": "forged"},
                        {key: value for key, value in self.receipt.items() if key != "receipt_id"}):
            with self.subTest(receipt=receipt), self.assertRaises(AuthorityError):
                self.authority.verify(receipt, self.expected, idempotency_key="invalid-receipt")
        for field, value in (("action", "other"), ("workflow_stream", "workflow:other"),
                             ("policy_sha256", "0" * 64), ("scope", ["other"]),
                             ("delegation_version", 8)):
            with self.subTest(field=field), self.assertRaises(AuthorityError):
                self.authority.verify({**self.receipt, field: value}, self.expected,
                                      idempotency_key="changed-" + field)

    def test_authority_target_requires_pinned_review_and_source_relationships(self):
        from dataclasses import replace
        from ub_execute.context_bundle.identity import RecordRef

        wrong_review = RecordRef("SRC-9", 1, "source", 1, "1" * 64)
        duplicate_source = self.expected.source_record_refs[0]
        cases = (
            {"independent_intent_review_ref": wrong_review},
            {"source_record_refs": (duplicate_source, duplicate_source)},
            {"source_record_refs": (wrong_review,)},
            {"action": "classification_amendment", "source_record_refs": ()},
        )
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(AuthorityError):
                replace(self.expected, **changes)

    def test_untyped_target_invalid_host_admission_and_revocation_are_denied(self):
        with self.assertRaises(AuthorityError):
            self.authority.verify(self.receipt, {}, idempotency_key="untyped")
        for verifier in (DifferentPrincipalVerifier(), DifferentIssuerVerifier(), MalformedPrincipalVerifier(), PartialPrincipalVerifier()):
            authority = AuthorityVerifier(verifier, self.store)
            with self.subTest(verifier=verifier), self.assertRaises(AuthorityError):
                authority.verify(self.receipt, self.expected, idempotency_key="bad-provider")
        self.authority.revoke("host-receipt-1")
        reopened = AuthorityVerifier(self.host, BundleStore(self.store_path))
        with self.assertRaises(AuthorityError):
            reopened.verify(self.receipt, self.expected, idempotency_key="revoked-after-reopen")

    def test_idempotency_key_and_receipt_revocation_inputs_are_validated(self):
        for key in (1, ""):
            with self.subTest(key=key), self.assertRaises(AuthorityError):
                self.authority.verify(self.receipt, self.expected, idempotency_key=key)
        for receipt_id in (None, ""):
            with self.subTest(receipt_id=receipt_id), self.assertRaises(AuthorityError):
                self.authority.revoke(receipt_id)


class AtomicAuthorityTransitionTests(unittest.TestCase):
    def setUp(self):
        self.host = HostVerifier()
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.store = BundleStore(Path(self._temporary.name) / "authority.sqlite3")
        self.authority = AuthorityVerifier(self.host, self.store)

    def _target(self, action="planning_freeze"):
        from ub_execute.context_bundle.authority import AuthorityTarget
        from ub_execute.context_bundle.identity import RecordRef, classification_target_sha256_for

        target_ref = RecordRef("B-1", 1, "bundle", 1, "a" * 64)
        source_ref = RecordRef("SRC-0", 1, "source", 1, "f" * 64)
        policy_sha = "c" * 64
        graph_sha = "e" * 64
        prior_sha = "d" * 64
        classification_sha = classification_target_sha256_for(target_ref, (source_ref,), graph_sha, policy_sha, prior_sha)

        return AuthorityTarget(
            action=action,
            workflow_stream="workflow:" + action,
            target_record_ref=target_ref,
            source_record_refs=(source_ref,),
            independent_intent_review_ref=RecordRef("REV-1", 1, "review", 1, "b" * 64),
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
            "independent_intent_review_ref": target.independent_intent_review_ref.to_mapping(),
            "source_record_refs": [item.to_mapping() for item in target.source_record_refs],
        }

    def _commit(self, receipt, target, **kwargs):
        from ub_execute.context_bundle.authority import authority_operation_sha256

        receipt["operation_sha256"] = authority_operation_sha256(
            target, kwargs["event_type"], kwargs["payload"], kwargs.get("state_writes", ()),
        )
        return self.authority.commit_transition(receipt, target, **kwargs)

    def _state_write(self, key, value):
        from ub_execute.context_bundle.authority import StateWrite
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.identity import CanonicalRecord, canonical_json

        record = CanonicalRecord("STATE-" + key, 1, "bundle", 1, value)
        envelope = {
            "id": record.id, "revision": record.revision, "kind": record.kind,
            "schema_version": record.schema_version, "body": record.body,
        }
        content = canonical_json(envelope)
        digest = self.store.put_artifact(content, "application/json")
        return StateWrite("context-v1", key, record.reference(), ArtifactReference(digest, "application/json", len(content)))

    def test_atomic_transition_persists_grant_event_and_head_and_exact_retry_reads(self):
        target = self._target()
        receipt = self._receipt(target)
        state_write = self._state_write("frozen_bundle", {"sha256": "e" * 64})
        stored_value = state_write.to_tuple()[2]
        first = self._commit(
            receipt, target, idempotency_key="freeze-1", event_type="planning_frozen",
            payload={"bundle_sha256": "e" * 64},
            state_writes=(state_write,),
        )
        self.assertEqual(1, first.head.revision)
        self.assertFalse(first.replayed)
        self.assertEqual(stored_value, self.store.read_context_state("context-v1", "frozen_bundle"))
        replay = self._commit(
            receipt, target, idempotency_key="freeze-1", event_type="planning_frozen",
            payload={"bundle_sha256": "e" * 64},
            state_writes=(state_write,),
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(first.event.event_sha256, replay.event.event_sha256)
        self.assertEqual(1, len(self.store.events("workflow:planning_freeze")))
        index = AuthorityVerifier(self.host, BundleStore(self.store.path)).load_verified_authority_index(
            policy_sha256=target.policy_sha256,
        )
        self.assertEqual({}, dict(index.proofs))

    def test_authenticated_operation_digest_rejects_an_unapproved_canonical_write(self):
        from ub_execute.context_bundle.authority import authority_operation_sha256

        target = self._target("task_review")
        receipt = self._receipt(target)
        authorized = self._state_write("approved-state", {"value": "approved"})
        unrelated = self._state_write("unrelated-state", {"value": "unapproved"})
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "reviewed", {"ok": True}, (authorized,),
        )
        with self.assertRaises(AuthorityError):
            self.authority.commit_transition(
                receipt, target, idempotency_key="wrong-write", event_type="reviewed",
                payload={"ok": True}, state_writes=(unrelated,),
            )
        self.assertIsNone(self.store.authority_grant("wrong-write"))
        self.assertEqual([], self.store.events(target.workflow_stream))
        result = self.authority.commit_transition(
            receipt, target, idempotency_key="right-write", event_type="reviewed",
            payload={"ok": True}, state_writes=(authorized,),
        )
        self.assertEqual(1, result.head.revision)
        for changed in (
            self._receipt(target, "different-receipt"),
            {**receipt, "principal_id": "claimed-admin"},
            {**receipt, "target": {**target.to_claim(), "target_record_ref": {"id": "other"}}},
        ):
            with self.subTest(receipt=changed), self.assertRaises(AuthorityError):
                self._commit(
                    changed, target, idempotency_key="freeze-1", event_type="planning_frozen",
                    payload={"bundle_sha256": "e" * 64},
                )

    def test_transition_rechecks_revocation_and_one_current_parent_wins(self):
        target = self._target("task_review")
        receipt = self._receipt(target)
        result = self._commit(
            receipt, target, idempotency_key="review-1", event_type="reviewed", payload={"ok": True},
        )
        self.assertEqual(1, result.head.revision)
        self.authority.revoke(receipt["receipt_id"])
        replay = self._commit(
            receipt, target, idempotency_key="review-1", event_type="reviewed", payload={"ok": True},
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(result.event.event_sha256, replay.event.event_sha256)
        current_read_id = self.host.admissions[-1].receipt_id
        self.authority.revoke(current_read_id)
        with self.assertRaises(AuthorityError):
            self._commit(receipt, target, idempotency_key="review-1", event_type="reviewed", payload={"ok": True})
        with self.assertRaises(AuthorityError):
            self._commit(
                receipt, target, idempotency_key="review-2", event_type="reviewed", payload={"ok": True},
            )

    def test_committed_transition_rejects_changed_payload_without_second_event(self):
        target = self._target("task_check")
        receipt = self._receipt(target)
        self._commit(
            receipt, target, idempotency_key="check-1", event_type="checked", payload={"result": "pass"},
        )
        with self.assertRaises(AuthorityError):
            self._commit(
                receipt, target, idempotency_key="check-1", event_type="checked", payload={"result": "fail"},
            )
        self.assertEqual(1, len(self.store.events("workflow:task_check")))

    def test_late_context_write_failure_rolls_back_event_grant_head_and_prior_write(self):
        target = self._target("task_review")
        receipt = self._receipt(target)
        first_write = self._state_write("first-write", {"value": 1})
        reject_write = self._state_write("reject-me", {"value": 2})
        connection = sqlite3.connect(self.store.path)
        try:
            connection.execute("""
                CREATE TRIGGER reject_second_context_write
                BEFORE INSERT ON bundle_context_state
                WHEN NEW.state_key='reject-me'
                BEGIN SELECT RAISE(ABORT, 'forced atomic rollback'); END
            """)
            connection.commit()
        finally:
            connection.close()
        with self.assertRaises(AuthorityError):
            self._commit(
                receipt, target, idempotency_key="rollback-op", event_type="reviewed",
                payload={"ok": True}, state_writes=(
                    first_write,
                    reject_write,
                ),
            )
        reopened = BundleStore(self.store.path)
        self.assertIsNone(reopened.read_context_state("context-v1", "first-write"))
        self.assertIsNone(reopened.read_context_state("context-v1", "reject-me"))
        self.assertIsNone(reopened.authority_grant("rollback-op"))
        self.assertIsNone(reopened.read_head(target.workflow_stream))
        self.assertEqual([], reopened.events(target.workflow_stream))

    def test_state_write_rejects_artifact_reference_with_wrong_byte_length_atomically(self):
        from ub_execute.context_bundle.authority import StateWrite
        from ub_execute.context_bundle.contracts import ArtifactReference

        target = self._target("task_review")
        receipt = self._receipt(target)
        valid = self._state_write("bad-artifact", {"value": 1})
        wrong_ref = ArtifactReference(valid.artifact_ref.digest, valid.artifact_ref.media_type,
                                      valid.artifact_ref.byte_length + 1)
        invalid = StateWrite(valid.namespace, valid.key, valid.record_ref, wrong_ref)
        with self.assertRaises(AuthorityError):
            self._commit(receipt, target, idempotency_key="bad-artifact-reference",
                         event_type="reviewed", payload={"ok": True}, state_writes=(invalid,))
        reopened = BundleStore(self.store.path)
        self.assertIsNone(reopened.read_context_state(valid.namespace, valid.key))
        self.assertIsNone(reopened.authority_grant("bad-artifact-reference"))
        self.assertIsNone(reopened.read_head(target.workflow_stream))

    def test_state_write_cannot_relabel_artifact_as_another_record_identity(self):
        from ub_execute.context_bundle.authority import StateWrite
        from ub_execute.context_bundle.identity import RecordRef

        target = self._target("task_review")
        receipt = self._receipt(target)
        valid = self._state_write("record-identity", {"value": 1})
        original = valid.record_ref
        altered_refs = (
            RecordRef("STATE-OTHER", original.revision, original.kind, original.schema_version, original.content_sha256),
            RecordRef(original.id, original.revision + 1, original.kind, original.schema_version, original.content_sha256),
            RecordRef(original.id, original.revision, original.kind, original.schema_version, "0" * 64),
        )
        for index, reference in enumerate(altered_refs):
            write = StateWrite(valid.namespace, valid.key + str(index), reference, valid.artifact_ref)
            key = "record-mismatch-" + str(index)
            with self.subTest(reference=reference), self.assertRaises(AuthorityError):
                self._commit(receipt, target, idempotency_key=key, event_type="reviewed",
                             payload={"ok": True}, state_writes=(write,))
            reopened = BundleStore(self.store.path)
            self.assertIsNone(reopened.authority_grant(key))
            self.assertIsNone(reopened.read_head(target.workflow_stream))

    def test_new_operation_with_stale_parent_is_atomic_and_does_not_leave_a_grant(self):
        target = self._target("task_review")
        first_receipt = self._receipt(target, "receipt-first")
        committed = self._commit(
            first_receipt, target, idempotency_key="review-first", event_type="reviewed", payload={"version": 1},
        )
        stale = self._target("task_review")
        second_receipt = self._receipt(stale, "receipt-stale")
        with self.assertRaises(AuthorityError):
            self._commit(
                second_receipt, stale, idempotency_key="review-stale", event_type="reviewed", payload={"version": 2},
            )
        self.assertEqual(committed.head, self.store.read_head("workflow:task_review"))
        self.assertIsNone(self.store.authority_grant("review-stale"))
        self.assertEqual(1, len(self.store.events("workflow:task_review")))

    def test_exact_target_request_rejects_a_different_current_principal(self):
        target = self._target("planning_freeze")
        receipt = self._receipt(target, "receipt-principal")
        first = self._commit(
            receipt, target, idempotency_key="principal-key", event_type="frozen", payload={"v": 1},
        )
        other = AuthorityVerifier(AlternatePrincipalVerifier(), self.store)
        with self.assertRaises(AuthorityError):
            other.commit_transition(
                receipt, target, idempotency_key="principal-key", event_type="frozen", payload={"v": 1},
            )
        self.assertEqual(1, len(self.store.events("workflow:planning_freeze")))

    def test_authenticated_identity_mismatch_denies_new_write_but_valid_second_principal_can_write(self):
        target = self._target("task_review")
        receipt_a = self._receipt(target, "receipt-a")
        for verifier in (DifferentPrincipalVerifier(), DifferentIssuerVerifier()):
            authority = AuthorityVerifier(verifier, self.store)
            key = "identity-mismatch-" + verifier.__class__.__name__
            with self.subTest(verifier=verifier), self.assertRaises(AuthorityError):
                authority.commit_transition(receipt_a, target, idempotency_key=key,
                                            event_type="reviewed", payload={"ok": True})
            self.assertIsNone(self.store.authority_grant(key))
            self.assertEqual([], self.store.events(target.workflow_stream))

        receipt_b = {**self._receipt(target, "receipt-b"), "host_signature": "signature-b"}
        from ub_execute.context_bundle.authority import authority_operation_sha256
        receipt_b["operation_sha256"] = authority_operation_sha256(target, "reviewed", {"ok": True})
        authority_b = AuthorityVerifier(AlternatePrincipalVerifier(), self.store)
        result = authority_b.commit_transition(receipt_b, target, idempotency_key="valid-principal-b",
                                               event_type="reviewed", payload={"ok": True})
        self.assertEqual(1, result.head.revision)
        self.assertEqual("host:user-99", self.store.authority_grant("valid-principal-b")["principal_id"])

    def test_current_admission_binds_permission_lease_delegation_and_exact_workflow_stream(self):
        target = self._target("task_review")
        receipt = self._receipt(target)
        first = self._commit(
            receipt, target, idempotency_key="current-lease", event_type="reviewed", payload={"ok": True},
        )
        self.assertEqual("workflow:task_review", first.event.stream)
        self.assertEqual("write", self.host.admissions[-1].permission)
        retry = self._commit(
            receipt, target, idempotency_key="current-lease", event_type="reviewed", payload={"ok": True},
        )
        self.assertTrue(retry.replayed)
        self.assertEqual("read", self.host.admissions[-1].permission)
        self.assertEqual(first.event.event_sha256, retry.event.event_sha256)

    def test_exact_completed_read_survives_parent_advance_without_a_new_transition(self):
        from dataclasses import replace
        target = self._target("task_review")
        first_receipt = self._receipt(target, "first-write")
        first = self._commit(first_receipt, target, idempotency_key="historical-result",
                             event_type="reviewed", payload={"revision": 1})
        second_target = replace(target, expected_parent_revision=1,
                                 expected_state_head_sha256=first.head.digest)
        second_receipt = self._receipt(second_target, "second-write")
        second = self._commit(second_receipt, second_target, idempotency_key="advance-parent",
                              event_type="reviewed", payload={"revision": 2})
        replay = self._commit(first_receipt, target, idempotency_key="historical-result",
                              event_type="reviewed", payload={"revision": 1})
        self.assertTrue(replay.replayed)
        self.assertEqual(first.event.event_sha256, replay.event.event_sha256)
        self.assertEqual(second.head, self.store.read_head(target.workflow_stream))
        self.assertEqual(2, len(self.store.events(target.workflow_stream)))

    def test_historical_read_must_match_original_principal_and_issuer(self):
        target = self._target("task_review")
        receipt = self._receipt(target)
        self._commit(receipt, target, idempotency_key="identity-read", event_type="reviewed", payload={"ok": True})
        for verifier, mode in ((AlternatePrincipalVerifier(), None), (self.host, "read_wrong_issuer"),
                               (self.host, "read_wrong_scope"), (self.host, "read_expired")):
            if mode:
                verifier.mode = mode
            authority = AuthorityVerifier(verifier, self.store)
            with self.subTest(verifier=verifier, mode=mode), self.assertRaises(AuthorityError):
                authority.commit_transition(receipt, target, idempotency_key="identity-read",
                                            event_type="reviewed", payload={"ok": True})
        self.assertEqual(1, len(self.store.events(target.workflow_stream)))

    def test_completed_retry_requires_current_read_permission_and_has_no_write_effect(self):
        target = self._target("task_review")
        receipt = self._receipt(target)
        status_write = self._state_write("status", {"status": "done"})
        first = self._commit(
            receipt, target, idempotency_key="read-permission-retry", event_type="reviewed",
            payload={"ok": True}, state_writes=(status_write,),
        )
        self.host.mode = "deny_read"
        with self.assertRaises(AuthorityError):
            self._commit(
                receipt, target, idempotency_key="read-permission-retry", event_type="reviewed",
                payload={"ok": True}, state_writes=(status_write,),
            )
        reopened = BundleStore(self.store.path)
        self.assertEqual(first.event.event_sha256, reopened.read_head(target.workflow_stream).digest)
        self.assertEqual(status_write.to_tuple()[2], reopened.read_context_state("context-v1", "status"))
        self.assertEqual(1, len(reopened.events(target.workflow_stream)))

    def test_authority_target_stores_pinned_references_as_immutable_values(self):
        target = self._target()
        from dataclasses import replace
        from ub_execute.context_bundle.identity import RecordRef, classification_target_sha256_for
        source = RecordRef("SRC-1", 1, "source", 1, "9" * 64)
        classification = classification_target_sha256_for(
            target.target_record_ref, (source,), target.graph_binding_sha256,
            target.policy_sha256, target.prior_manifest_sha256,
        )
        copied = replace(target, source_record_refs=(source,), classification_target_sha256=classification)
        self.assertEqual("SRC-1", copied.to_claim()["source_record_refs"][0]["id"])
        with self.assertRaises((AttributeError, TypeError)):
            copied.source_record_refs[0].id = "forbidden"

    def test_stale_delegation_version_or_missing_write_permission_rejects_without_transition(self):
        target = self._target("task_review")
        receipt = self._receipt(target)
        for mode in ("stale_version", "stale_delegation", "missing_write", "read_only", "wrong_scope", "wrong_target", "short_lease", "missing_lease", "wrong_operation", "expired", "inactive_delegation"):
            self.host.mode = mode
            with self.subTest(mode=mode), self.assertRaises(AuthorityError):
                self._commit(
                    receipt, target, idempotency_key="denied-" + mode, event_type="reviewed", payload={"ok": True},
                )
            self.assertIsNone(self.store.authority_grant("denied-" + mode))
            self.assertEqual([], self.store.events(target.workflow_stream))
        self.host.mode = None

    def test_changed_report_set_or_stream_is_not_an_exact_retry(self):
        target = self._target("task_review")
        receipt = self._receipt(target)
        self._commit(receipt, target, idempotency_key="bound-target", event_type="reviewed", payload={"ok": True})
        for changed in (
            self._target_variant(target, report_set_sha256="f" * 64),
            self._target_variant(target, workflow_stream="workflow:other"),
            self._target_variant(target, delegation_version=8),
        ):
            with self.subTest(target=changed), self.assertRaises(AuthorityError):
                self._commit(receipt, changed, idempotency_key="bound-target", event_type="reviewed", payload={"ok": True})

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
        source_ref = source.reference()
        requirement_ref = requirement.reference()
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
            "record_ref": target.target_record_ref.to_mapping(),
            "classification_target_sha256": target.classification_target_sha256,
            "graph_binding_sha256": target.graph_binding_sha256,
            "policy_sha256": target.policy_sha256, "report_set_sha256": target.report_set_sha256,
            "prior_manifest_sha256": target.prior_manifest_sha256,
            "independent_intent_review_ref": target.independent_intent_review_ref.to_mapping(),
        }
        self._commit(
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
        criterion_ref = criterion.reference()
        source_ref = source.reference()
        second_classification_sha = classification_target_sha256_for(
            criterion_ref, (source_ref,), second_graph_sha, target.policy_sha256, target.prior_manifest_sha256,
        )
        parent_target = replace(
            target, action="classification_amendment", workflow_stream="workflow:classification_child",
            target_record_ref=criterion_ref, source_record_refs=(source_ref,),
            graph_binding_sha256=second_graph_sha, classification_target_sha256=second_classification_sha,
        )
        parent_receipt = self._receipt(parent_target, "child-classification")
        child_payload = {**payload, "record_ref": parent_target.target_record_ref.to_mapping(),
                         "classification_target_sha256": parent_target.classification_target_sha256,
                         "graph_binding_sha256": parent_target.graph_binding_sha256}
        self._commit(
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

    def test_verified_authority_index_cannot_be_constructed_from_caller_proofs(self):
        from ub_execute.context_bundle.contracts import (
            _AUTHORITY_INDEX_SEAL, _classification_proof_mapping,
            _make_verified_authority_index, ClassificationProof, VerifiedAuthorityIndex,
        )
        from ub_execute.context_bundle.identity import sha256_json

        proof = ClassificationProof("REQ-1", 1, "a" * 64, "b" * 64, "c" * 64,
                                    "receipt", "workflow", "d" * 64)
        with self.assertRaises(ValidationError):
            VerifiedAuthorityIndex({"REQ-1": proof}, "c" * 64, "e" * 64)
        for proofs, policy, snapshot, seal in (
            ({"REQ-1": proof}, "c" * 64, "e" * 64, None),
            ({"REQ-1": proof}, "bad", "e" * 64, _AUTHORITY_INDEX_SEAL),
            ({"REQ-1": object()}, "c" * 64, "e" * 64, _AUTHORITY_INDEX_SEAL),
            ({"OTHER": proof}, "c" * 64, "e" * 64, _AUTHORITY_INDEX_SEAL),
        ):
            with self.subTest(proofs=proofs, policy=policy), self.assertRaises(ValidationError):
                _make_verified_authority_index(proofs, policy, snapshot, seal=seal)
        expected_snapshot = sha256_json({
            "authority_index_version": "verified-authority-index-v1",
            "policy_sha256": "c" * 64,
            "proofs": [_classification_proof_mapping(proof)],
        })
        loaded = _make_verified_authority_index(
            {"REQ-1": proof}, "c" * 64, expected_snapshot, seal=_AUTHORITY_INDEX_SEAL,
        )
        self.assertEqual({"REQ-1": proof}, dict(loaded.proofs))
        with self.assertRaises(ValidationError):
            _make_verified_authority_index(
                {"REQ-1": proof}, "c" * 64, "e" * 64, seal=_AUTHORITY_INDEX_SEAL,
            )

    @staticmethod
    def _target_variant(target, **changes):
        from dataclasses import replace
        return replace(target, **changes)


if __name__ == "__main__":
    unittest.main()
