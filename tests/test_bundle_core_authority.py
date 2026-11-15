import unittest
import tempfile
import sqlite3
import json
import time
import multiprocessing
import threading
from contextlib import closing
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from ub_execute.context_bundle.authority import AuthorityVerifier
from ub_execute.context_bundle.errors import AuthorityError, ValidationError
from ub_execute.context_bundle.storage import BundleStore


class PublicFreezeValueBoundaryTests(unittest.TestCase):
    """Check malformed values through the public immutable constructors."""

    def test_source_approval_dependency_rejects_malformed_public_fields(self):
        from dataclasses import replace

        from ub_execute.context_bundle.authority import SourceApprovalDependency
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.errors import AuthorityError, ValidationError
        from ub_execute.context_bundle.identity import RecordRef

        source = RecordRef("SRC-VALUE", 1, "source", 1, "a" * 64)
        review = RecordRef("REV-VALUE", 1, "review", 1, "b" * 64)
        artifact = ArtifactReference("c" * 64, "text/plain", 4)
        dependency = SourceApprovalDependency(
            source, artifact, "d" * 64, ("source:approve",), review, "e" * 64,
            "receipt-value", "grant-value", "delegation-value", 3,
            "workflow:value", 2, "f" * 64, "1" * 64,
        )

        malformed = (
            ("source_ref", {"id": source.id, "revision": source.revision,
                            "kind": "bundle", "schema_version": 1,
                            "content_sha256": source.content_sha256}),
            ("raw_artifact_ref", {"digest": artifact.digest,
                                  "media_type": artifact.media_type,
                                  "byte_length": artifact.byte_length}),
            ("policy_sha256", "D" * 64),
            ("scope", ("source:approve", "source:approve")),
            ("scope", ("source:read", "source:approve")),
            ("scope", ["source:approve"]),
            ("independent_review_ref", source),
            ("classification_target_sha256", "g" * 64),
            ("receipt_id", " "),
            ("grant_id", 5),
            ("delegation_id", ""),
            ("delegation_version", True),
            ("delegation_version", 0),
            ("event_stream", "\t"),
            ("event_revision", True),
            ("event_revision", 0),
            ("event_sha256", "h" * 64),
            ("proof_sha256", "not-a-digest"),
        )
        for field, value in malformed:
            with self.subTest(field=field, value=value):
                with self.assertRaises((AuthorityError, ValidationError)):
                    replace(dependency, **{field: value})

        self.assertEqual(("source:approve",), dependency.scope)
        self.assertEqual(source, dependency.source_ref)
        self.assertEqual(artifact, dependency.raw_artifact_ref)

    def test_source_approval_dependency_mapping_roundtrip_is_closed(self):
        from ub_execute.context_bundle.authority import SourceApprovalDependency
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.identity import RecordRef

        dependency = SourceApprovalDependency(
            RecordRef("SRC-MAPPING", 1, "source", 1, "a" * 64),
            ArtifactReference("b" * 64, "text/plain", 3), "c" * 64,
            ("source:approve",), RecordRef("REV-MAPPING", 1, "review", 1, "d" * 64),
            "e" * 64, "receipt-map", "grant-map", "delegation-map", 1,
            "workflow:map", 1, "f" * 64, "1" * 64,
        )
        encoded = dependency.to_mapping()
        self.assertEqual(dependency, SourceApprovalDependency.from_mapping(encoded))
        with self.assertRaises(AuthorityError):
            SourceApprovalDependency.from_mapping({**encoded, "unreviewed": True})

    def test_recovered_planning_freeze_lease_rejects_malformed_public_fields(self):
        from ub_execute.context_bundle.authority import (
            PlanningFreezeLease, RecoveredPlanningFreezeLease,
        )
        from ub_execute.context_bundle.errors import AuthorityError

        request_sha = "a" * 64
        event_sha = "b" * 64
        lease = PlanningFreezeLease(
            "lease-value", "epoch-value", "fence-value", request_sha,
            "operation-value", "c" * 64, "d" * 64, "actor-value",
            "issuer-value", 100.0,
        )

        valid = (
            ("held_same_fence", lease, None),
            ("committed", lease, event_sha),
            ("aborted", lease, None),
            ("not_admitted_aborted", None, None),
            ("pending", None, None),
            ("conflict", None, None),
        )
        for status, status_lease, committed_event in valid:
            with self.subTest(accepted_status=status):
                recovered = RecoveredPlanningFreezeLease(
                    status, "operation-value", request_sha, status_lease,
                    committed_event, "e" * 64,
                )
                self.assertEqual(status, recovered.status)

        malformed = (
            {"status": "unknown"},
            {"status": 7},
            {"operation_id": " "},
            {"operation_id": 9},
            {"request_sha256": "A" * 64},
            {"request_sha256": "short"},
            {"lease": None},
            {"lease": "caller-asserted-lease"},
            {"committed_event_sha256": "bad"},
            {"outcome_sha256": "z" * 64},
        )
        bases = (
            ("held_same_fence", "operation-value", request_sha, lease, None, "e" * 64),
            ("committed", "operation-value", request_sha, lease, event_sha, "e" * 64),
        )
        for case in malformed:
            for base in bases:
                names = ("status", "operation_id", "request_sha256", "lease",
                         "committed_event_sha256", "outcome_sha256")
                values = dict(zip(names, base))
                values.update(case)
                with self.subTest(change=case, status=values["status"]):
                    with self.assertRaises(AuthorityError):
                        RecoveredPlanningFreezeLease(**values)

    def test_classification_proof_rejects_malformed_exact_source_approval_values(self):
        from dataclasses import replace

        from ub_execute.context_bundle.contracts import ClassificationProof
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import RecordRef

        review = RecordRef("REV-PROOF", 1, "review", 1, "a" * 64)
        proof = ClassificationProof(
            "SRC-PROOF", 2, "b" * 64, "c" * 64, "d" * 64,
            "receipt-proof", "workflow:proof", "e" * 64,
            action="source_approval", raw_source_sha256="f" * 64,
            raw_source_media_type="text/plain", raw_source_byte_length=8,
            approval_scope="source:approve", independent_review_ref=review.to_mapping(),
        )
        malformed = (
            ("record_id", " "),
            ("record_revision", True),
            ("record_revision", 0),
            ("record_sha256", "A" * 64),
            ("classification_target_sha256", "bad"),
            ("policy_sha256", "g" * 64),
            ("receipt_id", ""),
            ("workflow_stream", "\t"),
            ("event_sha256", "not-a-digest"),
            ("action", 4),
            ("raw_source_sha256", None),
            ("raw_source_media_type", " "),
            ("raw_source_byte_length", True),
            ("raw_source_byte_length", -1),
            ("approval_scope", ("source:approve",)),
            ("approval_scope", "source:read"),
            ("independent_review_ref", {**review.to_mapping(), "extra": "field"}),
            ("independent_review_ref", {
                **review.to_mapping(), "kind": "source",
            }),
        )
        for field, value in malformed:
            with self.subTest(field=field, value=value):
                with self.assertRaises(ValidationError):
                    replace(proof, **{field: value})

        self.assertEqual("source:approve", proof.approval_scope)
        self.assertEqual(review.to_mapping(), dict(proof.independent_review_ref))


def _classification_context(target, sources):
    from ub_execute.context_bundle.identity import ClassificationContext, RawSourceIdentity
    refs = tuple(sources)
    if target.kind == "source":
        refs = (*refs, target)
    raw = tuple(RawSourceIdentity(item, item.content_sha256, "text/plain", 1) for item in refs)
    return ClassificationContext(raw, "1" * 64, "2" * 64, {}, 0, None)


class HostVerifier:
    """Test host boundary. Production composition must supply its admitted verifier."""

    def __init__(self):
        self.admissions = []
        self.mode = None
        self.freeze_leases = []
        self.freeze_releases = []
        self.freeze_approvals = []
        self.freeze_operations = {}
        self.after_freeze_admission = None
        self._freeze_condition = threading.Condition()
        self.provider_revoked_receipts = set()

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
        target_sha = "f" * 64 if self.mode == "wrong_target" else __import__("ub_execute.context_bundle.identity", fromlist=["context_identity_sha256"]).context_identity_sha256("authority_target", dict(expected))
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
        from ub_execute.context_bundle.identity import context_identity_sha256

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
            exact_target_sha256=context_identity_sha256("authority_target", dict(expected)),
            permission="write" if self.mode == "deny_read" else "read",
            operation_id=operation_id, lease_id="read-lease:" + operation_id,
            lease_guarantee="through_commit", expires_at=0 if self.mode == "read_expired" else 10**12,
        )
        self.admissions.append(admission)
        return admission

    def approve_planning_freeze(self, request):
        from ub_execute.context_bundle.authority import PreparedPlanningFreezeApproval
        from ub_execute.context_bundle.identity import CanonicalRecord

        actor = "host:user-42"
        issuer = "test-host"
        self.freeze_approvals.append(request.request_sha256)
        record = CanonicalRecord(
            "freeze-approval-content:" + request.operation_id, 1,
            "freeze_approval_content", 1,
            {"approval_request": request.to_mapping(), "authenticated_actor_id": actor,
             "authenticated_issuer": issuer},
        )
        return PreparedPlanningFreezeApproval(
            request.request_sha256, record, actor, issuer, {"test_signature": "approval-valid"},
        )

    def verify_planning_freeze_approval(self, prepared):
        return (self.mode != "bad_freeze_approval" and
                prepared.signed_approval_proof == {"test_signature": "approval-valid"})

    def admit_planning_freeze(self, prepared, final_receipt, operation, dependencies):
        from ub_execute.context_bundle.authority import PlanningFreezeLease
        from ub_execute.context_bundle.identity import context_identity_sha256, json_value

        if self.mode == "deny_freeze_lease":
            raise AuthorityError("No freeze lease is available.")
        request = prepared.approval_content_record.body["approval_request"]
        prior = self.freeze_operations.get(operation["operation_id"])
        if prior is not None:
            mismatch = {
                "request": prior["request_sha256"] != prepared.request_sha256,
                "receipt": json_value(prior["receipt"]) != json_value(final_receipt),
                "operation": json_value(prior["operation"]) != json_value(operation),
                "dependencies": prior["dependencies"] != tuple(dependencies),
            }
            if any(mismatch.values()):
                raise AuthorityError(f"The operation key already binds another freeze request: {mismatch}.")
            return prior["lease"]
        with self._freeze_condition:
            if (final_receipt["receipt_id"] in self.provider_revoked_receipts
                    or any(item.receipt_id in self.provider_revoked_receipts for item in dependencies)):
                raise AuthorityError("The provider's current delegation ledger revoked a freeze receipt.")
        lease = PlanningFreezeLease(
            "freeze-lease:" + operation["operation_id"], "provider-epoch-1", "fence-1",
            prepared.request_sha256, operation["operation_id"],
            context_identity_sha256(
                "freeze_dependencies", {"dependencies": [item.to_mapping() for item in dependencies]},
            ),
            operation["operation_sha256"], prepared.authenticated_actor_id,
            prepared.authenticated_issuer,
            0 if self.mode == "expired_freeze_lease" else 10**12,
            delegation_refs=tuple(sorted([
                (item.receipt_id, item.grant_id, item.delegation_id, item.delegation_version)
                for item in dependencies
            ] + [(final_receipt["receipt_id"], operation["operation_id"],
                  request["final_delegation_id"], request["final_delegation_version"])])),
        )
        self.freeze_leases.append(lease)
        self.freeze_operations[operation["operation_id"]] = {
            "request_sha256": prepared.request_sha256, "lease": lease, "outcome": None,
            "event_sha256": None, "released": False,
            "receipt": final_receipt, "operation": operation,
            "dependencies": tuple(dependencies),
        }
        if self.after_freeze_admission is not None:
            self.after_freeze_admission(lease, operation, tuple(dependencies))
        return lease

    def check_planning_freeze_lease(self, lease):
        return self.mode not in {"lost_freeze_lease", "changed_freeze_epoch"} and lease in self.freeze_leases

    def release_planning_freeze_lease(self, lease, result):
        if self.mode == "fail_release":
            raise AuthorityError("Simulated provider release interruption.")
        with self._freeze_condition:
            for operation in self.freeze_operations.values():
                if operation["lease"] == lease:
                    if (result.operation_id != lease.operation_id
                            or result.request_sha256 != lease.request_sha256):
                        raise AuthorityError("The release names another saved operation.")
                    if (operation["outcome"] is not None
                            and (operation["outcome"] != result.status
                                 or operation["event_sha256"] != result.event_sha256)):
                        raise AuthorityError("A durable freeze lease cannot change its recorded outcome.")
                    if operation["released"]:
                        return
                    operation["outcome"] = result.status
                    operation["event_sha256"] = result.event_sha256
                    operation["released"] = True
                    self.freeze_releases.append((lease.lease_id, result.status))
                    self._freeze_condition.notify_all()
                    return
        raise AuthorityError("The exact durable freeze lease is not recorded by this provider.")

    def revoke_source_receipt(self, receipt_id):
        with self._freeze_condition:
            deadline = time.monotonic() + 10
            while any(
                operation["outcome"] is None
                and any(item[0] == receipt_id for item in operation["lease"].delegation_refs)
                for operation in self.freeze_operations.values()
            ):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AuthorityError("The test provider could not serialize revocation with the held lease.")
                self._freeze_condition.wait(timeout=remaining)
            self.provider_revoked_receipts.add(receipt_id)

    def recover_planning_freeze_lease(self, operation_id, request_sha256):
        from ub_execute.context_bundle.authority import RecoveredPlanningFreezeLease

        saved = self.freeze_operations.get(operation_id)
        if saved is None:
            return RecoveredPlanningFreezeLease("not_admitted_aborted", operation_id, request_sha256, None)
        if saved["request_sha256"] != request_sha256:
            return RecoveredPlanningFreezeLease("conflict", operation_id, saved["request_sha256"], saved["lease"])
        if self.mode == "old_owner_active":
            return RecoveredPlanningFreezeLease("pending", operation_id, request_sha256, saved["lease"])
        if saved["outcome"] == "committed":
            status = "committed"
        elif saved["outcome"] == "aborted":
            status = "aborted"
        else:
            status = "held_same_fence"
        return RecoveredPlanningFreezeLease(
            status, operation_id, request_sha256, saved["lease"],
            saved["event_sha256"] if status == "committed" else None,
        )

    def verify_recovered_planning_freeze_lease(self, recovered):
        if recovered.status == "not_admitted_aborted":
            return self.mode == "not_admitted_closed"
        saved = self.freeze_operations.get(recovered.operation_id)
        return bool(saved and saved["request_sha256"] == recovered.request_sha256
                    and saved["lease"] == recovered.lease
                    and saved["event_sha256"] == recovered.committed_event_sha256)


def _freeze_commit_child(authority, receipt, target, key, payload, state_writes,
                         validated, prepared, entered, resume, result_queue,
                         hold_inside_transaction):
    if hold_inside_transaction:
        original = authority._store.resolve_authority_transition

        def hold_after_admission(**kwargs):
            fresh_admission = kwargs["fresh_admission"]

            def signal_after_begin(permission, prior=None):
                result = fresh_admission(permission, prior)
                entered.set()
                if not resume.wait(20):
                    raise TimeoutError("The parent did not release the test transaction barrier.")
                return result

            kwargs["fresh_admission"] = signal_after_begin
            return original(**kwargs)

        authority._store.resolve_authority_transition = hold_after_admission
    try:
        authority.commit_transition(
            receipt, target, idempotency_key=key, event_type="planning_frozen",
            payload=payload, state_writes=state_writes,
            validated_freeze=validated, prepared_approval=prepared,
        )
        result_queue.put({"result": "returned"})
    except Exception as exc:
        reopened = BundleStore(authority._store.path)
        has_grant = reopened.authority_grant(key) is not None
        event_count = len(reopened.events(target.workflow_stream))
        result_queue.put({
            "outcome": "committed_after_release_error" if has_grant else "failed_before_publication",
            "has_grant": has_grant, "event_count": event_count,
        })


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
            classification_target_sha256_for(target_ref, (source_ref,), graph_sha, policy_sha, prior_sha,
                                             _classification_context(target_ref, (source_ref,))),
            graph_sha, prior_sha, "f" * 64, policy_sha, ("feature:example",), 0, None,
            "delegation-1", 7, _classification_context(target_ref, (source_ref,)),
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
            with self.subTest(changes=changes), self.assertRaises((AuthorityError, ValidationError)):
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

    def test_planning_freeze_allows_no_source_records(self):
        from dataclasses import replace
        from ub_execute.context_bundle.identity import classification_target_sha256_for

        sources = ()
        context = _classification_context(self.expected.target_record_ref, sources)
        target = replace(
            self.expected,
            source_record_refs=sources,
            classification_context=context,
            classification_target_sha256=classification_target_sha256_for(
                self.expected.target_record_ref, sources,
                self.expected.graph_binding_sha256, self.expected.policy_sha256,
                self.expected.prior_manifest_sha256, context,
            ),
        )
        evidence = self.authority.verify(
            self._receipt(target), target, idempotency_key="planning-no-sources",
        )
        self.assertEqual("read", evidence.permission)
        self.assertIsNone(self.store.authority_grant("planning-no-sources"))

    def test_classification_amendment_requires_source_record(self):
        from dataclasses import replace
        from ub_execute.context_bundle.errors import AuthorityError
        from ub_execute.context_bundle.identity import classification_target_sha256_for

        sources = ()
        context = _classification_context(self.expected.target_record_ref, sources)
        with self.assertRaises(AuthorityError):
            replace(
                self.expected,
                action="classification_amendment",
                source_record_refs=sources,
                classification_context=context,
                classification_target_sha256=classification_target_sha256_for(
                    self.expected.target_record_ref, sources,
                    self.expected.graph_binding_sha256, self.expected.policy_sha256,
                    self.expected.prior_manifest_sha256, context,
                ),
            )


class AtomicAuthorityTransitionTests(unittest.TestCase):
    def setUp(self):
        self.host = HostVerifier()
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.store = BundleStore(Path(self._temporary.name) / "authority.sqlite3")
        self.authority = AuthorityVerifier(self.host, self.store)
        self._prepared_freezes = {}

    def _target(self, action="planning_freeze"):
        from ub_execute.context_bundle.authority import AuthorityTarget
        from ub_execute.context_bundle.identity import RecordRef, classification_target_sha256_for

        target_ref = (RecordRef("SRC-0", 1, "source", 1, "f" * 64)
                      if action == "source_approval" else RecordRef("B-1", 1, "bundle", 1, "a" * 64))
        source_ref = RecordRef("SRC-0", 1, "source", 1, "f" * 64)
        sources = () if action in {"planning_freeze", "source_approval"} else (source_ref,)
        scope = ("source:approve",) if action == "source_approval" else ("feature:example",)
        policy_sha = "c" * 64
        graph_sha = "e" * 64
        prior_sha = "d" * 64
        classification_context = _classification_context(target_ref, sources)
        classification_sha = classification_target_sha256_for(target_ref, sources, graph_sha, policy_sha, prior_sha, classification_context)

        return AuthorityTarget(
            action=action,
            workflow_stream="workflow:" + action,
            target_record_ref=target_ref,
            source_record_refs=sources,
            independent_intent_review_ref=RecordRef("REV-1", 1, "review", 1, "b" * 64),
            classification_target_sha256=classification_sha,
            graph_binding_sha256=graph_sha,
            prior_manifest_sha256=prior_sha,
            report_set_sha256="e" * 64,
            policy_sha256=policy_sha,
            scope=scope,
            expected_parent_revision=0,
            expected_state_head_sha256=None,
            delegation_id="delegation-1",
            delegation_version=7,
            classification_context=classification_context,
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
        from ub_execute.context_bundle.authority import (
            _seal_validated_planning_freeze, authority_operation_sha256,
        )
        from ub_execute.context_bundle.identity import review_content_sha256

        if target.action == "planning_freeze":
            operation_id = kwargs["idempotency_key"]
            validated = kwargs.get("validated_freeze")
            if validated is None:
                if target.source_record_refs:
                    raise AssertionError("Source-bearing freeze fixtures must provide exact approval dependencies.")
                validated = _seal_validated_planning_freeze(
                    review_content_sha256=review_content_sha256(kwargs["payload"]),
                    target_ref=target.target_record_ref, source_inventory=(),
                    graph_sha256=target.graph_binding_sha256,
                    manifest_sha256=target.prior_manifest_sha256,
                    policy_sha256=target.policy_sha256,
                    catalog_sha256="1" * 64, target_inputs_sha256="2" * 64,
                    derivation_policy_sha256="3" * 64, validator_version="test-validator-v1",
                    validation_result_sha256="4" * 64,
                )
                kwargs["validated_freeze"] = validated
            prepared = kwargs.get("prepared_approval")
            if prepared is None:
                prepared = self._prepared_freezes.get(operation_id)
                if prepared is None:
                    prepared = self.authority.prepare_planning_freeze(
                        validated, target, operation_id=operation_id,
                    )
                    self._prepared_freezes[operation_id] = prepared
                kwargs["prepared_approval"] = prepared
            payload = dict(kwargs["payload"])
            payload["approval_content_sha256"] = prepared.approval_content_record.content_sha256
            kwargs["payload"] = payload

        receipt["operation_sha256"] = authority_operation_sha256(
            target, kwargs["event_type"], kwargs["payload"], kwargs.get("state_writes", ()),
        )
        return self.authority.commit_transition(receipt, target, **kwargs)

    def _validated_freeze(self, target, dependencies, payload):
        from ub_execute.context_bundle.authority import _seal_validated_planning_freeze
        from ub_execute.context_bundle.identity import review_content_sha256

        return _seal_validated_planning_freeze(
            review_content_sha256=review_content_sha256(payload),
            target_ref=target.target_record_ref, source_inventory=tuple(dependencies),
            graph_sha256=target.graph_binding_sha256,
            manifest_sha256=target.prior_manifest_sha256,
            policy_sha256=target.policy_sha256,
            catalog_sha256="1" * 64, target_inputs_sha256="2" * 64,
            derivation_policy_sha256="3" * 64, validator_version="test-validator-v1",
            validation_result_sha256="4" * 64,
        )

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
        approval = self._prepared_freezes["freeze-1"]
        replay = self.authority.commit_transition(
            receipt, target, idempotency_key="freeze-1", event_type="planning_frozen",
            payload={"bundle_sha256": "e" * 64,
                     "approval_content_sha256": approval.approval_content_record.content_sha256},
            state_writes=(state_write,),
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(first.event.event_sha256, replay.event.event_sha256)
        self.assertEqual(1, len(self.store.events("workflow:planning_freeze")))
        self.assertEqual(1, len(self.host.freeze_approvals))
        self.assertEqual([(self.host.freeze_leases[0].lease_id, "committed")], self.host.freeze_releases)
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
        duplicate_ref = RecordRef("SRC-DUP", 1, "source", 1, "a" * 64)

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
        context = _classification_context(target.target_record_ref, (source,))
        classification = classification_target_sha256_for(
            target.target_record_ref, (source,), target.graph_binding_sha256,
            target.policy_sha256, target.prior_manifest_sha256, context,
        )
        copied = replace(target, source_record_refs=(source,), classification_context=context, classification_target_sha256=classification)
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
        from ub_execute.context_bundle.contracts import CheckCatalog
        from ub_execute.context_bundle.identity import (
            CanonicalRecord, ClassificationContext, GraphEdge, RawSourceIdentity,
            classification_target_sha256_for, graph_binding_sha256, target_snapshot_sha256,
        )

        source_raw = b"source authority must be checked separately"
        source_raw_sha = self.store.put_artifact(source_raw, "application/octet-stream")
        source_artifact = self.store.artifact_reference(source_raw_sha)
        source = CanonicalRecord("SRC-1", 1, "source", 1, {
            "authority": {"decision_status": "approved"}, "locator": "spec.md#req",
            "raw_artifact_ref": {"digest": source_artifact.digest,
                                 "media_type": source_artifact.media_type,
                                 "byte_length": source_artifact.byte_length},
        })
        requirement = CanonicalRecord("REQ-1", 1, "requirement", 1, {
            "obligation": "informative", "source_refs": ["SRC-1"],
        })
        edge = GraphEdge("requirement.source_refs.v1", requirement.reference(), source.reference(), {})
        target = self._target("classification_amendment")
        from dataclasses import replace
        source_ref = source.reference()
        requirement_ref = requirement.reference()
        first_graph_sha = graph_binding_sha256((source, requirement), (edge,))
        catalog = CheckCatalog(())
        first_context = ClassificationContext(
            (RawSourceIdentity(source_ref, source_raw_sha, source_artifact.media_type, len(source_raw)),),
            target_snapshot_sha256({}), catalog.content_sha256, {}, 0, None,
        )
        first_classification_sha = classification_target_sha256_for(
            requirement_ref, (source_ref,), first_graph_sha, target.policy_sha256, target.prior_manifest_sha256, first_context,
        )
        target = replace(
            target, workflow_stream="workflow:classification_amendment",
            target_record_ref=requirement_ref, source_record_refs=(source_ref,),
            graph_binding_sha256=first_graph_sha, classification_target_sha256=first_classification_sha,
            classification_context=first_context,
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
        result = validate_graph_bundle(
            (source, requirement), (edge,), mode="canonical", authority_index=index,
            prior_manifest_sha256=target.prior_manifest_sha256,
            classification_contexts={requirement.id: first_context}, artifact_store=self.store,
            target_inputs={}, check_catalog=catalog,
        )
        self.assertNotIn("REQ-1", result.obligations.required_ids)
        self.assertNotIn("informative_authority", {finding.code for finding in result.findings})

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
        second_context = _classification_context(criterion_ref, (source_ref,))
        second_classification_sha = classification_target_sha256_for(
            criterion_ref, (source_ref,), second_graph_sha, target.policy_sha256, target.prior_manifest_sha256, second_context,
        )
        parent_target = replace(
            target, action="classification_amendment", workflow_stream="workflow:classification_child",
            target_record_ref=criterion_ref, source_record_refs=(source_ref,),
            graph_binding_sha256=second_graph_sha, classification_target_sha256=second_classification_sha,
            classification_context=second_context,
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
            prior_manifest_sha256=target.prior_manifest_sha256,
        )
        self.assertIn("inherited_obligation", {finding.code for finding in inherited.findings})
        self.assertIn("REQ-2", inherited.obligations.required_ids)

    def test_verified_authority_index_cannot_be_constructed_from_caller_proofs(self):
        from ub_execute.context_bundle.contracts import VerifiedAuthorityIndex

        # This public value has no caller-controlled constructor. The only
        # supported creation path is the AuthorityVerifier's durable loader,
        # exercised by the current-event and store-reload tests.
        for args, kwargs in (((), {}), (({}, "a" * 64, "b" * 64), {}), (({},), {"proofs": {}})):
            with self.subTest(args=args, kwargs=kwargs), self.assertRaises(ValidationError):
                VerifiedAuthorityIndex(*args, **kwargs)

    @staticmethod
    def _target_variant(target, **changes):
        from dataclasses import replace
        return replace(target, **changes)

    def test_historical_admission_receives_exact_prior_request_digest(self):
        from ub_execute.context_bundle.authority import AuthorityVerifier

        class RecordingHost(HostVerifier):
            def __init__(self):
                super().__init__()
                self.historical_results = []

            def admit_historical_read(self, expected, *, operation_id, historical_result):
                self.historical_results.append(historical_result)
                return super().admit_historical_read(
                    expected, operation_id=operation_id, historical_result=historical_result,
                )

        self.host = RecordingHost()
        self.authority = AuthorityVerifier(self.host, self.store)
        target = self._target()
        receipt = self._receipt(target)
        first = self._commit(
            receipt, target, idempotency_key="prior-identity-selected", event_type="planning_frozen",
            payload={"bundle_sha256": "e" * 64},
        )
        replay = self._commit(
            receipt, target, idempotency_key="prior-identity-selected", event_type="planning_frozen",
            payload={"bundle_sha256": "e" * 64},
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(first.grant.request_digest, self.host.historical_results[0]["request_digest"])

    def test_source_approval_requires_trusted_receipt_and_exact_raw_artifact(self):
        from ub_execute.context_bundle.authority import AuthorityTarget, AuthorityVerifier
        from ub_execute.context_bundle.contracts import CheckCatalog, validate_graph_bundle
        from ub_execute.context_bundle.identity import (
            CanonicalRecord, ClassificationContext, RawSourceIdentity,
            classification_target_sha256_for, graph_binding_sha256, target_snapshot_sha256,
        )

        raw = b"approved source bytes"
        raw_sha = self.store.put_artifact(raw, "text/plain")
        artifact = self.store.artifact_reference(raw_sha)
        source = CanonicalRecord("SRC-APP", 1, "source", 1, {
            "raw_artifact_ref": {"digest": artifact.digest, "media_type": artifact.media_type,
                                 "byte_length": artifact.byte_length},
            "authority": {"decision_status": "draft"}, "locator": "spec.md#exact",
        })
        review = CanonicalRecord("REV-APP", 1, "review", 1, {"title": "Independent review"})
        catalog = CheckCatalog(())
        context = ClassificationContext(
            (RawSourceIdentity(source.reference(), raw_sha, artifact.media_type, artifact.byte_length),),
            target_snapshot_sha256({}), catalog.content_sha256, {}, 0, None,
        )
        graph_sha = graph_binding_sha256((source,), ())
        policy_sha = "c" * 64
        target_ref = source.reference()
        classification_sha = classification_target_sha256_for(
            target_ref, (), graph_sha, policy_sha, None, context,
        )
        target = AuthorityTarget(
            action="source_approval", workflow_stream="workflow:source-approval",
            target_record_ref=target_ref, source_record_refs=(), independent_intent_review_ref=review.reference(),
            classification_target_sha256=classification_sha, graph_binding_sha256=graph_sha,
            prior_manifest_sha256=None, report_set_sha256="d" * 64, policy_sha256=policy_sha,
            scope=("source:approve",), expected_parent_revision=0, expected_state_head_sha256=None,
            delegation_id="delegation-1", delegation_version=7, classification_context=context,
        )
        receipt = self._receipt(target, "source-approval-receipt")
        payload = {
            "source_ref": target_ref.to_mapping(), "raw_source_sha256": raw_sha,
            "classification_target_sha256": classification_sha, "policy_sha256": policy_sha,
            "scope": "source:approve", "independent_review_ref": review.reference().to_mapping(),
        }
        self._commit(receipt, target, idempotency_key="source-approval", event_type="source_approved", payload=payload)
        index = AuthorityVerifier(self.host, BundleStore(self.store.path)).load_verified_authority_index(
            policy_sha256=policy_sha,
        )
        result = validate_graph_bundle(
            (source,), (), mode="canonical", authority_index=index, prior_manifest_sha256=None,
            target_inputs={}, check_catalog=catalog,
            classification_contexts={source.id: context}, artifact_store=self.store,
        )
        self.assertTrue(result.valid, result.findings)
        self.assertTrue(result.canonicalizable)
        self.assertTrue(result.authority_resolved)
        self.assertEqual((), result.structural_findings)
        self.assertEqual((), result.authority_findings)
        self.assertEqual((), result.coverage_findings)
        proofs = index.matching_source_approval(source.reference(), raw_sha)
        self.assertEqual((source.id,), tuple(proof.record_id for proof in proofs))
        state_write = self._state_write("source-approval-write", {"bad": True})
        with self.assertRaises(AuthorityError):
            self._commit(
                receipt, target, idempotency_key="source-approval-with-state-write",
                event_type="source_approved", payload=payload, state_writes=(state_write,),
            )
        self.assertIsNone(self.store.authority_grant("source-approval-with-state-write"))

    def test_transition_reader_preserves_legacy_target_only_and_new_intent_rows(self):
        from ub_execute.context_bundle.identity import canonical_json
        from ub_execute.context_bundle.errors import DigestMismatchError

        target = self._target("task_review")
        first = self._commit(
            self._receipt(target, "legacy-shape-receipt"), target,
            idempotency_key="legacy-shape-row", event_type="reviewed", payload={"v": 1},
        )
        with closing(sqlite3.connect(self.store.path)) as db:
            row = db.execute(
                "SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                ("legacy-shape-row",),
            ).fetchone()
            full_value = json.loads(row[0])
            legacy_value = {key: value for key, value in full_value.items() if key != "operation_intent"}
            legacy_text = canonical_json(legacy_value).decode("utf-8")
            db.execute(
                "UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                (legacy_text, "legacy-shape-row"),
            )
            db.commit()

        reopened = BundleStore(self.store.path)
        legacy = next(item for item in reopened.authority_transitions()
                      if item["idempotency_key"] == "legacy-shape-row")
        self.assertEqual(target.to_claim(), legacy["target"])
        self.assertIsNone(legacy["operation_intent"])
        with closing(sqlite3.connect(self.store.path)) as db:
            self.assertEqual(legacy_text, db.execute(
                "SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                ("legacy-shape-row",),
            ).fetchone()[0])

        later_target = replace(
            target, expected_parent_revision=first.event.revision,
            expected_state_head_sha256=first.event.event_sha256,
        )
        second = self._commit(
            self._receipt(later_target, "new-shape-receipt"), later_target,
            idempotency_key="new-shape-row", event_type="reviewed", payload={"v": 2},
        )
        current = next(item for item in reopened.authority_transitions()
                       if item["idempotency_key"] == "new-shape-row")
        self.assertEqual(second.event.event_sha256, current["event_sha256"])
        self.assertEqual("reviewed", current["operation_intent"]["event_type"])
        self.assertEqual([], current["operation_intent"]["source_dependencies"])

        malformed_text = canonical_json({**current["target"], "operation_intent": None}).decode("utf-8")
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute(
                "UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                (malformed_text, "new-shape-row"),
            )
            db.commit()
        with self.assertRaises(DigestMismatchError):
            reopened.authority_transitions()

    def test_required_source_revoked_after_validation_blocks_freeze_atomically(self):
        from dataclasses import replace
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.contracts import CheckCatalog, validate_graph_bundle
        from ub_execute.context_bundle.identity import (
            CanonicalRecord, ClassificationContext, RawSourceIdentity,
            classification_target_sha256_for, graph_binding_sha256,
            review_content_sha256, target_snapshot_sha256,
        )

        raw = b"source bound to a later freeze"
        raw_sha = self.store.put_artifact(raw, "text/plain")
        raw_ref = self.store.artifact_reference(raw_sha)
        source = CanonicalRecord("SRC-FRESH", 1, "source", 1, {
            "raw_artifact_ref": {"digest": raw_ref.digest, "media_type": raw_ref.media_type,
                                 "byte_length": raw_ref.byte_length},
            "authority": {"decision_status": "draft"}, "locator": "spec.md#source",
        })
        review = CanonicalRecord("REV-FRESH", 1, "review", 1, {"title": "Approval review"})
        policy_sha = "c" * 64
        source_context = ClassificationContext(
            (RawSourceIdentity(source.reference(), raw_sha, raw_ref.media_type, raw_ref.byte_length),),
            target_snapshot_sha256({}), CheckCatalog(()).content_sha256, {}, 0, None,
        )
        graph_sha = graph_binding_sha256((source,), ())
        source_target_sha = classification_target_sha256_for(
            source.reference(), (), graph_sha, policy_sha, None, source_context,
        )
        source_target = replace(
            self._target("source_approval"), target_record_ref=source.reference(),
            source_record_refs=(), independent_intent_review_ref=review.reference(),
            classification_target_sha256=source_target_sha, graph_binding_sha256=graph_sha,
            prior_manifest_sha256=None, policy_sha256=policy_sha,
            classification_context=source_context,
        )
        source_receipt = self._receipt(source_target, "receipt-source-fresh")
        source_payload = {
            "source_ref": source.reference().to_mapping(), "raw_source_sha256": raw_sha,
            "classification_target_sha256": source_target_sha, "policy_sha256": policy_sha,
            "scope": "source:approve", "independent_review_ref": review.reference().to_mapping(),
        }
        self._commit(
            source_receipt, source_target, idempotency_key="grant-source-fresh",
            event_type="source_approved", payload=source_payload,
        )
        index = self.authority.load_verified_authority_index(policy_sha256=policy_sha)
        validation = validate_graph_bundle(
            (source,), (), mode="canonical", authority_index=index, prior_manifest_sha256=None,
            target_inputs={}, check_catalog=CheckCatalog(()),
            classification_contexts={source.id: source_context}, artifact_store=self.store,
        )
        self.assertTrue(validation.valid, validation.findings)
        self.assertTrue(validation.canonicalizable)
        self.assertTrue(validation.authority_resolved)
        self.assertEqual((), validation.structural_findings)
        self.assertEqual((), validation.authority_findings)
        self.assertEqual((), validation.coverage_findings)
        proof = index.matching_source_approval(source.reference(), raw_sha)[0]
        proof_sha = next(key for key, value in index.proofs.items() if value == proof)
        proof_event = next(event for event in self.store.events(proof.workflow_stream)
                           if event["event_sha256"] == proof.event_sha256)

        target = self._target()
        context = ClassificationContext(
            (RawSourceIdentity(source.reference(), raw_sha, raw_ref.media_type, raw_ref.byte_length),),
            target_snapshot_sha256({}), CheckCatalog(()).content_sha256, {}, 0, None,
        )
        target_graph_sha = graph_binding_sha256((source,), ())
        classification_sha = classification_target_sha256_for(
            target.target_record_ref, (source.reference(),), target_graph_sha,
            target.policy_sha256, target.prior_manifest_sha256, context,
        )
        target = replace(
            target, source_record_refs=(source.reference(),), graph_binding_sha256=target_graph_sha,
            classification_context=context, classification_target_sha256=classification_sha,
        )
        review_payload = {"bundle_sha256": "e" * 64}
        operation_id = "freeze-after-source-revoke"
        validated = prepared = None
        if callable(getattr(self.authority, "prepare_planning_freeze", None)):
            from ub_execute.context_bundle.authority import SourceApprovalDependency

            dependency = SourceApprovalDependency(
                source.reference(), raw_ref, policy_sha, ("source:approve",), review.reference(),
                source_target_sha, proof.receipt_id, "grant-source-fresh",
                source_target.delegation_id, source_target.delegation_version, proof.workflow_stream,
                proof_event["revision"], proof.event_sha256, proof_sha,
            )
            validated = self._validated_freeze(target, (dependency,), review_payload)
            prepared = self.authority.prepare_planning_freeze(validated, target, operation_id=operation_id)
            payload = {
                **review_payload,
                "approval_content_sha256": prepared.approval_content_record.content_sha256,
            }
        else:
            payload = {
                **review_payload,
                "required_source_approval_receipts": [proof.receipt_id],
            }
        receipt = self._receipt(target, "receipt-final-freeze")
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload, (),
        )
        self.authority.revoke(source_receipt["receipt_id"])
        with self.assertRaises(AuthorityError):
            if prepared is not None:
                self.authority.commit_transition(
                    receipt, target, idempotency_key=operation_id, event_type="planning_frozen",
                    payload=payload, validated_freeze=validated, prepared_approval=prepared,
                )
            else:
                self.authority.commit_transition(
                    receipt, target, idempotency_key=operation_id,
                    event_type="planning_frozen", payload=payload,
                )
        self.assertIsNone(self.store.authority_grant(operation_id))
        self.assertEqual([], self.store.events(target.workflow_stream))
        self.assertIsNone(self.store.read_head(target.workflow_stream))
        if prepared is not None:
            self.assertEqual((self.host.freeze_leases[-1].lease_id, "aborted"), self.host.freeze_releases[-1])

    def test_valid_source_proof_and_freeze_commit_bind_one_complete_lease(self):
        from dataclasses import replace
        from ub_execute.context_bundle.authority import SourceApprovalDependency, authority_operation_sha256
        from ub_execute.context_bundle.contracts import CheckCatalog
        from ub_execute.context_bundle.identity import (
            CanonicalRecord, ClassificationContext, RawSourceIdentity,
            classification_target_sha256_for, graph_binding_sha256, review_content_sha256,
            target_snapshot_sha256,
        )

        policy_sha = "c" * 64
        raw = b"source approved for the exact freeze"
        raw_sha = self.store.put_artifact(raw, "text/plain")
        raw_ref = self.store.artifact_reference(raw_sha)
        source = CanonicalRecord("SRC-POSITIVE", 1, "source", 1, {
            "raw_artifact_ref": {"digest": raw_ref.digest, "media_type": raw_ref.media_type,
                                 "byte_length": raw_ref.byte_length},
            "authority": {"decision_status": "draft"}, "locator": "scope.md#approved",
        })
        review = CanonicalRecord("REV-POSITIVE", 1, "review", 1, {"title": "Source review"})
        source_context = ClassificationContext(
            (RawSourceIdentity(source.reference(), raw_sha, raw_ref.media_type, raw_ref.byte_length),),
            target_snapshot_sha256({}), CheckCatalog(()).content_sha256, {}, 0, None,
        )
        source_graph = graph_binding_sha256((source,), ())
        source_target_sha = classification_target_sha256_for(
            source.reference(), (), source_graph, policy_sha, None, source_context,
        )
        source_target = replace(
            self._target("source_approval"), target_record_ref=source.reference(),
            source_record_refs=(), independent_intent_review_ref=review.reference(),
            classification_target_sha256=source_target_sha, graph_binding_sha256=source_graph,
            prior_manifest_sha256=None, policy_sha256=policy_sha, classification_context=source_context,
        )
        source_receipt = self._receipt(source_target, "receipt-source-positive")
        source_payload = {
            "source_ref": source.reference().to_mapping(), "raw_source_sha256": raw_sha,
            "classification_target_sha256": source_target_sha, "policy_sha256": policy_sha,
            "scope": "source:approve", "independent_review_ref": review.reference().to_mapping(),
        }
        self._commit(
            source_receipt, source_target, idempotency_key="grant-source-positive",
            event_type="source_approved", payload=source_payload,
        )
        index = self.authority.load_verified_authority_index(policy_sha256=policy_sha)
        proof = index.matching_source_approval(source.reference(), raw_sha)[0]
        proof_sha = next(key for key, value in index.proofs.items() if value == proof)
        source_event = next(
            event for event in self.store.events(proof.workflow_stream)
            if event["event_sha256"] == proof.event_sha256
        )
        dependency = SourceApprovalDependency(
            source.reference(), raw_ref, policy_sha, ("source:approve",), review.reference(),
            source_target_sha, proof.receipt_id, "grant-source-positive",
            source_target.delegation_id, source_target.delegation_version,
            proof.workflow_stream, source_event["revision"], proof.event_sha256, proof_sha,
        )

        target = self._target()
        freeze_context = ClassificationContext(
            (RawSourceIdentity(source.reference(), raw_sha, raw_ref.media_type, raw_ref.byte_length),),
            target_snapshot_sha256({}), CheckCatalog(()).content_sha256, {}, 0, None,
        )
        freeze_graph = graph_binding_sha256((source,), ())
        freeze_target_sha = classification_target_sha256_for(
            target.target_record_ref, (source.reference(),), freeze_graph,
            target.policy_sha256, target.prior_manifest_sha256, freeze_context,
        )
        target = replace(
            target, source_record_refs=(source.reference(),),
            independent_intent_review_ref=review.reference(), graph_binding_sha256=freeze_graph,
            classification_context=freeze_context, classification_target_sha256=freeze_target_sha,
        )
        base_payload = {"bundle_sha256": "e" * 64}
        validated = self._validated_freeze(target, (dependency,), base_payload)
        provider_with_prior_revocation = HostVerifier()
        provider_with_prior_revocation.provider_revoked_receipts.add("receipt-source-positive")
        denied_authority = AuthorityVerifier(provider_with_prior_revocation, self.store)
        denied_id = "freeze-provider-revoked-source"
        denied_prepared = denied_authority.prepare_planning_freeze(
            validated, target, operation_id=denied_id,
        )
        denied_payload = {
            **base_payload,
            "approval_content_sha256": denied_prepared.approval_content_record.content_sha256,
        }
        denied_receipt = self._receipt(target, "receipt-freeze-provider-denied")
        denied_receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", denied_payload, (),
        )
        with self.assertRaises(AuthorityError):
            denied_authority.commit_transition(
                denied_receipt, target, idempotency_key=denied_id,
                event_type="planning_frozen", payload=denied_payload,
                validated_freeze=validated, prepared_approval=denied_prepared,
            )
        self.assertFalse(self.store.authority_receipt_revoked("receipt-source-positive"))
        self.assertIsNone(self.store.authority_grant(denied_id))
        self.assertEqual([], self.store.events(target.workflow_stream))

        operation_id = "freeze-with-source-positive"
        prepared = self.authority.prepare_planning_freeze(validated, target, operation_id=operation_id)
        payload = {**base_payload,
                   "approval_content_sha256": prepared.approval_content_record.content_sha256}
        receipt = self._receipt(target, "receipt-freeze-source-positive")
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload, (),
        )
        revoke_started = threading.Event()
        provider_revoke_started = threading.Event()
        provider_revoke_finished = threading.Event()
        revoke_thread = None
        provider_revoke_thread = None

        def start_revoke_after_provider_admission(_lease, _operation, _dependencies):
            nonlocal revoke_thread, provider_revoke_thread

            def revoke_source():
                revoke_started.set()
                self.authority.revoke("receipt-source-positive")

            revoke_thread = threading.Thread(target=revoke_source)
            revoke_thread.start()
            self.assertTrue(revoke_started.wait(5))

            def revoke_provider_delegation():
                provider_revoke_started.set()
                self.host.revoke_source_receipt("receipt-source-positive")
                provider_revoke_finished.set()

            provider_revoke_thread = threading.Thread(target=revoke_provider_delegation)
            provider_revoke_thread.start()
            self.assertTrue(provider_revoke_started.wait(5))
            self.assertFalse(provider_revoke_finished.is_set())

        self.host.after_freeze_admission = start_revoke_after_provider_admission
        result = self.authority.commit_transition(
            receipt, target, idempotency_key=operation_id, event_type="planning_frozen",
            payload=payload, validated_freeze=validated, prepared_approval=prepared,
        )
        revoke_thread.join(5)
        provider_revoke_thread.join(5)
        self.assertFalse(revoke_thread.is_alive())
        self.assertFalse(provider_revoke_thread.is_alive())
        self.host.after_freeze_admission = None
        self.assertTrue(self.store.authority_receipt_revoked("receipt-source-positive"))
        self.assertTrue(provider_revoke_finished.is_set())
        self.assertIn("receipt-source-positive", self.host.provider_revoked_receipts)
        self.assertEqual(1, result.event.revision)
        self.assertEqual(validated.dependencies_sha256, self.host.freeze_leases[-1].dependency_set_sha256)
        self.assertEqual(2, len(self.host.freeze_leases[-1].delegation_refs))
        transition = next(
            item for item in self.store.authority_transitions()
            if item["idempotency_key"] == operation_id
        )
        self.assertEqual([dependency.to_mapping()], transition["operation_intent"]["source_dependencies"])
        self.assertEqual((self.host.freeze_leases[-1].lease_id, "committed"), self.host.freeze_releases[-1])
        original_events = self.store.events(target.workflow_stream)
        original_head = self.store.read_head(target.workflow_stream)
        retry = self.authority.commit_transition(
            receipt, target, idempotency_key=operation_id, event_type="planning_frozen",
            payload=payload, validated_freeze=validated, prepared_approval=prepared,
        )
        self.assertTrue(retry.replayed)
        self.assertEqual(result.event.event_sha256, retry.event.event_sha256)
        self.assertEqual(original_events, self.store.events(target.workflow_stream))
        self.assertEqual(original_head, self.store.read_head(target.workflow_stream))
        self.assertEqual(1, len(self.host.freeze_leases))
        self.assertEqual(1, len(self.host.freeze_approvals))

    def test_completed_source_freeze_recovery_reads_history_after_source_revocation(self):
        (source, _review, _raw_ref, _source_target, dependency, target, validated,
         prepared, payload, receipt, operation_id) = self._source_freeze_case("revoked-history")
        committed = self.authority.commit_transition(
            receipt, target, idempotency_key=operation_id, event_type="planning_frozen",
            payload=payload, validated_freeze=validated, prepared_approval=prepared,
        )
        self.assertFalse(committed.replayed)
        self.assertEqual("committed", self.host.freeze_operations[operation_id]["outcome"])
        self.assertEqual(1, len(self.store.events(target.workflow_stream)))

        self.authority.revoke(dependency.receipt_id)
        self.host.revoke_source_receipt(dependency.receipt_id)
        self.assertTrue(self.store.authority_receipt_revoked(dependency.receipt_id))
        events_before = self.store.events(target.workflow_stream)
        head_before = self.store.read_head(target.workflow_stream)
        recovered_authority = AuthorityVerifier(self.host, BundleStore(self.store.path))

        recovered = recovered_authority.recover_planning_freeze(
            receipt, target, idempotency_key=operation_id, event_type="planning_frozen",
            payload=payload, validated_freeze=validated,
        )

        self.assertEqual("committed", recovered["status"])
        from ub_execute.context_bundle.identity import canonical_json
        durable_event = self.store.events(target.workflow_stream)[0]
        recovered_event = recovered["event"]
        self.assertEqual(durable_event, {
            "stream": recovered_event.stream,
            "revision": recovered_event.revision,
            "event_type": recovered_event.event_type,
            "payload": recovered_event.payload,
            "idempotency_key": recovered_event.idempotency_key,
            "created_at": recovered_event.created_at,
            "event_sha256": recovered_event.event_sha256,
            "parent_sha256": recovered_event.parent_sha256,
        })
        self.assertEqual(durable_event["event_sha256"], committed.event.event_sha256)
        self.assertEqual(durable_event["event_type"], committed.event.event_type)
        self.assertEqual(durable_event["idempotency_key"], committed.event.idempotency_key)
        self.assertEqual(durable_event["parent_sha256"], committed.event.parent_sha256)
        self.assertEqual(canonical_json(payload), canonical_json(committed.event.payload))
        self.assertEqual(events_before, self.store.events(target.workflow_stream))
        self.assertEqual(head_before, self.store.read_head(target.workflow_stream))
        self.assertEqual("committed", self.host.freeze_operations[operation_id]["outcome"])
        self.assertEqual(1, len(self.host.freeze_leases))
        self.assertEqual(1, len(self.host.freeze_approvals))
        self.assertEqual("host:user-42", self.host.freeze_operations[operation_id]["lease"].principal_id)
        self.assertEqual("test-host", self.host.freeze_operations[operation_id]["lease"].issuer)
        self.assertEqual(committed.grant.principal_id, recovered["grant"].principal_id)
        self.assertEqual(source.reference(), dependency.source_ref)

    def test_restart_recovery_uses_same_fence_and_accepts_later_valid_head_and_pointer(self):
        from dataclasses import replace

        target = self._target()
        receipt = self._receipt(target, "restart-freeze-receipt")
        first_write = self._state_write("restart-state", {"version": 1})
        self.host.mode = "fail_release"
        with self.assertRaises(AuthorityError):
            self._commit(
                receipt, target, idempotency_key="restart-freeze", event_type="planning_frozen",
                payload={"bundle_sha256": "e" * 64}, state_writes=(first_write,),
            )
        saved_lease = self.host.freeze_leases[-1]
        prepared = self._prepared_freezes["restart-freeze"]
        freeze_payload = {
            "bundle_sha256": "e" * 64,
            "approval_content_sha256": prepared.approval_content_record.content_sha256,
        }

        self.host.mode = "old_owner_active"
        recovered_authority = AuthorityVerifier(self.host, BundleStore(self.store.path))
        with self.assertRaises(AuthorityError):
            recovered_authority.recover_planning_freeze(
                receipt, target, idempotency_key="restart-freeze", event_type="planning_frozen",
                payload=freeze_payload, validated_freeze=self._freeze_validation_for_cached(
                    target, freeze_payload, prepared,
                ), state_writes=(first_write,),
            )
        self.assertEqual([], self.host.freeze_releases)
        self.assertEqual(saved_lease, self.host.freeze_operations["restart-freeze"]["lease"])

        later_target = replace(
            target, action="task_review", workflow_stream=target.workflow_stream,
            expected_parent_revision=1, expected_state_head_sha256=self.store.read_head(target.workflow_stream).digest,
        )
        later_receipt = self._receipt(later_target, "restart-later-review")
        later_write = self._state_write("restart-state", {"version": 2})
        self.host.mode = None
        later = self._commit(
            later_receipt, later_target, idempotency_key="restart-later-transition",
            event_type="reviewed", payload={"review": "complete"}, state_writes=(later_write,),
        )
        self.assertEqual(2, later.head.revision)

        validation_payload = {"bundle_sha256": "e" * 64}
        validated_freeze = self._freeze_validation_for_cached(target, validation_payload, prepared)
        recovered = recovered_authority.recover_planning_freeze(
            receipt, target, idempotency_key="restart-freeze", event_type="planning_frozen",
            payload=freeze_payload, validated_freeze=validated_freeze, state_writes=(first_write,),
        )
        self.assertEqual("committed", recovered["status"])
        self.assertEqual(1, recovered["event"].revision)
        self.assertEqual(later.head, BundleStore(self.store.path).read_head(target.workflow_stream))
        self.assertEqual(later_write.to_tuple()[2], BundleStore(self.store.path).read_context_state("context-v1", "restart-state"))
        self.assertEqual(2, len(BundleStore(self.store.path).events(target.workflow_stream)))
        self.assertEqual((saved_lease.lease_id, "committed"), self.host.freeze_releases[-1])
        self.assertEqual(1, len(self.host.freeze_leases))
        self.assertEqual(1, len(self.host.freeze_approvals))
        events_before_retry = BundleStore(self.store.path).events(target.workflow_stream)
        head_before_retry = BundleStore(self.store.path).read_head(target.workflow_stream)
        retry = recovered_authority.recover_planning_freeze(
            receipt, target, idempotency_key="restart-freeze", event_type="planning_frozen",
            payload=freeze_payload, validated_freeze=validated_freeze, state_writes=(first_write,),
        )
        self.assertEqual("committed", retry["status"])
        self.assertEqual(recovered["event"], retry["event"])
        self.assertEqual(head_before_retry, BundleStore(self.store.path).read_head(target.workflow_stream))
        self.assertEqual(events_before_retry, BundleStore(self.store.path).events(target.workflow_stream))
        self.assertEqual(1, len(self.host.freeze_releases))
        self.assertEqual(1, len(self.host.freeze_leases))
        self.assertEqual(1, len(self.host.freeze_approvals))

    def test_recovery_rejects_later_pointer_without_exact_successor_write_proof(self):
        import json
        import sqlite3
        from dataclasses import replace
        from ub_execute.context_bundle.errors import ConcurrentWriteError, DigestMismatchError
        from ub_execute.context_bundle.identity import canonical_json, sha256_bytes

        cases = (
            ("unrelated_event", DigestMismatchError),
            ("wrong_namespace", DigestMismatchError),
            ("wrong_key", DigestMismatchError),
            ("wrong_value", DigestMismatchError),
            ("missing_intent", ConcurrentWriteError),
            ("corrupted_intent", DigestMismatchError),
            ("successor_key", ConcurrentWriteError),
            ("successor_receipt_id", ConcurrentWriteError),
            ("successor_receipt_target", ConcurrentWriteError),
        )
        for case, expected_error in cases:
            with self.subTest(case=case):
                stream = "workflow:pointer-successor-" + case
                target = replace(self._target(), workflow_stream=stream)
                operation_id = "pointer-successor-freeze-" + case
                state_key = "pointer-successor-value-" + case
                first_write = self._state_write(state_key, {"version": 1})
                receipt = self._receipt(target, "receipt-" + case)
                self.host.mode = "fail_release"
                with self.assertRaises(AuthorityError):
                    self._commit(
                        receipt, target, idempotency_key=operation_id,
                        event_type="planning_frozen", payload={"bundle_sha256": "e" * 64},
                        state_writes=(first_write,),
                    )

                prepared = self._prepared_freezes[operation_id]
                freeze_payload = {
                    "bundle_sha256": "e" * 64,
                    "approval_content_sha256": prepared.approval_content_record.content_sha256,
                }
                prior_head = self.store.read_head(stream)
                later_target = replace(
                    target, action="task_review", expected_parent_revision=prior_head.revision,
                    expected_state_head_sha256=prior_head.digest,
                )
                if case == "unrelated_event":
                    later_write = self._state_write(state_key + "-other", {"version": 2})
                elif case == "wrong_namespace":
                    later_write = replace(
                        self._state_write(state_key, {"version": 2}), namespace="other-context",
                    )
                elif case == "wrong_key":
                    later_write = replace(
                        self._state_write(state_key, {"version": 2}), key=state_key + "-other",
                    )
                else:
                    later_write = self._state_write(state_key, {"version": 2})
                later_operation_id = "pointer-successor-later-" + case
                self.host.mode = None
                later = self._commit(
                    self._receipt(later_target, "later-receipt-" + case), later_target,
                    idempotency_key=later_operation_id, event_type="reviewed",
                    payload={"review": "complete"}, state_writes=(later_write,),
                )

                db = sqlite3.connect(self.store.path)
                try:
                    if case in {"unrelated_event", "wrong_namespace", "wrong_key"}:
                        cursor = db.execute(
                            "UPDATE bundle_context_state SET updated_event_sha256=? "
                            "WHERE namespace='context-v1' AND state_key=?",
                            (later.event.event_sha256, state_key),
                        )
                        self.assertEqual(1, cursor.rowcount)
                    elif case == "wrong_value":
                        prior_value = canonical_json(first_write.to_tuple()[2]).decode("utf-8")
                        cursor = db.execute(
                            "UPDATE bundle_context_state SET value_json=?,value_sha256=? "
                            "WHERE namespace='context-v1' AND state_key=?",
                            (prior_value, sha256_bytes(prior_value.encode("utf-8")), state_key),
                        )
                        self.assertEqual(1, cursor.rowcount)
                    elif case in {"missing_intent", "corrupted_intent"}:
                        row = db.execute(
                            "SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                            (later_operation_id,),
                        ).fetchone()
                        stored = json.loads(row[0])
                        if case == "missing_intent":
                            stored.pop("operation_intent")
                        else:
                            stored["operation_intent"]["state_writes"] = []
                        db.execute(
                            "UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                            (canonical_json(stored).decode("utf-8"), later_operation_id),
                        )
                    elif case == "successor_key":
                        transition = next(
                            item for item in self.store.authority_transitions()
                            if item["idempotency_key"] == later_operation_id
                        )
                        alternate_key = later_operation_id + "-valid-grant"
                        alternate_grant = self.store.resolve_authority_grant(
                            alternate_key, transition["receipt"]["receipt_id"],
                            fresh_admission=lambda _permission: {
                                "principal_id": transition["principal_id"],
                                "issuer": transition["issuer"],
                                "request_digest": transition["request_digest"],
                            },
                        )
                        self.assertEqual(transition["receipt"]["receipt_id"], alternate_grant["receipt_id"])
                        cursor = db.execute(
                            "UPDATE bundle_authority_transitions SET idempotency_key=? WHERE idempotency_key=?",
                            (alternate_key, later_operation_id),
                        )
                        self.assertEqual(1, cursor.rowcount)
                    elif case in {"successor_receipt_id", "successor_receipt_target"}:
                        row = db.execute(
                            "SELECT receipt_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                            (later_operation_id,),
                        ).fetchone()
                        stored_receipt = json.loads(row[0])
                        if case == "successor_receipt_id":
                            stored_receipt["receipt_id"] = "different-receipt-id"
                        else:
                            stored_receipt["target"] = {
                                **stored_receipt["target"], "policy_sha256": "0" * 64,
                            }
                        db.execute(
                            "UPDATE bundle_authority_transitions SET receipt_json=? WHERE idempotency_key=?",
                            (canonical_json(stored_receipt).decode("utf-8"), later_operation_id),
                        )
                    db.commit()
                finally:
                    db.close()

                recovered = AuthorityVerifier(self.host, BundleStore(self.store.path))
                with self.assertRaises(expected_error):
                    recovered.recover_planning_freeze(
                        receipt, target, idempotency_key=operation_id,
                        event_type="planning_frozen", payload=freeze_payload,
                        validated_freeze=self._freeze_validation_for_cached(
                            target, {"bundle_sha256": "e" * 64}, prepared,
                        ), state_writes=(first_write,),
                    )

    def test_public_freeze_recovery_reads_long_lineage_in_bounded_pages(self):
        import gc
        import weakref
        from unittest.mock import patch
        from ub_execute.context_bundle import storage as storage_module
        from ub_execute.context_bundle.storage import MAX_EVENT_PAGE_ROWS

        target = self._target()
        receipt = self._receipt(target, "bounded-lineage-receipt")
        write = self._state_write("bounded-lineage-state", {"version": 1})
        self.host.mode = "fail_release"
        with self.assertRaises(AuthorityError):
            self._commit(
                receipt, target, idempotency_key="bounded-lineage-operation",
                event_type="planning_frozen", payload={"bundle_sha256": "e" * 64},
                state_writes=(write,),
            )

        prepared = self._prepared_freezes["bounded-lineage-operation"]
        payload = {
            "bundle_sha256": "e" * 64,
            "approval_content_sha256": prepared.approval_content_record.content_sha256,
        }
        validated = self._freeze_validation_for_cached(
            target, {"bundle_sha256": "e" * 64}, prepared,
        )
        for index in range(80):
            head = self.store.read_head(target.workflow_stream)
            self.store.append_event(
                target.workflow_stream, head.revision, "history_note", {"index": index},
            )

        real_connect = sqlite3.connect
        bounded_reads = {"fetchall": 0, "rows": 0, "pages": 0, "scans": 0}
        event_references = []
        max_live_events = [0]

        class TrackedEvent(dict):
            pass

        original_event_from_row = storage_module._event_from_row

        def track_event_from_row(stream, row):
            gc.collect()
            live_count = sum(reference() is not None for reference in event_references)
            max_live_events[0] = max(max_live_events[0], live_count)
            tracked = TrackedEvent(original_event_from_row(stream, row))
            event_references.append(weakref.ref(tracked))
            return tracked

        class EventHistoryCursor:
            def __init__(self, cursor):
                self._cursor = cursor

            def fetchall(self):
                bounded_reads["fetchall"] += 1
                return self._cursor.fetchall()

            def fetchmany(self, size=None):
                rows = self._cursor.fetchmany(size)
                bounded_reads["pages"] += 1
                bounded_reads["rows"] += len(rows)
                self.assert_page_bound(size, len(rows))
                return rows

            @staticmethod
            def assert_page_bound(size, count):
                if (size is None or size > MAX_EVENT_PAGE_ROWS
                        or count > MAX_EVENT_PAGE_ROWS):
                    raise AssertionError("The event lineage read exceeded its page bound.")

            def __getattr__(self, name):
                return getattr(self._cursor, name)

        class ConnectionProxy:
            def __init__(self, connection):
                self._connection = connection

            def execute(self, sql, parameters=()):
                cursor = self._connection.execute(sql, parameters)
                normalized = " ".join(sql.upper().split())
                if ("FROM BUNDLE_EVENTS WHERE STREAM=? ORDER BY REVISION" in normalized
                        and "SELECT REVISION,EVENT_TYPE,PAYLOAD,IDEMPOTENCY_KEY,CREATED_AT,EVENT_SHA256,PARENT_SHA256" in normalized):
                    bounded_reads["scans"] += 1
                    return EventHistoryCursor(cursor)
                return cursor

            def __getattr__(self, name):
                return getattr(self._connection, name)

        def bounded_connect(*args, **kwargs):
            return ConnectionProxy(real_connect(*args, **kwargs))

        self.host.mode = None
        reopened = AuthorityVerifier(self.host, BundleStore(self.store.path))
        with patch("sqlite3.connect", side_effect=bounded_connect), patch.object(
            storage_module, "_event_from_row", side_effect=track_event_from_row,
        ):
            recovered = reopened.recover_planning_freeze(
                receipt, target, idempotency_key="bounded-lineage-operation",
                event_type="planning_frozen", payload=payload,
                validated_freeze=validated, state_writes=(write,),
            )

        self.assertEqual("committed", recovered["status"])
        self.assertEqual(1, recovered["event"].revision)
        self.assertEqual(0, bounded_reads["fetchall"])
        self.assertGreaterEqual(bounded_reads["scans"], 1)
        self.assertGreaterEqual(bounded_reads["pages"], 3)
        self.assertGreaterEqual(bounded_reads["rows"], 81)
        self.assertEqual(0, bounded_reads["rows"] % 81)
        self.assertLessEqual(max_live_events[0], 8)

    def test_public_freeze_recovery_checks_first_middle_and_last_events(self):
        from dataclasses import replace
        from ub_execute.context_bundle.errors import DigestMismatchError

        for damaged_revision in (1, 3, 5):
            with self.subTest(damaged_revision=damaged_revision):
                store_path = Path(self._temporary.name) / f"lineage-corruption-{damaged_revision}.sqlite3"
                self.store = BundleStore(store_path)
                self.host = HostVerifier()
                self.authority = AuthorityVerifier(self.host, self.store)
                target = self._target()
                for index in range(3):
                    self.store.append_event(
                        target.workflow_stream, index, "history_note", {"index": index},
                    )
                head = self.store.read_head(target.workflow_stream)
                target = replace(
                    target, expected_parent_revision=head.revision,
                    expected_state_head_sha256=head.digest,
                )
                key = f"lineage-corruption-{damaged_revision}"
                receipt = self._receipt(target, "receipt-" + key)
                self.host.mode = "fail_release"
                with self.assertRaises(AuthorityError):
                    self._commit(
                        receipt, target, idempotency_key=key,
                        event_type="planning_frozen", payload={"bundle_sha256": "e" * 64},
                    )
                prepared = self._prepared_freezes[key]
                base_payload = {"bundle_sha256": "e" * 64}
                payload = {
                    **base_payload,
                    "approval_content_sha256": prepared.approval_content_record.content_sha256,
                }
                validated = self._freeze_validation_for_cached(target, base_payload, prepared)
                head = self.store.read_head(target.workflow_stream)
                self.store.append_event(
                    target.workflow_stream, head.revision, "history_note", {"after": True},
                )

                db = sqlite3.connect(store_path)
                try:
                    db.execute("DROP TRIGGER bundle_events_no_update")
                    db.execute(
                        "UPDATE bundle_events SET payload=? WHERE stream=? AND revision=?",
                        (json.dumps({"damaged_revision": damaged_revision}),
                         target.workflow_stream, damaged_revision),
                    )
                    db.commit()
                finally:
                    db.close()

                self.host.mode = None
                recovered_authority = AuthorityVerifier(self.host, BundleStore(store_path))
                with self.assertRaisesRegex(
                    DigestMismatchError, "The source approval event lineage is invalid\\.",
                ):
                    recovered_authority.recover_planning_freeze(
                        receipt, target, idempotency_key=key, event_type="planning_frozen",
                        payload=payload, validated_freeze=validated,
                    )

    def test_restart_recovery_closes_absent_transition_only_under_same_lease(self):
        from ub_execute.context_bundle.authority import StateWrite
        from ub_execute.context_bundle.contracts import ArtifactReference

        target = self._target()
        receipt = self._receipt(target, "restart-abort-receipt")
        missing_artifact_write = StateWrite(
            "context-v1", "missing-on-disk", self._state_write("unused", {"v": 1}).record_ref,
            ArtifactReference("f" * 64, "application/json", 10),
        )
        self.host.mode = "fail_release"
        with self.assertRaises(AuthorityError):
            self._commit(
                receipt, target, idempotency_key="restart-abort", event_type="planning_frozen",
                payload={"bundle_sha256": "e" * 64}, state_writes=(missing_artifact_write,),
            )
        self.assertIsNone(BundleStore(self.store.path).authority_grant("restart-abort"))
        prepared = self._prepared_freezes["restart-abort"]
        validation_payload = {"bundle_sha256": "e" * 64}
        validated = self._freeze_validation_for_cached(target, validation_payload, prepared)
        self.host.mode = None
        self.host.freeze_operations["restart-abort"]["outcome"] = "aborted"
        recovered = AuthorityVerifier(self.host, BundleStore(self.store.path)).recover_planning_freeze(
            receipt, target, idempotency_key="restart-abort", event_type="planning_frozen",
            payload={**validation_payload, "approval_content_sha256": prepared.approval_content_record.content_sha256},
            validated_freeze=validated, state_writes=(missing_artifact_write,),
        )
        self.assertEqual({"status": "aborted", "event": None}, recovered)
        self.assertIsNone(BundleStore(self.store.path).authority_grant("restart-abort"))
        self.assertEqual([], BundleStore(self.store.path).events(target.workflow_stream))
        self.assertEqual((self.host.freeze_leases[-1].lease_id, "aborted"), self.host.freeze_releases[-1])

    def test_process_death_recovers_transaction_rollback_and_commit_without_replay(self):
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.identity import canonical_json, sha256_bytes

        def prepare(key, state_write):
            target = self._target()
            base_payload = {"bundle_sha256": "e" * 64, "process_case": key}
            validated = self._validated_freeze(target, (), base_payload)
            prepared = self.authority.prepare_planning_freeze(
                validated, target, operation_id=key,
            )
            payload = {
                **base_payload,
                "approval_content_sha256": prepared.approval_content_record.content_sha256,
            }
            receipt = self._receipt(target, "receipt:" + key)
            operation_sha = authority_operation_sha256(
                target, "planning_frozen", payload, (state_write,),
            )
            receipt["operation_sha256"] = operation_sha
            operation = {
                "operation_id": key, "operation_sha256": operation_sha,
                "target": target.to_claim(), "event_type": "planning_frozen",
                "payload_sha256": sha256_bytes(canonical_json(payload)),
                "state_writes": [state_write.to_tuple()],
            }
            self.host.admit_planning_freeze(prepared, receipt, operation, ())
            return target, receipt, payload, validated, prepared, (state_write,)

        context = multiprocessing.get_context("fork")

        # Kill a real child after BEGIN IMMEDIATE and current admission. SQLite
        # must roll back before recovery can classify the absent operation.
        rollback_write = self._state_write("process-rollback", {"case": "rollback"})
        rollback = prepare("process-rollback", rollback_write)
        entered, resume = context.Event(), context.Event()
        result_queue = context.Queue()
        child = context.Process(
            target=_freeze_commit_child,
            args=(self.authority, rollback[1], rollback[0], "process-rollback",
                  rollback[2], rollback[5], rollback[3], rollback[4], entered, resume,
                  result_queue, True),
        )
        child.start()
        if not entered.wait(10):
            child.join(2)
            details = result_queue.get(timeout=2) if not child.is_alive() else None
            self.fail(f"child did not enter the admitted write transaction: {details!r}, exit={child.exitcode}")
        self.host.mode = "old_owner_active"
        with self.assertRaises(AuthorityError):
            AuthorityVerifier(self.host, BundleStore(self.store.path)).recover_planning_freeze(
                rollback[1], rollback[0], idempotency_key="process-rollback",
                event_type="planning_frozen", payload=rollback[2], validated_freeze=rollback[3],
                state_writes=rollback[5],
            )
        self.assertEqual([], self.host.freeze_releases)
        child.terminate()
        child.join(10)
        self.assertFalse(child.is_alive())
        self.host.mode = None
        recovered_authority = AuthorityVerifier(self.host, BundleStore(self.store.path))
        aborted = recovered_authority.recover_planning_freeze(
            rollback[1], rollback[0], idempotency_key="process-rollback",
            event_type="planning_frozen", payload=rollback[2], validated_freeze=rollback[3],
            state_writes=rollback[5],
        )
        self.assertEqual({"status": "aborted", "event": None}, aborted)
        self.assertIsNone(BundleStore(self.store.path).authority_grant("process-rollback"))
        self.assertEqual([], BundleStore(self.store.path).events(rollback[0].workflow_stream))
        self.assertEqual((self.host.freeze_leases[0].lease_id, "aborted"), self.host.freeze_releases[-1])

        # A different child commits its exact operation, then exits when the
        # external provider's release call is interrupted. Recovery reads the
        # durable event and releases that same held operation without replay.
        committed_write = self._state_write("process-commit", {"case": "committed"})
        committed = prepare("process-commit", committed_write)
        self.host.mode = "fail_release"
        entered2, resume2 = context.Event(), context.Event()
        result_queue2 = context.Queue()
        child2 = context.Process(
            target=_freeze_commit_child,
            args=(self.authority, committed[1], committed[0], "process-commit",
                  committed[2], committed[5], committed[3], committed[4], entered2,
                  resume2, result_queue2, False),
        )
        child2.start()
        child2.join(10)
        self.assertFalse(child2.is_alive())
        child_result = result_queue2.get(timeout=5)
        self.assertEqual({"outcome": "committed_after_release_error", "has_grant": True,
                          "event_count": 1}, child_result)
        self.host.mode = None
        committed_result = recovered_authority.recover_planning_freeze(
            committed[1], committed[0], idempotency_key="process-commit",
            event_type="planning_frozen", payload=committed[2], validated_freeze=committed[3],
            state_writes=committed[5],
        )
        self.assertEqual("committed", committed_result["status"])
        events = BundleStore(self.store.path).events(committed[0].workflow_stream)
        self.assertEqual(1, len(events))
        self.assertEqual(committed_result["event"].event_sha256, events[0]["event_sha256"])
        self.assertEqual(committed_write.to_tuple()[2], BundleStore(self.store.path).read_context_state(
            "context-v1", "process-commit",
        ))
        self.assertEqual((self.host.freeze_leases[1].lease_id, "committed"), self.host.freeze_releases[-1])
        self.assertEqual(2, len(self.host.freeze_leases))
        self.assertEqual(2, len(self.host.freeze_approvals))

    def test_freeze_approval_is_closed_and_authenticated_actor_controls_the_new_grant(self):
        from dataclasses import replace
        from ub_execute.context_bundle.authority import (
            PreparedPlanningFreezeApproval, ValidatedPlanningFreeze, authority_operation_sha256,
        )
        from ub_execute.context_bundle.identity import CanonicalRecord, context_identity_sha256

        target = self._target()
        base_payload = {"bundle_sha256": "e" * 64}
        validated = self._validated_freeze(target, (), base_payload)
        with self.assertRaises(AuthorityError):
            ValidatedPlanningFreeze(
                validated.review_content_sha256, validated.target_ref, (), validated.graph_sha256,
                validated.manifest_sha256, validated.policy_sha256, validated.catalog_sha256,
                validated.target_inputs_sha256, validated.derivation_policy_sha256,
                validated.validator_version, validated.validation_result_sha256,
            )

        operation_id = "freeze-approval-closed"
        prepared = self.authority.prepare_planning_freeze(validated, target, operation_id=operation_id)
        request = prepared.approval_content_record.body["approval_request"]
        self.assertNotIn("authenticated_actor_id", request)
        self.assertNotIn("authenticated_issuer", request)
        self.assertEqual("freeze_approval_content", prepared.approval_content_record.kind)
        self.assertEqual("host:user-42", prepared.approval_content_record.body["authenticated_actor_id"])
        self.assertNotIn("final_receipt", prepared.approval_content_record.body)
        self.assertNotIn("operation_sha256", prepared.approval_content_record.body)
        original_request = prepared.approval_content_record.body["approval_request"]
        changed_request_digests = set()
        for field, original_value in original_request.items():
            changed = dict(original_request)
            if isinstance(original_value, str):
                changed[field] = original_value + "-changed"
            elif isinstance(original_value, int):
                changed[field] = original_value + 1
            elif isinstance(original_value, (list, tuple)):
                changed[field] = [*original_value, "changed"]
            elif isinstance(original_value, Mapping):
                changed[field] = {**original_value, "changed": True}
            elif original_value is None:
                changed[field] = "f" * 64
            else:
                self.fail(f"uncovered approval request value type for {field}")
            changed_request_digests.add(context_identity_sha256("planning_freeze_request", changed))
        self.assertEqual(len(original_request), len(changed_request_digests))
        self.assertNotIn(prepared.request_sha256, changed_request_digests)
        bad_prepared = replace(prepared, request_sha256="f" * 64)
        bad_payload = {
            **base_payload,
            "approval_content_sha256": prepared.approval_content_record.content_sha256,
        }
        bad_receipt = self._receipt(target, "receipt-forged-preparation")
        bad_receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", bad_payload, (),
        )
        with self.assertRaises(AuthorityError):
            self.authority.commit_transition(
                bad_receipt, target, idempotency_key=operation_id, event_type="planning_frozen",
                payload=bad_payload, validated_freeze=validated, prepared_approval=bad_prepared,
            )
        self.assertIsNone(self.store.authority_grant(operation_id))
        self.assertEqual([], self.store.events(target.workflow_stream))

        mismatch_id = "freeze-actor-mismatch"
        prepared_a = self.authority.prepare_planning_freeze(validated, target, operation_id=mismatch_id)
        mismatch_payload = {
            **base_payload,
            "approval_content_sha256": prepared_a.approval_content_record.content_sha256,
        }
        mismatch_receipt = {**self._receipt(target, "receipt-b-mismatch"), "host_signature": "signature-b"}
        mismatch_receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", mismatch_payload, (),
        )
        alternate = AuthorityVerifier(AlternatePrincipalVerifier(), self.store)
        with self.assertRaises(AuthorityError):
            alternate.commit_transition(
                mismatch_receipt, target, idempotency_key=mismatch_id,
                event_type="planning_frozen", payload=mismatch_payload,
                validated_freeze=validated, prepared_approval=prepared_a,
            )
        self.assertIsNone(self.store.authority_grant(mismatch_id))
        self.assertEqual([], self.store.events(target.workflow_stream))

        class PrincipalBFreezeVerifier(AlternatePrincipalVerifier):
            def approve_planning_freeze(self, approval_request):
                record = CanonicalRecord(
                    "freeze-approval-content:" + approval_request.operation_id,
                    1, "freeze_approval_content", 1,
                    {"approval_request": approval_request.to_mapping(),
                     "authenticated_actor_id": "host:user-99",
                     "authenticated_issuer": "test-host-b"},
                )
                return PreparedPlanningFreezeApproval(
                    approval_request.request_sha256, record, "host:user-99", "test-host-b",
                    {"test_signature": "approval-valid"},
                )

        verifier_b = PrincipalBFreezeVerifier()
        authority_b = AuthorityVerifier(verifier_b, self.store)
        operation_b = "freeze-approval-valid-b"
        prepared_b = authority_b.prepare_planning_freeze(validated, target, operation_id=operation_b)
        payload_b = {
            **base_payload,
            "approval_content_sha256": prepared_b.approval_content_record.content_sha256,
        }
        receipt_b = {**self._receipt(target, "receipt-valid-b"), "host_signature": "signature-b"}
        receipt_b["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload_b, (),
        )
        committed = authority_b.commit_transition(
            receipt_b, target, idempotency_key=operation_b, event_type="planning_frozen",
            payload=payload_b, validated_freeze=validated, prepared_approval=prepared_b,
        )
        self.assertEqual("host:user-99", committed.grant.principal_id)
        stored = next(item for item in self.store.authority_transitions()
                      if item["idempotency_key"] == operation_b)
        self.assertEqual("test-host-b", stored["issuer"])
        self.assertEqual(1, len(self.store.events(target.workflow_stream)))

    def test_freeze_provider_approval_lease_expiry_and_loss_fail_closed(self):
        from ub_execute.context_bundle.authority import authority_operation_sha256

        target = self._target()
        for mode in ("bad_freeze_approval", "deny_freeze_lease", "expired_freeze_lease",
                     "lost_freeze_lease", "changed_freeze_epoch"):
            with self.subTest(mode=mode):
                operation_id = "freeze-provider-" + mode
                base_payload = {"bundle_sha256": "e" * 64, "mode": mode}
                validated = self._validated_freeze(target, (), base_payload)
                self.host.mode = mode
                if mode == "bad_freeze_approval":
                    with self.assertRaises(AuthorityError):
                        self.authority.prepare_planning_freeze(
                            validated, target, operation_id=operation_id,
                        )
                else:
                    prepared = self.authority.prepare_planning_freeze(
                        validated, target, operation_id=operation_id,
                    )
                    payload = {
                        **base_payload,
                        "approval_content_sha256": prepared.approval_content_record.content_sha256,
                    }
                    receipt = self._receipt(target, "receipt:" + operation_id)
                    receipt["operation_sha256"] = authority_operation_sha256(
                        target, "planning_frozen", payload, (),
                    )
                    with self.assertRaises(AuthorityError):
                        self.authority.commit_transition(
                            receipt, target, idempotency_key=operation_id,
                            event_type="planning_frozen", payload=payload,
                            validated_freeze=validated, prepared_approval=prepared,
                        )
                self.assertIsNone(self.store.authority_grant(operation_id))
                self.assertEqual([], self.store.events(target.workflow_stream))
        self.host.mode = None

    def test_freeze_payload_must_match_the_sealed_review_content_digest(self):
        from ub_execute.context_bundle.authority import authority_operation_sha256

        target = self._target()
        original = {"bundle_sha256": "e" * 64, "review_title": "Approved title"}
        validated = self._validated_freeze(target, (), original)
        operation_id = "freeze-content-mismatch"
        prepared = self.authority.prepare_planning_freeze(validated, target, operation_id=operation_id)
        payload = {
            "bundle_sha256": original["bundle_sha256"],
            "review_title": "Changed after approval",
            "approval_content_sha256": prepared.approval_content_record.content_sha256,
        }
        receipt = self._receipt(target, "receipt-content-mismatch")
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload, (),
        )
        with self.assertRaises(AuthorityError):
            self.authority.commit_transition(
                receipt, target, idempotency_key=operation_id, event_type="planning_frozen",
                payload=payload, validated_freeze=validated, prepared_approval=prepared,
            )
        self.assertIsNone(self.store.authority_grant(operation_id))
        self.assertEqual([], self.store.events(target.workflow_stream))
        self.assertEqual([], self.host.freeze_leases)

    def _freeze_validation_for_cached(self, target, base_payload, prepared):
        from ub_execute.context_bundle.authority import _seal_validated_planning_freeze
        from ub_execute.context_bundle.identity import review_content_sha256

        return _seal_validated_planning_freeze(
            review_content_sha256=review_content_sha256(base_payload),
            target_ref=target.target_record_ref, source_inventory=(),
            graph_sha256=target.graph_binding_sha256, manifest_sha256=target.prior_manifest_sha256,
            policy_sha256=target.policy_sha256, catalog_sha256="1" * 64,
            target_inputs_sha256="2" * 64, derivation_policy_sha256="3" * 64,
            validator_version="test-validator-v1", validation_result_sha256="4" * 64,
        )


if __name__ == "__main__":
    unittest.main()
class _AuthorityStorageDraftMethods:
    """Methods bind to existing unittest fixtures. This class is not a TestCase."""

    # Insert this method into BundleAuthorityTests.
    def test_a1_public_authority_value_shapes_reject_each_missing_field(self):
        from ub_execute.context_bundle.authority import (
            AuthorityVerifier, StateWrite, VerifiedPrincipal,
        )
        from ub_execute.context_bundle.identity import RecordRef

        for principal, issuer in ((" ", "issuer"), ("principal", " ")):
            with self.subTest(principal=principal, issuer=issuer), self.assertRaises(AuthorityError):
                VerifiedPrincipal(principal, issuer)
        ref = RecordRef("state", 1, "bundle", 1, "a" * 64)
        from ub_execute.context_bundle.contracts import ArtifactReference
        artifact = ArtifactReference("a" * 64, "application/json", 1)
        for namespace, key in ((" ", "key"), ("namespace", " ")):
            with self.subTest(namespace=namespace, key=key), self.assertRaises(AuthorityError):
                StateWrite(namespace, key, ref, artifact)
        with self.assertRaises(AuthorityError):
            StateWrite("namespace", "key", ref, object())
        class MissingHistoricalRead(type(self.host)):
            admit_historical_read = None
        with self.assertRaises(AuthorityError):
            AuthorityVerifier(MissingHistoricalRead(), self.store)
        with self.assertRaises(AuthorityError):
            AuthorityVerifier(self.host, object())

    # Insert this helper and the A2-A7 methods into AtomicAuthorityTransitionTests.
    def _classification_case(self, revision=1, context="case"):
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.contracts import CheckCatalog
        from ub_execute.context_bundle.identity import (
            CanonicalRecord, ClassificationContext, GraphEdge, RawSourceIdentity,
            classification_target_sha256_for, graph_binding_sha256, target_snapshot_sha256,
        )
        source_id = "SRC-" + context.upper()
        source_bytes = ("source bytes for " + context).encode()
        source_sha = self.store.put_artifact(source_bytes, "application/octet-stream")
        source_artifact = self.store.artifact_reference(source_sha)
        source = CanonicalRecord(source_id, 1, "source", 1, {
            "locator": "spec.md#" + context,
            "raw_artifact_ref": {"digest": source_artifact.digest,
                                 "media_type": source_artifact.media_type,
                                 "byte_length": source_artifact.byte_length},
        })
        record = CanonicalRecord("REQ-CASE", revision, "requirement", 1, {
            "obligation": "informative", "source_refs": [source_id], "context": context,
        })
        edge = GraphEdge("requirement.source_refs.v1", record.reference(), source.reference(), {})
        graph_sha = graph_binding_sha256((source, record), (edge,))
        target = self._target("classification_amendment")
        catalog = CheckCatalog(())
        context_value = ClassificationContext(
            (RawSourceIdentity(source.reference(), source_sha, source_artifact.media_type, len(source_bytes)),),
            target_snapshot_sha256({}), catalog.content_sha256, {}, 0, None,
        )
        target = dc_replace(
            target, workflow_stream="workflow:classification-" + context,
            target_record_ref=record.reference(), source_record_refs=(source.reference(),),
            graph_binding_sha256=graph_sha,
            classification_context=context_value,
            classification_target_sha256=classification_target_sha256_for(
                record.reference(), (source.reference(),), graph_sha,
                target.policy_sha256, target.prior_manifest_sha256, context_value,
            ),
        )
        payload = {
            "record_ref": target.target_record_ref.to_mapping(),
            "classification_target_sha256": target.classification_target_sha256,
            "graph_binding_sha256": target.graph_binding_sha256,
            "policy_sha256": target.policy_sha256,
            "report_set_sha256": target.report_set_sha256,
            "prior_manifest_sha256": target.prior_manifest_sha256,
            "independent_intent_review_ref": target.independent_intent_review_ref.to_mapping(),
        }
        receipt = self._receipt(target, "classification-" + context + "-receipt")
        self._commit(receipt, target, idempotency_key="classification-" + context,
                     event_type="classification_amended", payload=payload)
        return target, receipt, payload, source, record

    def _source_approval_case(self, label="source"):
        """Create one complete source approval through the public transition API."""
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.contracts import CheckCatalog
        from ub_execute.context_bundle.identity import (
            CanonicalRecord, ClassificationContext, RawSourceIdentity,
            classification_target_sha256_for, graph_binding_sha256, target_snapshot_sha256,
        )

        self.store = BundleStore(Path(self._temporary.name) / ("source-" + label + "-" + str(time.time_ns()) + ".sqlite"))
        self.authority = AuthorityVerifier(self.host, self.store)
        raw = ("approved raw bytes for " + label).encode("utf-8")
        raw_sha = self.store.put_artifact(raw, "text/plain")
        raw_ref = self.store.artifact_reference(raw_sha)
        source = CanonicalRecord("SRC-" + label, 1, "source", 1, {
            "raw_artifact_ref": {"digest": raw_ref.digest, "media_type": raw_ref.media_type,
                                 "byte_length": raw_ref.byte_length},
            "locator": "reviewed.md#" + label,
        })
        review = CanonicalRecord("REV-" + label, 1, "review", 1, {"title": "review"})
        catalog = CheckCatalog(())
        context = ClassificationContext(
            (RawSourceIdentity(source.reference(), raw_sha, raw_ref.media_type, len(raw)),),
            target_snapshot_sha256({}), catalog.content_sha256, {}, 0, None,
        )
        graph_sha = graph_binding_sha256((source,), ())
        policy_sha = "c" * 64
        target_sha = classification_target_sha256_for(
            source.reference(), (), graph_sha, policy_sha, None, context,
        )
        target = dc_replace(
            self._target("source_approval"), target_record_ref=source.reference(),
            independent_intent_review_ref=review.reference(), graph_binding_sha256=graph_sha,
            prior_manifest_sha256=None, policy_sha256=policy_sha,
            classification_context=context, classification_target_sha256=target_sha,
        )
        receipt = self._receipt(target, "receipt-" + label)
        payload = {
            "source_ref": source.reference().to_mapping(), "raw_source_sha256": raw_sha,
            "classification_target_sha256": target_sha, "policy_sha256": policy_sha,
            "scope": "source:approve", "independent_review_ref": review.reference().to_mapping(),
        }
        self._commit(receipt, target, idempotency_key="grant-" + label,
                     event_type="source_approved", payload=payload)
        return source, review, raw_ref, context, target, receipt, payload

    def _source_freeze_case(self, label="freeze"):
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.authority import SourceApprovalDependency, authority_operation_sha256
        from ub_execute.context_bundle.contracts import CheckCatalog
        from ub_execute.context_bundle.identity import (
            ClassificationContext, RawSourceIdentity, classification_target_sha256_for,
            graph_binding_sha256, target_snapshot_sha256,
        )

        source, review, raw_ref, _source_context, source_target, _source_receipt, _source_payload = self._source_approval_case(label)
        index = self.authority.load_verified_authority_index(policy_sha256=source_target.policy_sha256)
        proof = index.matching_source_approval(source.reference(), raw_ref.digest)[0]
        event = next(item for item in self.store.events(proof.workflow_stream)
                     if item["event_sha256"] == proof.event_sha256)
        proof_sha = next(key for key, item in index.proofs.items() if item == proof)
        dependency = SourceApprovalDependency(
            source.reference(), raw_ref, source_target.policy_sha256, ("source:approve",),
            review.reference(), proof.classification_target_sha256, proof.receipt_id,
            "grant-" + label, source_target.delegation_id, source_target.delegation_version,
            proof.workflow_stream, event["revision"], proof.event_sha256, proof_sha,
        )
        target = self._target("planning_freeze")
        context = ClassificationContext(
            (RawSourceIdentity(source.reference(), raw_ref.digest, raw_ref.media_type, raw_ref.byte_length),),
            target_snapshot_sha256({}), CheckCatalog(()).content_sha256, {}, 0, None,
        )
        graph_sha = graph_binding_sha256((source,), ())
        target_sha = classification_target_sha256_for(
            target.target_record_ref, (source.reference(),), graph_sha,
            target.policy_sha256, target.prior_manifest_sha256, context,
        )
        target = dc_replace(
            target, source_record_refs=(source.reference(),),
            independent_intent_review_ref=review.reference(), graph_binding_sha256=graph_sha,
            classification_context=context, classification_target_sha256=target_sha,
        )
        base_payload = {"bundle_sha256": "e" * 64}
        validated = self._validated_freeze(target, (dependency,), base_payload)
        operation_id = "freeze-" + label
        prepared = self.authority.prepare_planning_freeze(validated, target, operation_id=operation_id)
        payload = {**base_payload, "approval_content_sha256": prepared.approval_content_record.content_sha256}
        receipt = self._receipt(target, "receipt-freeze-" + label)
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload, (),
        )
        return source, review, raw_ref, source_target, dependency, target, validated, prepared, payload, receipt, operation_id

    def test_a8_source_approval_event_fields_are_independently_bound(self):
        from ub_execute.context_bundle.identity import canonical_json, context_identity_sha256, sha256_bytes

        for index, field in enumerate((
            "source_ref", "raw_source_sha256", "classification_target_sha256",
            "policy_sha256", "scope", "independent_review_ref",
        )):
            source, review, raw_ref, _context, target, _receipt, _payload = self._source_approval_case(
                "event-" + str(index),
            )
            key = "grant-event-" + str(index)
            event = self.store.events(target.workflow_stream)[0]
            changed_payload = dict(event["payload"])
            if field == "source_ref":
                changed_payload[field] = {**changed_payload[field], "revision": 2}
            elif field == "independent_review_ref":
                changed_payload[field] = {**review.reference().to_mapping(), "revision": 2}
            elif field == "scope":
                changed_payload[field] = "source:read"
            else:
                changed_payload[field] = "0" * 64
            event_sha = context_identity_sha256("event", {
                "revision": event["revision"], "event_type": event["event_type"],
                "stream": event["stream"], "payload": changed_payload,
                "parent_sha256": event["parent_sha256"],
            })
            operation_sha = context_identity_sha256("authority_operation", {
                "target": target.to_claim(), "event_type": event["event_type"],
                "payload": changed_payload, "state_writes": [],
            })
            request_sha = context_identity_sha256("authority_transition_request", {
                "receipt_id": "receipt-event-" + str(index),
                "principal_id": "host:user-42", "issuer": "test-host",
                "delegation_id": target.delegation_id,
                "delegation_version": target.delegation_version,
                "target": target.to_claim(), "event_type": event["event_type"],
                "payload": changed_payload, "state_writes": [],
            })
            db = sqlite3.connect(self.store.path)
            try:
                for table in ("bundle_events", "bundle_heads", "bundle_authority_transitions",
                              "bundle_authority_grants"):
                    db.execute(f"DROP TRIGGER IF EXISTS {table}_no_update")
                db.execute(
                    "UPDATE bundle_events SET payload=?,event_sha256=? WHERE stream=? AND revision=?",
                    (json.dumps(changed_payload, sort_keys=True, separators=(",", ":")), event_sha,
                     target.workflow_stream, event["revision"]),
                )
                db.execute("UPDATE bundle_heads SET digest=? WHERE stream=?", (event_sha, target.workflow_stream))
                row = db.execute(
                    "SELECT target_json,receipt_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                    (key,),
                ).fetchone()
                stored_target = json.loads(row[0])
                intent = stored_target["operation_intent"]
                intent["payload_sha256"] = sha256_bytes(canonical_json(changed_payload))
                intent["operation_sha256"] = operation_sha
                receipt = json.loads(row[1])
                receipt["operation_sha256"] = operation_sha
                db.execute(
                    "UPDATE bundle_authority_transitions SET event_sha256=?,request_digest=?,target_json=?,receipt_json=? WHERE idempotency_key=?",
                    (event_sha, request_sha,
                     json.dumps(stored_target, sort_keys=True, separators=(",", ":")),
                     json.dumps(receipt, sort_keys=True, separators=(",", ":")), key),
                )
                db.execute("UPDATE bundle_authority_grants SET request_digest=? WHERE idempotency_key=?",
                           (request_sha, key))
                db.commit()
            finally:
                db.close()
            index = AuthorityVerifier(self.host, BundleStore(self.store.path)).load_verified_authority_index(
                policy_sha256=target.policy_sha256,
            )
            self.assertEqual((), index.matching_source_approval(source.reference(), raw_ref.digest), field)

    def test_a9_source_operation_intent_and_legacy_form_are_checked(self):
        from ub_execute.context_bundle.errors import DigestMismatchError

        from ub_execute.context_bundle.identity import context_identity_sha256

        source, _review, raw_ref, _context, target, _receipt, _payload = self._source_approval_case("intent")
        valid_index = self.authority.load_verified_authority_index(policy_sha256=target.policy_sha256)
        self.assertEqual(1, len(valid_index.matching_source_approval(source.reference(), raw_ref.digest)))
        key = "grant-intent"
        for index, field in enumerate(("event_type", "payload_sha256", "state_writes",
                                       "dependency_set_sha256", "source_dependencies")):
            import shutil
            store_path = Path(self._temporary.name) / ("intent-corrupt-" + str(index) + ".sqlite")
            shutil.copy2(self.store.path, store_path)
            store = BundleStore(store_path)
            db = sqlite3.connect(store.path)
            try:
                row = db.execute(
                    "SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?", (key,),
                ).fetchone()
                value = json.loads(row[0])
                intent = value["operation_intent"]
                if field == "event_type":
                    intent[field] = "other_event"
                elif field == "payload_sha256":
                    intent[field] = "0" * 64
                elif field == "state_writes":
                    intent[field] = [["context-v1", "unapproved", {"wrong": True}]]
                elif field == "dependency_set_sha256":
                    intent[field] = "0" * 64
                else:
                    intent[field] = [{"forged": True}]
                db.execute("UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                           (json.dumps(value, sort_keys=True, separators=(",", ":")), key))
                db.commit()
            finally:
                db.close()
            with self.subTest(field=field):
                try:
                    loaded = AuthorityVerifier(self.host, BundleStore(store.path)).load_verified_authority_index(
                        policy_sha256=target.policy_sha256,
                    )
                except DigestMismatchError:
                    continue
                self.assertEqual((), loaded.matching_source_approval(source.reference(), raw_ref.digest))

        # Old target-only rows are accepted only when the receipt's signed operation still recomputes.
        import shutil
        legacy_path = Path(self._temporary.name) / "source-intent-legacy.sqlite"
        shutil.copy2(self.store.path, legacy_path)
        legacy = BundleStore(legacy_path)
        db = sqlite3.connect(legacy.path)
        try:
            row = db.execute("SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                             (key,)).fetchone()
            target_only = json.loads(row[0])
            target_only.pop("operation_intent")
            db.execute("UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                       (json.dumps(target_only, sort_keys=True, separators=(",", ":")), key))
            db.commit()
        finally:
            db.close()
        legacy_index = AuthorityVerifier(self.host, BundleStore(legacy.path)).load_verified_authority_index(
            policy_sha256=target.policy_sha256,
        )
        self.assertEqual(1, len(legacy_index.matching_source_approval(source.reference(), raw_ref.digest)))

    def test_a10_source_approval_proof_rejects_each_corrupt_storage_join(self):
        import shutil
        from ub_execute.context_bundle.errors import DigestMismatchError

        for index, fault in enumerate(("grant_receipt", "grant_principal", "grant_request",
                                       "artifact_media", "artifact_bytes")):
            source, _review, raw_ref, _context, target, _receipt, _payload = self._source_approval_case(
                "join-" + str(index),
            )
            key = "grant-join-" + str(index)
            corrupted = Path(self._temporary.name) / ("join-corrupt-" + str(index) + ".sqlite")
            shutil.copy2(self.store.path, corrupted)
            db = sqlite3.connect(corrupted)
            try:
                if fault.startswith("grant_"):
                    db.execute("DROP TRIGGER IF EXISTS bundle_authority_grants_no_update")
                    column, value = {
                        "grant_receipt": ("receipt_id", "different-receipt"),
                        "grant_principal": ("principal_id", "different-principal"),
                        "grant_request": ("request_digest", "0" * 64),
                    }[fault]
                    db.execute(f"UPDATE bundle_authority_grants SET {column}=? WHERE idempotency_key=?",
                               (value, key))
                else:
                    db.execute("DROP TRIGGER IF EXISTS bundle_artifacts_no_update")
                    if fault == "artifact_media":
                        db.execute("UPDATE bundle_artifacts SET media_type=? WHERE digest=?",
                                   ("application/octet-stream", raw_ref.digest))
                    else:
                        db.execute("UPDATE bundle_artifacts SET content=? WHERE digest=?",
                                   (b"different approved source bytes", raw_ref.digest))
                db.commit()
            finally:
                db.close()
            with self.subTest(fault=fault):
                reopened = BundleStore(corrupted)
                try:
                    index_value = AuthorityVerifier(self.host, reopened).load_verified_authority_index(
                        policy_sha256=target.policy_sha256,
                    )
                    self.assertEqual((), index_value.matching_source_approval(source.reference(), raw_ref.digest))
                except DigestMismatchError:
                    pass

    def test_a11_event_cursor_page_boundaries_and_tamper_detection(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError, DigestMismatchError
        from ub_execute.context_bundle.storage import EventCursor, MAX_EVENT_PAGE_BYTES, MAX_EVENT_PAGE_ROWS

        cursor_type = EventCursor
        valid_sha = "a" * 64
        invalid_cursors = (
            (" ", 0, None), ("stream", True, None), ("stream", True, valid_sha),
            ("stream", -1, None),
            ("stream", 0, valid_sha), ("stream", 1, None), ("stream", 1, "A" * 64),
            ("stream", 1, "a" * 63), ("stream", 1, "g" + "a" * 63),
        )
        for values in invalid_cursors:
            with self.subTest(cursor=values), self.assertRaises(ValidationError):
                cursor_type(*values)
        genesis = cursor_type("page", 0, None)
        self.assertEqual(0, genesis.revision)
        for limit in (0, -1, True, MAX_EVENT_PAGE_ROWS + 1):
            with self.subTest(limit=limit), self.assertRaises(ValidationError):
                self.store.read_event_page(genesis, limit=limit)
        for max_bytes in (0, True, MAX_EVENT_PAGE_BYTES + 1):
            with self.subTest(max_bytes=max_bytes), self.assertRaises(ValidationError):
                self.store.read_event_page(genesis, max_bytes=max_bytes)
        empty_page = self.store.read_event_page(
            genesis, limit=1, max_bytes=MAX_EVENT_PAGE_BYTES,
        )
        self.assertEqual((), empty_page.events)
        self.assertTrue(empty_page.page_chain_verified)
        with self.assertRaisesRegex(ValidationError, "Canonical JSON exceeds the maximum byte size"):
            self.store.read_event_page(genesis, max_bytes=1)

        for revision in range(3):
            self.store.append_event("page", revision, "saved", {"revision": revision})
        first = self.store.read_event_page(genesis, limit=1)
        self.assertEqual((1,), tuple(item.revision for item in first.events))
        self.assertTrue(first.has_more)
        self.assertTrue(first.page_chain_verified)
        self.assertEqual(first.events[-1].event_sha256, first.next_cursor.event_sha256)
        second = self.store.read_event_page(first.next_cursor, limit=2)
        self.assertEqual((2, 3), tuple(item.revision for item in second.events))
        self.assertFalse(second.has_more)
        with self.assertRaises(ConcurrentWriteError):
            self.store.read_event_page(cursor_type("page", 1, "0" * 64))

        db = sqlite3.connect(self.store.path)
        try:
            db.execute("DROP TRIGGER IF EXISTS bundle_events_no_update")
            db.execute("UPDATE bundle_events SET payload=? WHERE stream=? AND revision=?",
                       (json.dumps({"revision": "tampered"}), "page", 2))
            db.commit()
        finally:
            db.close()
        with self.assertRaises(DigestMismatchError):
            BundleStore(self.store.path).read_event_page(genesis, limit=3)

    def test_a12_capture_recovery_records_gap_and_cleanup_retries_once(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError
        from ub_execute.context_bundle.identity import context_identity_sha256

        def begin(key):
            before = self.store.put_artifact(b"workspace before " + key.encode())
            packet = self.store.put_artifact(b"supplied packet " + key.encode())
            after = self.store.put_artifact(b"workspace after " + key.encode())
            head = self.store.read_head("workspace")
            self.store.begin_capture(key, {"request": key}, before, packet,
                                     head.digest if head else None,
                                     "host-lease-" + key, {"principal_id": "local-operator"})
            self.store.set_capture_state(key, "callback_running", None, {})
            return before, packet, after

        before, packet, after = begin("capture-gap")
        key = "capture-gap"
        self.assertEqual((), self.store.capture_observations(key))
        with self.assertRaises(ConcurrentWriteError):
            self.store.recover_capture(key, expected_state="callback_running", old_lease_id="wrong-lease",
                                       recovery_lease_id="recovery-1", after_sha=after)
        with self.assertRaises(ConcurrentWriteError):
            self.store.recover_capture(key, expected_state="callback_running", old_lease_id="host-lease-" + key,
                                       recovery_lease_id=" ", after_sha=after)
        result = self.store.recover_capture(
            key, expected_state="callback_running", old_lease_id="host-lease-" + key,
            recovery_lease_id="recovery-1", after_sha=after,
        )
        self.assertEqual("unknown_after_restart", result)
        observations = self.store.capture_observations(key)
        events = self.store.events("workspace")
        self.assertEqual(1, len(observations))
        self.assertEqual("unknown_after_restart", observations[0]["category"])
        self.assertEqual(after, observations[0]["after_artifact_sha256"])
        self.assertIsNone(observations[0]["patch_unavailable"])
        self.assertEqual("unknown_after_restart", self.store.capture_operation(key).state.value)
        self.assertEqual(
            {"category": "unknown_after_restart", "workspace_artifact_sha256": after},
            self.store.capture_operation(key).outcome,
        )
        repeated = self.store.recover_capture(
            key, expected_state="unknown_after_restart", old_lease_id="host-lease-" + key,
            recovery_lease_id="recovery-1", after_sha=after,
        )
        self.assertEqual("unknown_after_restart", repeated)
        self.assertEqual(observations, self.store.capture_observations(key))
        self.assertEqual(events, self.store.events("workspace"))
        self.store.finish_capture_reconciliation(key, expected_state="unknown_after_restart")

        # A published capture keeps its exact event; restart cleanup appends one observation only.
        key = "capture-cleanup"
        _before, _packet, after = begin(key)
        outcome = {"category": "completed", "workspace_artifact_sha256": after}
        self.store.set_capture_state(key, "outcome_observed", after, outcome)
        self.store.commit_capture(key, after, outcome)
        before_events = self.store.events("workspace")
        def journal_position():
            with closing(sqlite3.connect(self.store.path)) as connection:
                return connection.execute(
                    "SELECT journal_version,observation_sequence FROM bundle_capture_operations WHERE idempotency_key=?",
                    (key,),
                ).fetchone()

        result = self.store.recover_capture(
            key, expected_state="cleanup_pending", old_lease_id="host-lease-" + key,
            recovery_lease_id="recovery-cleanup", after_sha=after,
        )
        self.assertEqual("cleanup_pending", result)
        first_observations = self.store.capture_observations(key)
        first_operation = self.store.capture_operation(key)
        self.assertEqual("cleanup_pending", first_operation.state.value)
        self.assertIsNotNone(first_operation.committed_event_sha256)
        self.assertEqual(2, len(first_observations))
        self.assertEqual("cleanup_recovered", first_observations[-1]["category"])
        first_position = journal_position()
        self.assertEqual(
            context_identity_sha256("capture_observation", first_observations[0]),
            first_observations[1]["prior_observation_sha256"],
        )
        self.assertEqual(len(before_events), len(self.store.events("workspace")))
        self.assertEqual("cleanup_pending", self.store.recover_capture(
            key, expected_state="cleanup_pending", old_lease_id="host-lease-" + key,
            recovery_lease_id="recovery-cleanup", after_sha=after,
        ))
        self.assertEqual(first_observations, self.store.capture_observations(key))
        self.assertEqual(before_events, self.store.events("workspace"))
        self.assertEqual(first_position, journal_position())

    def test_a22_first_capture_gap_starts_workspace_event_lineage_at_revision_one(self):
        from ub_execute.context_bundle.storage import EventCursor

        store = BundleStore(Path(self._temporary.name) / "first-gap.sqlite3")
        key = "first-workspace-gap"
        before = store.put_artifact(b"initial workspace state")
        packet = store.put_artifact(b"supplied edit packet")
        after = store.put_artifact(b"observed workspace state after process loss")
        store.begin_capture(
            key, {"request": "first gap"}, before, packet, None,
            "host-" + key, {"principal_id": "local-operator"},
        )
        store.set_capture_state(key, "callback_running", None, {})

        result = store.recover_capture(
            key, expected_state="callback_running", old_lease_id="host-" + key,
            recovery_lease_id="recovery-" + key, after_sha=after,
        )

        self.assertEqual("unknown_after_restart", result)
        events = store.events("workspace")
        self.assertEqual(1, len(events))
        self.assertEqual(1, events[0]["revision"])
        self.assertEqual("workspace_capture_gap", events[0]["event_type"])
        head = store.read_head("workspace")
        self.assertEqual((1, events[0]["event_sha256"]), (head.revision, head.digest))
        page = store.read_event_page(EventCursor("workspace", 0, None))
        self.assertTrue(page.page_chain_verified)
        self.assertEqual((events[0]["event_sha256"],), tuple(item.event_sha256 for item in page.events))

    def test_a23_cleanup_recovery_requires_its_exact_published_workspace_event(self):
        from ub_execute.context_bundle.errors import DigestMismatchError

        path = Path(self._temporary.name) / "cleanup-event-reference.sqlite3"
        store = BundleStore(path)

        def publish(key):
            before = store.put_artifact(("before " + key).encode())
            packet = store.put_artifact(("packet " + key).encode())
            after = store.put_artifact(("after " + key).encode())
            head = store.read_head("workspace")
            lease_id = "host-" + key
            store.begin_capture(
                key, {"request": key}, before, packet,
                head.digest if head else None, lease_id,
                {"principal_id": "local-operator"},
            )
            store.set_capture_state(key, "callback_running", None, {})
            outcome = {"category": "completed", "workspace_artifact_sha256": after}
            store.set_capture_state(key, "outcome_observed", after, outcome)
            store.commit_capture(key, after, outcome)
            return key, lease_id, after

        first_key, _first_lease, _first_after = publish("capture-first")
        first_event = store.events("workspace")[0]
        store.finish_capture_cleanup(first_key)
        second_key, second_lease, second_after = publish("capture-second")
        expected_second_event = store.capture_operation(second_key).committed_event_sha256
        self.assertNotEqual(first_event["event_sha256"], expected_second_event)
        with closing(sqlite3.connect(path)) as connection:
            connection.execute(
                "UPDATE bundle_capture_operations SET committed_event_sha256=? WHERE idempotency_key=?",
                (expected_second_event, first_key),
            )
            connection.commit()
        with self.assertRaises(DigestMismatchError):
            store.capture_operation(first_key)
        with closing(sqlite3.connect(path)) as connection:
            connection.execute(
                "UPDATE bundle_capture_operations SET committed_event_sha256=? WHERE idempotency_key=?",
                (first_event["event_sha256"], first_key),
            )
            connection.commit()
        # Add later valid workspace lineage while B still awaits cleanup.
        store.append_event(
            "workspace", 2, "workspace_observation_recorded", {"source": "external"},
            idempotency_key="later-workspace-observation",
        )
        events_before_cleanup = store.events("workspace")

        def snapshot(table, order_by):
            with closing(sqlite3.connect(path)) as connection:
                return tuple(connection.execute(
                    f"SELECT * FROM {table} ORDER BY {order_by}",
                ).fetchall())

        protected_tables = {
            "bundle_capture_operations": "idempotency_key",
            "bundle_capture_observations": "operation_key,sequence",
            "bundle_capture_lease": "lease_id",
            "bundle_heads": "stream",
            "bundle_events": "stream,revision",
        }

        # B's journal now points at A's valid event. Recovery must reject the wrong owner.
        with closing(sqlite3.connect(path)) as connection:
            connection.execute(
                "UPDATE bundle_capture_operations SET committed_event_sha256=? WHERE idempotency_key=?",
                (first_event["event_sha256"], second_key),
            )
            connection.commit()
        before_state = {table: snapshot(table, order) for table, order in protected_tables.items()}
        with self.assertRaises(DigestMismatchError):
            store.finish_capture_cleanup(second_key)
        self.assertEqual(
            before_state,
            {table: snapshot(table, order) for table, order in protected_tables.items()},
        )
        with self.assertRaises(DigestMismatchError):
            store.recover_capture(
                second_key, expected_state="cleanup_pending", old_lease_id=second_lease,
                recovery_lease_id="recovery-second", after_sha=second_after,
            )
        self.assertEqual(
            before_state,
            {table: snapshot(table, order) for table, order in protected_tables.items()},
        )
        self.assertEqual(events_before_cleanup, store.events("workspace"))

        # The exact B event remains valid even after later workspace history.
        with closing(sqlite3.connect(path)) as connection:
            connection.execute(
                "UPDATE bundle_capture_operations SET committed_event_sha256=? WHERE idempotency_key=?",
                (expected_second_event, second_key),
            )
            connection.commit()
        self.assertEqual("cleanup_pending", store.recover_capture(
            second_key, expected_state="cleanup_pending", old_lease_id=second_lease,
            recovery_lease_id="recovery-second", after_sha=second_after,
        ))
        self.assertEqual(events_before_cleanup, store.events("workspace"))

        # A repeat must recheck the event after its cleanup observation exists.
        with closing(sqlite3.connect(path)) as connection:
            connection.execute(
                "UPDATE bundle_capture_operations SET committed_event_sha256=? WHERE idempotency_key=?",
                (first_event["event_sha256"], second_key),
            )
            connection.commit()
        repeat_before = {table: snapshot(table, order) for table, order in protected_tables.items()}
        with self.assertRaises(DigestMismatchError):
            store.recover_capture(
                second_key, expected_state="cleanup_pending", old_lease_id=second_lease,
                recovery_lease_id="recovery-second", after_sha=second_after,
            )
        self.assertEqual(
            repeat_before,
            {table: snapshot(table, order) for table, order in protected_tables.items()},
        )

    def test_a24_published_capture_event_fields_match_the_saved_operation(self):
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.identity import canonical_json, context_identity_sha256

        faults = (
            "capture_key", "event_type", "idempotency_key", "parent",
            "before", "packet", "after", "actor", "outcome", "digest",
        )
        for index, fault in enumerate(faults):
            with self.subTest(fault=fault):
                path = Path(self._temporary.name) / ("capture-event-field-" + str(index) + ".sqlite3")
                store = BundleStore(path)
                key = "capture-field-" + str(index)
                before = store.put_artifact(("before " + key).encode())
                packet = store.put_artifact(("packet " + key).encode())
                after = store.put_artifact(("after " + key).encode())
                store.begin_capture(
                    key, {"request": key}, before, packet, None, "host-" + key,
                    {"principal_id": "local-operator"},
                )
                store.set_capture_state(key, "callback_running", None, {})
                outcome = {"category": "completed", "workspace_artifact_sha256": after}
                store.set_capture_state(key, "outcome_observed", after, outcome)
                store.commit_capture(key, after, outcome)
                store.finish_capture_cleanup(key)
                event = store.events("workspace")[0]
                if fault == "parent":
                    with closing(sqlite3.connect(path)) as connection:
                        connection.execute(
                            "UPDATE bundle_capture_operations SET expected_parent_sha256=? WHERE idempotency_key=?",
                            ("0" * 64, key),
                        )
                        connection.commit()
                elif fault == "digest":
                    with closing(sqlite3.connect(path)) as connection:
                        connection.execute(
                            "UPDATE bundle_capture_operations SET committed_event_sha256=? WHERE idempotency_key=?",
                            ("f" * 64, key),
                        )
                        connection.commit()
                else:
                    event_type = event["event_type"]
                    idempotency_key = event["idempotency_key"]
                    payload = json.loads(json.dumps(event["payload"]))
                    if fault == "capture_key":
                        payload["capture_key"] = "another-operation"
                    elif fault == "event_type":
                        event_type = "workspace_capture_gap"
                    elif fault == "idempotency_key":
                        idempotency_key = "capture:another-operation"
                    elif fault == "before":
                        payload["before_artifact_sha256"] = "0" * 64
                    elif fault == "packet":
                        payload["packet_artifact_sha256"] = "0" * 64
                    elif fault == "after":
                        payload["after_artifact_sha256"] = "0" * 64
                    elif fault == "actor":
                        payload["actor"] = {"principal_id": "different-operator"}
                    else:
                        payload["outcome"]["category"] = "callback_error"
                    payload_text = canonical_json(payload).decode("utf-8")
                    event_sha = context_identity_sha256("event", {
                        "stream": "workspace", "revision": event["revision"],
                        "event_type": event_type, "payload": payload,
                        "parent_sha256": event["parent_sha256"],
                    })
                    with closing(sqlite3.connect(path)) as connection:
                        connection.execute("DROP TRIGGER IF EXISTS bundle_events_no_update")
                        connection.execute(
                            "UPDATE bundle_events SET event_type=?,payload=?,idempotency_key=?,event_sha256=? "
                            "WHERE stream='workspace' AND revision=?",
                            (event_type, payload_text, idempotency_key, event_sha, event["revision"]),
                        )
                        connection.execute(
                            "UPDATE bundle_heads SET digest=? WHERE stream='workspace'", (event_sha,),
                        )
                        connection.execute(
                            "UPDATE bundle_capture_operations SET committed_event_sha256=? WHERE idempotency_key=?",
                            (event_sha, key),
                        )
                        connection.commit()
                with self.assertRaises(DigestMismatchError):
                    store.capture_operation(key)

    def test_a13_validated_freeze_rejects_each_inconsistent_source_inventory(self):
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.authority import SourceApprovalDependency
        from ub_execute.context_bundle.contracts import ArtifactReference, CheckCatalog
        from ub_execute.context_bundle.identity import (
            ClassificationContext, RawSourceIdentity, classification_target_sha256_for,
            RecordRef, graph_binding_sha256, target_snapshot_sha256,
        )

        source, review, raw_ref, _source_context, _source_target, _source_receipt, _payload = self._source_approval_case("freeze")
        target = self._target("planning_freeze")
        context = ClassificationContext(
            (RawSourceIdentity(source.reference(), raw_ref.digest, raw_ref.media_type, raw_ref.byte_length),),
            target_snapshot_sha256({}), CheckCatalog(()).content_sha256, {}, 0, None,
        )
        graph_sha = graph_binding_sha256((source,), ())
        target_sha = classification_target_sha256_for(
            target.target_record_ref, (source.reference(),), graph_sha, target.policy_sha256,
            target.prior_manifest_sha256, context,
        )
        target = dc_replace(
            target, source_record_refs=(source.reference(),), independent_intent_review_ref=review.reference(),
            graph_binding_sha256=graph_sha, classification_context=context,
            classification_target_sha256=target_sha,
        )
        index = self.authority.load_verified_authority_index(policy_sha256=target.policy_sha256)
        proof = index.matching_source_approval(source.reference(), raw_ref.digest)[0]
        event = next(item for item in self.store.events(proof.workflow_stream)
                     if item["event_sha256"] == proof.event_sha256)
        proof_sha = next(key for key, item in index.proofs.items() if item == proof)
        dependency = SourceApprovalDependency(
            source.reference(), raw_ref, target.policy_sha256, ("source:approve",), review.reference(),
            proof.classification_target_sha256, proof.receipt_id, "grant-freeze",
            _source_target.delegation_id, _source_target.delegation_version,
            proof.workflow_stream, event["revision"], proof.event_sha256, proof_sha,
        )
        base_payload = {"bundle_sha256": "e" * 64}
        valid = self._validated_freeze(target, (dependency,), base_payload)
        self.authority.prepare_planning_freeze(valid, target, operation_id="freeze-source-positive")

        bad_dependency_values = (
            dc_replace(dependency, raw_artifact_ref=ArtifactReference("0" * 64, raw_ref.media_type,
                                                                      raw_ref.byte_length)),
            dc_replace(dependency, policy_sha256="0" * 64),
            dc_replace(dependency, source_ref=RecordRef(
                "SRC-OTHER", 1, "source", 1, source.reference().content_sha256,
            )),
        )
        empty_context = ClassificationContext(
            (), context.target_snapshot_sha256, context.check_catalog_sha256,
            dict(context.proposed_changes), context.preparatory_parent_revision,
            context.preparatory_state_head_sha256,
        )
        no_source_target_sha = classification_target_sha256_for(
            target.target_record_ref, (), graph_sha, target.policy_sha256,
            target.prior_manifest_sha256, empty_context,
        )
        no_source_target = dc_replace(
            target, source_record_refs=(), classification_context=empty_context,
            classification_target_sha256=no_source_target_sha,
        )
        for index_number, (candidate_target, dependencies) in enumerate((
            (target, ()),
            (target, (bad_dependency_values[0],)),
            (target, (bad_dependency_values[1],)),
            (target, (bad_dependency_values[2],)),
            (no_source_target, (dependency,)),
        )):
            with self.subTest(case=index_number), self.assertRaises(AuthorityError):
                invalid = self._validated_freeze(candidate_target, dependencies, base_payload)
                self.authority.prepare_planning_freeze(
                    invalid, candidate_target, operation_id="freeze-source-invalid-" + str(index_number),
                )
        self.assertEqual([], self.store.events(target.workflow_stream))
        self.assertIsNone(self.store.read_head(target.workflow_stream))

    def test_a14_source_dependencies_are_rechecked_atomically_before_freeze_publication(self):
        for index, fault in enumerate(("grant_receipt", "grant_principal", "grant_request",
                                       "revoked", "event_key", "event_payload", "artifact_media",
                                       "artifact_bytes", "source_target")):
            (source, _review, raw_ref, source_target, _dependency, target, validated,
             prepared, payload, receipt, operation_id) = self._source_freeze_case("atomic-" + str(index))
            source_key = "grant-atomic-" + str(index)
            db = sqlite3.connect(self.store.path)
            try:
                if fault == "revoked":
                    db.close()
                    self.authority.revoke("receipt-atomic-" + str(index))
                    db = None
                elif fault.startswith("grant_"):
                    db.execute("DROP TRIGGER IF EXISTS bundle_authority_grants_no_update")
                    column, value = {
                        "grant_receipt": ("receipt_id", "forged-receipt"),
                        "grant_principal": ("principal_id", "forged-principal"),
                        "grant_request": ("request_digest", "0" * 64),
                    }[fault]
                    db.execute(f"UPDATE bundle_authority_grants SET {column}=? WHERE idempotency_key=?",
                               (value, source_key))
                elif fault in {"event_key", "event_payload"}:
                    db.execute("DROP TRIGGER IF EXISTS bundle_events_no_update")
                    event = db.execute(
                        "SELECT event_type,payload FROM bundle_events WHERE stream=? AND revision=1",
                        (source_target.workflow_stream,),
                    ).fetchone()
                    if fault == "event_key":
                        db.execute("UPDATE bundle_events SET idempotency_key=? WHERE stream=? AND revision=1",
                                   ("other-key", source_target.workflow_stream))
                    else:
                        changed = json.loads(event[1])
                        changed["scope"] = "source:read"
                        db.execute("UPDATE bundle_events SET payload=? WHERE stream=? AND revision=1",
                                   (json.dumps(changed, sort_keys=True, separators=(",", ":")),
                                    source_target.workflow_stream))
                elif fault.startswith("artifact_"):
                    db.execute("DROP TRIGGER IF EXISTS bundle_artifacts_no_update")
                    if fault == "artifact_media":
                        db.execute("UPDATE bundle_artifacts SET media_type=? WHERE digest=?",
                                   ("application/octet-stream", raw_ref.digest))
                    else:
                        db.execute("UPDATE bundle_artifacts SET content=? WHERE digest=?",
                                   (b"changed after approval", raw_ref.digest))
                else:
                    row = db.execute(
                        "SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                        (source_key,),
                    ).fetchone()
                    changed = json.loads(row[0])
                    changed["policy_sha256"] = "0" * 64
                    db.execute("UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                               (json.dumps(changed, sort_keys=True, separators=(",", ":")), source_key))
                if db is not None:
                    db.commit()
            finally:
                if db is not None:
                    db.close()
            before_events = self.store.events(target.workflow_stream)
            before_head = self.store.read_head(target.workflow_stream)
            with self.subTest(fault=fault), self.assertRaises(AuthorityError):
                self.authority.commit_transition(
                    receipt, target, idempotency_key=operation_id, event_type="planning_frozen",
                    payload=payload, validated_freeze=validated, prepared_approval=prepared,
                )
            reopened = BundleStore(self.store.path)
            self.assertIsNone(reopened.authority_grant(operation_id))
            self.assertEqual(before_events, reopened.events(target.workflow_stream))
            self.assertEqual(before_head, reopened.read_head(target.workflow_stream))

    def test_a15_prepared_freeze_approval_fields_fail_before_any_grant(self):
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.authority import PreparedPlanningFreezeApproval
        from ub_execute.context_bundle.identity import CanonicalRecord

        target = self._target("planning_freeze")
        base_payload = {"bundle_sha256": "e" * 64}
        validated = self._validated_freeze(target, (), base_payload)
        for index, variant in enumerate((
            "blank_actor", "blank_issuer", "missing_proof", "empty_proof",
            "record_id", "record_revision", "record_kind", "record_body",
        )):
            operation_id = "approval-field-" + str(index)
            prepared = self.authority.prepare_planning_freeze(validated, target, operation_id=operation_id)
            record = prepared.approval_content_record
            if variant == "blank_actor":
                change = {"authenticated_actor_id": " "}
            elif variant == "blank_issuer":
                change = {"authenticated_issuer": " "}
            elif variant == "missing_proof":
                change = {"signed_approval_proof": None}
            elif variant == "empty_proof":
                change = {"signed_approval_proof": {}}
            elif variant == "record_id":
                change = {"approval_content_record": CanonicalRecord(
                    "other-record", record.revision, record.kind, record.schema_version, record.body,
                )}
            elif variant == "record_revision":
                change = {"approval_content_record": CanonicalRecord(
                    record.id, record.revision + 1, record.kind, record.schema_version, record.body,
                )}
            elif variant == "record_kind":
                change = {"approval_content_record": CanonicalRecord(
                    record.id, record.revision, "review", record.schema_version, record.body,
                )}
            else:
                body = {**dict(record.body), "authenticated_actor_id": "host:forged"}
                change = {"approval_content_record": CanonicalRecord(
                    record.id, record.revision, record.kind, record.schema_version, body,
                )}
            malformed = dc_replace(prepared, **change)
            payload = {
                **base_payload,
                "approval_content_sha256": malformed.approval_content_record.content_sha256,
            }
            receipt = self._receipt(target, "receipt-" + operation_id)
            from ub_execute.context_bundle.authority import authority_operation_sha256
            receipt["operation_sha256"] = authority_operation_sha256(
                target, "planning_frozen", payload, (),
            )
            with self.subTest(variant=variant), self.assertRaises(AuthorityError):
                self.authority.commit_transition(
                    receipt, target, idempotency_key=operation_id, event_type="planning_frozen",
                    payload=payload, validated_freeze=validated, prepared_approval=malformed,
                )
            self.assertIsNone(self.store.authority_grant(operation_id))
            self.assertEqual([], self.store.events(target.workflow_stream))

    def test_a16_freeze_lease_identity_and_scope_are_checked_fieldwise(self):
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.authority import AuthorityVerifier, authority_operation_sha256

        target = self._target("planning_freeze")
        base_payload = {"bundle_sha256": "e" * 64}
        for index, changes in enumerate((
            {"lease_id": " "}, {"provider_epoch": " "}, {"fencing_token": " "},
            {"request_sha256": "0" * 64}, {"operation_id": "other-operation"},
            {"dependency_set_sha256": "0" * 64}, {"final_operation_sha256": "0" * 64},
            {"principal_id": "another-actor"}, {"issuer": "another-issuer"},
            {"delegation_refs": ()}, {"lease_guarantee": "before_commit"}, {"expires_at": 0},
        )):
            operation_id = "lease-field-" + str(index)
            class ChangedLease(type(self.host)):
                lease_changes = changes

                def admit_planning_freeze(inner, prepared, final_receipt, operation, dependencies):
                    lease = super(ChangedLease, inner).admit_planning_freeze(
                        prepared, final_receipt, operation, dependencies,
                    )
                    return dc_replace(lease, **inner.lease_changes)

            provider = ChangedLease()
            authority = AuthorityVerifier(provider, self.store)
            validated = self._validated_freeze(target, (), base_payload)
            prepared = authority.prepare_planning_freeze(validated, target, operation_id=operation_id)
            payload = {
                **base_payload,
                "approval_content_sha256": prepared.approval_content_record.content_sha256,
            }
            receipt = self._receipt(target, "receipt-" + operation_id)
            receipt["operation_sha256"] = authority_operation_sha256(
                target, "planning_frozen", payload, (),
            )
            with self.subTest(changes=changes), self.assertRaises(AuthorityError):
                authority.commit_transition(
                    receipt, target, idempotency_key=operation_id, event_type="planning_frozen",
                    payload=payload, validated_freeze=validated, prepared_approval=prepared,
                )
            self.assertIsNone(self.store.authority_grant(operation_id))
            self.assertEqual([], self.store.events(target.workflow_stream))

    def test_a17_committed_freeze_recovery_rejects_corrupt_grant_intent_event_or_pointer(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError, DigestMismatchError
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.identity import canonical_json, sha256_bytes

        for index, fault in enumerate(("grant", "intent", "event", "head", "pointer")):
            path = Path(self._temporary.name) / ("recover-corrupt-" + str(index) + ".sqlite")
            self.store = BundleStore(path)
            self.host = HostVerifier()
            self.authority = AuthorityVerifier(self.host, self.store)
            target = self._target("planning_freeze")
            key = "recover-corrupt-" + str(index)
            base_payload = {"bundle_sha256": "e" * 64}
            validated = self._validated_freeze(target, (), base_payload)
            prepared = self.authority.prepare_planning_freeze(validated, target, operation_id=key)
            payload = {**base_payload,
                       "approval_content_sha256": prepared.approval_content_record.content_sha256}
            receipt = self._receipt(target, "receipt-" + key)
            receipt["operation_sha256"] = authority_operation_sha256(
                target, "planning_frozen", payload, (self._state_write(key, {"version": 1}),),
            )
            write = self._state_write(key, {"version": 1})
            self.host.mode = "fail_release"
            with self.assertRaises(AuthorityError):
                self.authority.commit_transition(
                    receipt, target, idempotency_key=key, event_type="planning_frozen",
                    payload=payload, state_writes=(write,), validated_freeze=validated,
                    prepared_approval=prepared,
                )
            self.host.mode = None
            events_before = self._raw_count("bundle_events")
            alternate_pointer = None
            if fault == "pointer":
                alternate_pointer = canonical_json(
                    self._state_write(key, {"version": 2}).to_tuple()[2],
                ).decode("utf-8")
            alternate_pointer_sha = (
                sha256_bytes(alternate_pointer.encode("utf-8"))
                if alternate_pointer is not None else None
            )
            db = sqlite3.connect(path)
            try:
                if fault == "grant":
                    db.execute("DROP TRIGGER IF EXISTS bundle_authority_grants_no_update")
                    db.execute("UPDATE bundle_authority_grants SET principal_id=? WHERE idempotency_key=?",
                               ("changed-principal", key))
                elif fault == "intent":
                    row = db.execute(
                        "SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?", (key,),
                    ).fetchone()
                    stored = json.loads(row[0])
                    stored["operation_intent"]["payload_sha256"] = "0" * 64
                    db.execute("UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                               (json.dumps(stored, sort_keys=True, separators=(",", ":")), key))
                elif fault == "event":
                    db.execute("DROP TRIGGER IF EXISTS bundle_events_no_update")
                    db.execute("UPDATE bundle_events SET event_sha256=? WHERE stream=? AND revision=1",
                               ("0" * 64, target.workflow_stream))
                elif fault == "head":
                    db.execute("UPDATE bundle_heads SET digest=? WHERE stream=?",
                               ("0" * 64, target.workflow_stream))
                elif fault == "pointer":
                    db.execute("UPDATE bundle_context_state SET value_json=?,value_sha256=? WHERE namespace=? AND state_key=?",
                               (alternate_pointer, alternate_pointer_sha, "context-v1", key))
                else:
                    db.execute("UPDATE bundle_context_state SET value_sha256=? WHERE namespace=? AND state_key=?",
                               ("0" * 64, "context-v1", key))
                db.commit()
            finally:
                db.close()
            with self.subTest(fault=fault):
                if fault == "pointer":
                    with self.assertRaisesRegex(
                        DigestMismatchError, "original operation pointer differs",
                    ):
                        self.authority.recover_planning_freeze(
                            receipt, target, idempotency_key=key, event_type="planning_frozen",
                            payload=payload, validated_freeze=validated, state_writes=(write,),
                        )
                else:
                    with self.assertRaises(
                        (AuthorityError, ConcurrentWriteError, DigestMismatchError),
                    ):
                        self.authority.recover_planning_freeze(
                            receipt, target, idempotency_key=key, event_type="planning_frozen",
                            payload=payload, validated_freeze=validated, state_writes=(write,),
                        )
            self.assertEqual(events_before, self._raw_count("bundle_events"))
            self.assertIsNone(self.host.freeze_operations[key]["outcome"])
            self.assertEqual([], self.host.freeze_releases)

    def _raw_count(self, table):
        with closing(sqlite3.connect(self.store.path)) as db:
            return db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def test_a18_source_bearing_freeze_recovery_rechecks_pinned_artifact(self):
        from ub_execute.context_bundle.errors import DigestMismatchError
        (source, _review, raw_ref, _source_target, _dependency, target, validated,
         prepared, payload, receipt, key) = self._source_freeze_case("recovery-source")
        write = self._state_write(key, {"frozen": True})
        from ub_execute.context_bundle.authority import authority_operation_sha256
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload, (write,),
        )
        self.host.mode = "fail_release"
        with self.assertRaises(AuthorityError):
            self.authority.commit_transition(
                receipt, target, idempotency_key=key, event_type="planning_frozen",
                payload=payload, state_writes=(write,), validated_freeze=validated,
                prepared_approval=prepared,
            )
        self.host.mode = None
        events_before = self._raw_count("bundle_events")
        db = sqlite3.connect(self.store.path)
        try:
            db.execute("DROP TRIGGER IF EXISTS bundle_artifacts_no_update")
            db.execute("UPDATE bundle_artifacts SET content=? WHERE digest=?",
                       (b"source changed after the freeze commit", raw_ref.digest))
            db.commit()
        finally:
            db.close()
        with self.assertRaises((AuthorityError, DigestMismatchError)):
            AuthorityVerifier(self.host, BundleStore(self.store.path)).recover_planning_freeze(
                receipt, target, idempotency_key=key, event_type="planning_frozen",
                payload=payload, validated_freeze=validated, state_writes=(write,),
            )
        self.assertEqual(events_before, self._raw_count("bundle_events"))
        self.assertIsNone(self.host.freeze_operations[key]["outcome"])
        self.assertEqual([], self.host.freeze_releases)

    def test_a19_persisted_operation_intent_rejects_blank_labels_and_bad_write_tuples(self):
        from ub_execute.context_bundle.errors import DigestMismatchError

        source, _review, raw_ref, _context, target, _receipt, _payload = self._source_approval_case("shape")
        key = "grant-shape"
        valid = self.store.authority_transitions()[0]
        self.assertEqual(key, valid["idempotency_key"])
        invalid_intents = (
            {"event_type": " "},
            {"event_type": 5},
            {"state_writes": "not-a-list"},
            {"state_writes": [["context-v1", "only-two"]]},
            {"state_writes": [[" ", "key", {}]]},
            {"state_writes": [["namespace", " ", {}]]},
            {"state_writes": [["namespace", "key", ["not-an-envelope"]]]},
            {"state_writes": [["namespace", "key", {"record_ref": {}, "artifact_ref": {"digest": "a" * 64, "media_type": "x", "byte_length": 1}}]]},
            {"state_writes": [["namespace", "key", {"record_ref": {"id": "X", "revision": 1, "kind": "bundle", "schema_version": 1, "content_sha256": "a" * 64}, "artifact_ref": {"digest": "a" * 64}}]]},
        )
        import shutil
        for index, changes in enumerate(invalid_intents):
            path = Path(self._temporary.name) / ("intent-shape-" + str(index) + ".sqlite")
            shutil.copy2(self.store.path, path)
            db = sqlite3.connect(path)
            try:
                row = db.execute("SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                                 (key,)).fetchone()
                stored = json.loads(row[0])
                stored["operation_intent"].update(changes)
                db.execute("UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                           (json.dumps(stored, sort_keys=True, separators=(",", ":")), key))
                db.commit()
            finally:
                db.close()
            with self.subTest(changes=changes), self.assertRaises(DigestMismatchError):
                BundleStore(path).authority_transitions()

    def test_a20_cleanup_repeat_fails_closed_on_a_corrupt_observation_tail(self):
        from ub_execute.context_bundle.errors import DigestMismatchError

        key = "capture-cleanup-corrupt-tail"
        before = self.store.put_artifact(b"before")
        packet = self.store.put_artifact(b"packet")
        after = self.store.put_artifact(b"after")
        self.store.begin_capture(key, {"request": key}, before, packet, None,
                                 "host-" + key, {"principal_id": "local-operator"})
        self.store.set_capture_state(key, "callback_running", None, {})
        outcome = {"category": "completed", "workspace_artifact_sha256": after}
        self.store.set_capture_state(key, "outcome_observed", after, outcome)
        self.store.commit_capture(key, after, outcome)
        self.assertEqual("cleanup_pending", self.store.recover_capture(
            key, expected_state="cleanup_pending", old_lease_id="host-" + key,
            recovery_lease_id="recovery-" + key, after_sha=after,
        ))
        before_events = self.store.events("workspace")
        observations = self.store.capture_observations(key)
        before_count = self._raw_count("bundle_capture_observations")
        before_operation = self.store.capture_operation(key)
        before_lease = self.store.capture_pending_recovery(key)
        def state_rows():
            with closing(sqlite3.connect(self.store.path)) as connection:
                return tuple(
                    connection.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()
                    for table in ("bundle_capture_operations", "bundle_capture_lease",
                                  "bundle_heads", "bundle_context_state", "bundle_events")
                )
        before_pointers = state_rows()
        db = sqlite3.connect(self.store.path)
        try:
            db.execute("DROP TRIGGER IF EXISTS bundle_capture_observations_no_update")
            db.execute("UPDATE bundle_capture_observations SET observation_json=? WHERE operation_key=? AND sequence=1",
                       (json.dumps({**dict(observations[0]), "category": "forged_cleanup"},
                                   sort_keys=True, separators=(",", ":")), key))
            db.commit()
        finally:
            db.close()
        with self.assertRaises(DigestMismatchError):
            self.store.recover_capture(
                key, expected_state="cleanup_pending", old_lease_id="host-" + key,
                recovery_lease_id="recovery-" + key, after_sha=after,
            )
        self.assertEqual(before_count, self._raw_count("bundle_capture_observations"))
        self.assertEqual(before_events, self.store.events("workspace"))
        self.assertEqual(before_operation, self.store.capture_operation(key))
        self.assertEqual(before_lease, self.store.capture_pending_recovery(key))
        self.assertEqual(before_pointers, state_rows())

    def test_a21_capture_observation_history_rejects_damaged_lineage_fields(self):
        from ub_execute.context_bundle.errors import DigestMismatchError

        corruptions = (
            ("sequence", "UPDATE bundle_capture_observations SET sequence=2 WHERE operation_key=?"),
            ("prior", "UPDATE bundle_capture_observations SET prior_sha256=? WHERE operation_key=?"),
            ("pointer_sequence", "UPDATE bundle_capture_operations SET observation_sequence=2 WHERE idempotency_key=?"),
            ("pointer_sha", "UPDATE bundle_capture_operations SET observation_sha256=? WHERE idempotency_key=?"),
        )
        for index, (label, statement) in enumerate(corruptions):
            with self.subTest(label=label):
                key = "capture-lineage-" + label
                store = BundleStore(Path(self._temporary.name) / ("capture-lineage-" + str(index) + ".sqlite3"))
                before = store.put_artifact(b"before")
                packet = store.put_artifact(b"packet")
                after = store.put_artifact(b"after")
                store.begin_capture(
                    key, {"request": key}, before, packet, None, "host-" + key,
                    {"principal_id": "local-operator"},
                )
                store.set_capture_state(key, "callback_running", None, {})
                store.set_capture_state(
                    key, "outcome_observed", after,
                    {"category": "completed", "workspace_artifact_sha256": after},
                )
                store.commit_capture(
                    key, after, {"category": "completed", "workspace_artifact_sha256": after},
                )
                self.assertEqual(1, len(store.capture_observations(key)))
                db = sqlite3.connect(store.path)
                try:
                    db.execute("DROP TRIGGER IF EXISTS bundle_capture_observations_no_update")
                    if label == "prior":
                        db.execute(statement, ("f" * 64, key))
                    elif label == "pointer_sha":
                        db.execute(statement, ("f" * 64, key))
                    else:
                        db.execute(statement, (key,))
                    db.commit()
                finally:
                    db.close()
                with self.assertRaises(DigestMismatchError):
                    store.capture_observations(key)

    def test_a2_index_preserves_multiple_exact_versions_and_contexts(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, validate_bundle
        from ub_execute.context_bundle.identity import GraphEdge, sha256_json

        first, _, _, source_one, record_one = self._classification_case(1, "first")
        second, _, _, source_two, record_two = self._classification_case(2, "second")
        verifier = AuthorityVerifier(self.host, BundleStore(self.store.path))
        index = verifier.load_verified_authority_index(policy_sha256=first.policy_sha256)

        proofs_one = index.matching_proofs(
            record_one.id, record_one.revision, record_one.content_sha256,
            classification_target_sha256=first.classification_target_sha256,
        )
        proofs_two = index.matching_proofs(
            record_two.id, record_two.revision, record_two.content_sha256,
            classification_target_sha256=second.classification_target_sha256,
        )
        self.assertEqual(1, len(proofs_one))
        self.assertEqual(1, len(proofs_two))
        self.assertEqual(2, len(index.proofs))
        for wrong_identity in (
            ("REQ-OTHER", record_one.revision, record_one.content_sha256, first.classification_target_sha256),
            (record_one.id, 9, record_one.content_sha256, first.classification_target_sha256),
            (record_one.id, record_one.revision, "0" * 64, first.classification_target_sha256),
            (record_one.id, record_one.revision, record_one.content_sha256, "0" * 64),
        ):
            self.assertFalse(index.matching_proofs(
                wrong_identity[0], wrong_identity[1], wrong_identity[2],
                classification_target_sha256=wrong_identity[3],
            ))
        for bad_identity in (
            (" ", 1, record_one.content_sha256, None),
            (record_one.id, True, record_one.content_sha256, None),
            (record_one.id, 0, record_one.content_sha256, None),
            (record_one.id, 1, "bad", None),
            (record_one.id, 1, record_one.content_sha256, "bad"),
        ):
            with self.subTest(bad_identity=bad_identity), self.assertRaises(ValidationError):
                index.matching_proofs(
                    bad_identity[0], bad_identity[1], bad_identity[2],
                    classification_target_sha256=bad_identity[3],
                )
        retained = tuple(sorted(
            index.proofs.values(),
            key=lambda proof: (
                proof.record_id, proof.record_revision, proof.record_sha256,
                proof.classification_target_sha256, proof.policy_sha256,
                proof.receipt_id, proof.workflow_stream, proof.event_sha256,
            ),
        ))
        from ub_execute.context_bundle.identity import context_identity_sha256
        expected_snapshot = context_identity_sha256("authority_index", {
            "authority_index_version": "verified-authority-index-v1",
            "policy_sha256": first.policy_sha256,
            "proofs": [{
                "record_id": proof.record_id,
                "record_revision": proof.record_revision,
                "record_sha256": proof.record_sha256,
                "classification_target_sha256": proof.classification_target_sha256,
                "policy_sha256": proof.policy_sha256,
                "receipt_id": proof.receipt_id,
                "workflow_stream": proof.workflow_stream,
                "event_sha256": proof.event_sha256,
                "action": proof.action,
                "raw_source_sha256": proof.raw_source_sha256,
                "raw_source_media_type": proof.raw_source_media_type,
                "raw_source_byte_length": proof.raw_source_byte_length,
                "approval_scope": proof.approval_scope,
                "independent_review_ref": dict(proof.independent_review_ref) if proof.independent_review_ref else None,
            } for proof in retained],
        })
        self.assertEqual(expected_snapshot, index.snapshot_sha256)

        for source, record in ((source_one, record_one), (source_two, record_two)):
            edge = GraphEdge("requirement.source_refs.v1", record.reference(), source.reference(), {})
            context = first.classification_context if record is record_one else second.classification_context
            result = validate_bundle(
                (source, record), mode="canonical", edges=(edge,), authority_index=index,
                prior_manifest_sha256=first.prior_manifest_sha256,
                classification_contexts={record.id: context}, artifact_store=self.store,
                target_inputs={}, check_catalog=CheckCatalog(()),
            )
            self.assertNotIn(record.id, result.obligations.required_ids)
            self.assertNotIn("informative_authority", {finding.code for finding in result.findings})

        newer_without_proof = type(record_two)(
            record_two.id, 3, record_two.kind, record_two.schema_version,
            {**dict(record_two.body), "context": "unapproved-newer"},
        )
        edge = GraphEdge(
            "requirement.source_refs.v1", newer_without_proof.reference(), source_two.reference(), {},
        )
        result = validate_bundle(
            (source_two, newer_without_proof), mode="canonical", edges=(edge,), authority_index=index,
            prior_manifest_sha256=second.prior_manifest_sha256,
        )
        self.assertIn(newer_without_proof.id, result.obligations.required_ids)
        self.assertIn("informative_authority", {finding.code for finding in result.findings})

        changed_source = type(source_one)(
            source_one.id, source_one.revision + 1, source_one.kind, source_one.schema_version,
            {**dict(source_one.body), "locator": "spec.md#changed-source-revision"},
        )
        edge = GraphEdge("requirement.source_refs.v1", record_one.reference(), changed_source.reference(), {})
        result = validate_bundle(
            (changed_source, record_one), mode="canonical", edges=(edge,), authority_index=index,
            prior_manifest_sha256=first.prior_manifest_sha256,
        )
        self.assertIn(record_one.id, result.obligations.required_ids)
        self.assertIn("informative_authority", {finding.code for finding in result.findings})

        unrelated_context = type(source_one)(
            "CTX-UNRELATED", 1, "decision", 1, {"decision": "changes graph identity"},
        )
        edge = GraphEdge("requirement.source_refs.v1", record_one.reference(), source_one.reference(), {})
        result = validate_bundle(
            (source_one, record_one, unrelated_context), mode="canonical", edges=(edge,),
            authority_index=index, prior_manifest_sha256=first.prior_manifest_sha256,
        )
        self.assertIn(record_one.id, result.obligations.required_ids)
        self.assertIn("informative_authority", {finding.code for finding in result.findings})

        result = validate_bundle(
            (source_one, record_one), mode="canonical", edges=(edge,), authority_index=index,
            prior_manifest_sha256="f" * 64,
        )
        self.assertIn(record_one.id, result.obligations.required_ids)
        self.assertIn("informative_authority", {finding.code for finding in result.findings})

    def test_a2_classification_index_rechecks_target_grant_and_event_bindings(self):
        target, _receipt, _payload, _source, _record = self._classification_case()
        baseline = AuthorityVerifier(self.host, BundleStore(self.store.path)).load_verified_authority_index(
            policy_sha256=target.policy_sha256,
        )
        self.assertTrue(baseline.matching_proofs(
            "REQ-CASE", target.target_record_ref.revision,
            target.target_record_ref.content_sha256,
        ))

        # Each store starts from a valid persisted transition. Change one stored field.
        def fresh():
            self.store = BundleStore(Path(self._temporary.name) / ("a2-" + str(time.time_ns()) + ".sqlite"))
            self.authority = AuthorityVerifier(self.host, self.store)
            return self._classification_case()

        for field in ("principal_id", "request_digest", "receipt_id"):
            t, _r, _p, _source, _record = fresh()
            db = sqlite3.connect(self.store.path)
            try:
                db.execute("DROP TRIGGER bundle_authority_grants_no_update")
                if field == "receipt_id":
                    db.execute("UPDATE bundle_authority_grants SET receipt_id=? WHERE idempotency_key=?",
                               ("other-receipt", "classification-case"))
                elif field == "principal_id":
                    db.execute("UPDATE bundle_authority_grants SET principal_id=? WHERE idempotency_key=?",
                               ("other-principal", "classification-case"))
                else:
                    db.execute("UPDATE bundle_authority_grants SET request_digest=? WHERE idempotency_key=?",
                               ("0" * 64, "classification-case"))
                db.commit()
            finally:
                db.close()
            index = AuthorityVerifier(self.host, BundleStore(self.store.path)).load_verified_authority_index(
                policy_sha256=t.policy_sha256,
            )
            self.assertFalse(index.matching_proofs(
                "REQ-CASE", t.target_record_ref.revision, t.target_record_ref.content_sha256,
            ), field)

        for field, value in (("event_revision", 99), ("event_sha256", "0" * 64)):
            t, _r, _p, _source, _record = fresh()
            db = sqlite3.connect(self.store.path)
            try:
                db.execute(f"UPDATE bundle_authority_transitions SET {field}=? WHERE idempotency_key=?",
                           (value, "classification-case"))
                db.commit()
            finally:
                db.close()
            index = AuthorityVerifier(self.host, BundleStore(self.store.path)).load_verified_authority_index(
                policy_sha256=t.policy_sha256,
            )
            self.assertFalse(index.matching_proofs(
                "REQ-CASE", t.target_record_ref.revision, t.target_record_ref.content_sha256,
            ), field)

        for field, value in (("action", "other-action"), ("policy_sha256", "0" * 64)):
            t, _r, _p, _source, _record = fresh()
            db = sqlite3.connect(self.store.path)
            try:
                row = db.execute(
                    "SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                    ("classification-case",),
                ).fetchone()
                changed = json.loads(row[0])
                changed[field] = value
                db.execute("UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                           (json.dumps(changed), "classification-case"))
                db.commit()
            finally:
                db.close()
            index = AuthorityVerifier(self.host, BundleStore(self.store.path)).load_verified_authority_index(
                policy_sha256=t.policy_sha256,
            )
            self.assertFalse(index.matching_proofs(
                "REQ-CASE", t.target_record_ref.revision, t.target_record_ref.content_sha256,
            ), field)

        t, _r, _p, _source, _record = fresh()
        db = sqlite3.connect(self.store.path)
        try:
            transition = db.execute(
                "SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                ("classification-case",),
            ).fetchone()
            changed = json.loads(transition[0])
            changed["policy_sha256"] = "0" * 64
            db.execute("UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                       (json.dumps(changed), "classification-case"))
            db.commit()
        finally:
            db.close()
        index = AuthorityVerifier(self.host, BundleStore(self.store.path)).load_verified_authority_index(
            policy_sha256=t.policy_sha256,
        )
        self.assertFalse(index.matching_proofs(
            "REQ-CASE", t.target_record_ref.revision, t.target_record_ref.content_sha256,
        ))

    def test_a3_operation_identity_and_state_write_sequence_are_exact(self):
        from ub_execute.context_bundle.authority import authority_operation_sha256
        target = self._target()
        for bad_target, event_type in ((target, " "), (None, "saved")):
            with self.subTest(event_type=event_type), self.assertRaises(AuthorityError):
                authority_operation_sha256(bad_target, event_type, {})
        write = self._state_write("duplicate", {"value": 1})
        with self.assertRaises(AuthorityError):
            authority_operation_sha256(target, "saved", {}, [write])
        with self.assertRaises(AuthorityError):
            authority_operation_sha256(target, "saved", {}, (write, write))
        first = authority_operation_sha256(target, "saved", {}, (write,))
        self.assertEqual(first, authority_operation_sha256(target, "saved", {}, (write,)))

    def test_a4_authority_target_checks_each_scalar_reference_and_bound(self):
        base = self._target()
        bad_cases = (
            {"action": " "}, {"workflow_stream": " "}, {"delegation_id": " "},
            {"delegation_version": 0}, {"expected_parent_revision": -1},
            {"expected_parent_revision": True}, {"expected_state_head_sha256": "bad"},
            {"scope": ()}, {"scope": (" ",)}, {"scope": ("a", "a")},
            {"policy_sha256": "bad"}, {"report_set_sha256": "bad"},
            {"graph_binding_sha256": "bad"}, {"prior_manifest_sha256": "bad"},
        )
        for changes in bad_cases:
            with self.subTest(changes=changes), self.assertRaises((AuthorityError, ValidationError)):
                replace(base, **changes)
        self.assertEqual(1, replace(base, delegation_version=1).delegation_version)
        self.assertEqual(0, replace(base, expected_parent_revision=0).expected_parent_revision)
        self.assertEqual(64, len(replace(base, expected_state_head_sha256="a" * 64).expected_state_head_sha256))
        from ub_execute.context_bundle.identity import RecordRef
        duplicate_ref = RecordRef("SRC-DUP", 1, "source", 1, "a" * 64)
        invalid_refs = (
            {"independent_intent_review_ref": RecordRef("x", 1, "source", 1, "a" * 64)},
            {"action": "classification_amendment", "source_record_refs": ()},
            {"target_record_ref": {"id": "unbound"}},
            {"source_record_refs": (RecordRef("x", 1, "bundle", 1, "a" * 64),)},
            {"source_record_refs": (duplicate_ref, duplicate_ref)},
        )
        for changes in invalid_refs:
            with self.subTest(changes=changes), self.assertRaises((AuthorityError, ValidationError)):
                replace(base, **changes)

    def test_a5_historical_read_uses_independent_current_identity_and_parent(self):
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.authority import AuthorityVerifier

        target = self._target("task_review")
        receipt = self._receipt(target, "historical-write")
        first = self._commit(receipt, target, idempotency_key="history-case",
                             event_type="reviewed", payload={"v": 1})
        class AlteredHistoricalRead(type(self.host)):
            changes = {}
            def admit_historical_read(inner, expected, *, operation_id, historical_result):
                admission = super(AlteredHistoricalRead, inner).admit_historical_read(
                    expected, operation_id=operation_id, historical_result=historical_result)
                return dc_replace(admission, **inner.changes)
        bad_values = (
            {"principal_id": "host:other"}, {"issuer": "other-issuer"},
            {"action": "other-action"}, {"policy_sha256": "0" * 64},
            {"scope": ("other:scope",)}, {"exact_target_sha256": "0" * 64},
            {"expected_parent_revision": 1},
            {"expected_state_head_sha256": "0" * 64},
            {"permission": "write"}, {"expires_at": 0},
        )
        for changes in bad_values:
            provider = AlteredHistoricalRead()
            provider.changes = changes
            with self.subTest(changes=changes), self.assertRaises(AuthorityError):
                AuthorityVerifier(provider, self.store).commit_transition(
                    receipt, target, idempotency_key="history-case", event_type="reviewed", payload={"v": 1})
            self.assertEqual(first.event.event_sha256, BundleStore(self.store.path).read_head(target.workflow_stream).digest)
        advanced_target = replace(target, expected_parent_revision=1,
                                  expected_state_head_sha256=first.head.digest)
        advanced_receipt = self._receipt(advanced_target, "historical-advance-write")
        second = self._commit(advanced_receipt, advanced_target, idempotency_key="history-advance",
                              event_type="reviewed", payload={"v": 2})
        unchanged = self._commit(receipt, target, idempotency_key="history-case",
                                 event_type="reviewed", payload={"v": 1})
        self.assertTrue(unchanged.replayed)
        self.assertEqual(first.event.event_sha256, unchanged.event.event_sha256)
        self.assertEqual(second.head, BundleStore(self.store.path).read_head(target.workflow_stream))
        from ub_execute.context_bundle.identity import classification_target_sha256_for
        wrong_target = replace(target, report_set_sha256="f" * 64)
        with self.assertRaises(AuthorityError):
            AuthorityVerifier(self.host, self.store).commit_transition(
                receipt, wrong_target, idempotency_key="history-case",
                event_type="reviewed", payload={"v": 1})

        for column, value in (("target_json", json.dumps({"changed": True})),
                              ("receipt_json", json.dumps({"changed": True}))):
            key = "history-stored-" + column
            local_store = BundleStore(Path(self._temporary.name) / (key + ".sqlite"))
            local_host = type(self.host)()
            local_authority = AuthorityVerifier(local_host, local_store)
            original_store, original_authority, original_host = self.store, self.authority, self.host
            self.store, self.authority, self.host = local_store, local_authority, local_host
            try:
                local_target = self._target("task_review")
                local_receipt = self._receipt(local_target, key + "-write")
                self._commit(local_receipt, local_target, idempotency_key=key,
                             event_type="reviewed", payload={"v": 1})
                db = sqlite3.connect(local_store.path)
                try:
                    db.execute(f"UPDATE bundle_authority_transitions SET {column}=? WHERE idempotency_key=?",
                               (value, key))
                    db.commit()
                finally:
                    db.close()
                with self.assertRaises(AuthorityError):
                    local_authority.commit_transition(local_receipt, local_target, idempotency_key=key,
                                                      event_type="reviewed", payload={"v": 1})
            finally:
                self.store, self.authority, self.host = original_store, original_authority, original_host
        # The fixture's current READ identity is independent from the original WRITE receipt.
        self.host.mode = None
        replay = self._commit(receipt, target, idempotency_key="history-case",
                              event_type="reviewed", payload={"v": 1})
        self.assertTrue(replay.replayed)
        self.assertEqual(first.event.stream, replay.event.stream)
        self.assertEqual(first.event.revision, replay.event.revision)
        self.assertEqual(first.event.event_type, replay.event.event_type)
        self.assertEqual(dict(first.event.payload), dict(replay.event.payload))
        self.assertEqual(first.event.event_sha256, replay.event.event_sha256)

    def test_a6_current_admission_field_and_expiry_boundaries_are_independent(self):
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.authority import AuthorityVerifier
        target = self._target("task_review")
        receipt = self._receipt(target, "admission-shape")
        class AlteredAdmission(type(self.host)):
            changes = {}
            def admit_current(inner, receipt, expected, *, permission, operation_id):
                admission = super(AlteredAdmission, inner).admit_current(
                    receipt, expected, permission=permission, operation_id=operation_id)
                return dc_replace(admission, **inner.changes)
        valid_admission = type(self.host)().admit_current(
            receipt, target.to_claim(), permission="write", operation_id="shape")
        shape_failures = (
            {"principal_id": " "}, {"issuer": " "}, {"receipt_id": " "},
            {"delegation_id": " "}, {"action": " "}, {"permission": " "},
            {"operation_id": " "}, {"lease_id": " "}, {"scope": ()},
            {"scope": (" ",)}, {"delegation_version": 0},
            {"delegation_version": True}, {"expected_parent_revision": -1},
            {"expected_parent_revision": True}, {"policy_sha256": "bad"},
            {"exact_target_sha256": "bad"}, {"expected_state_head_sha256": "bad"},
            {"lease_guarantee": None}, {"delegation_status": None}, {"expires_at": True},
        )
        for bad_shape in shape_failures:
            with self.subTest(bad_shape=bad_shape), self.assertRaises(AuthorityError):
                dc_replace(valid_admission, **bad_shape)
        accepted = dc_replace(valid_admission, delegation_version=1, expected_parent_revision=0)
        self.assertEqual((1, 0), (accepted.delegation_version, accepted.expected_parent_revision))
        changes = (
            {"principal_id": "host:other"}, {"issuer": "other-issuer"},
            {"receipt_id": "other-receipt"}, {"action": "other-action"},
            {"permission": "read"}, {"operation_id": "other-op"},
            {"delegation_id": "other-delegation"}, {"delegation_version": 8},
            {"scope": ("other:scope",)}, {"policy_sha256": "0" * 64},
            {"exact_target_sha256": "0" * 64}, {"expected_parent_revision": 1},
            {"lease_id": " "},
            {"expected_state_head_sha256": "0" * 64},
            {"lease_guarantee": "before_callback_only"}, {"delegation_status": "revoked"},
        )
        for index, changed in enumerate(changes):
            provider = AlteredAdmission()
            provider.changes = changed
            key = "admission-deny-" + str(index)
            local_store = BundleStore(Path(self._temporary.name) / (key + ".sqlite"))
            candidate = self._receipt(target, key)
            from ub_execute.context_bundle.authority import authority_operation_sha256
            candidate["operation_sha256"] = authority_operation_sha256(target, "reviewed", {"ok": True})
            with self.subTest(changed=changed), self.assertRaises(AuthorityError):
                AuthorityVerifier(provider, local_store).commit_transition(
                    candidate, target, idempotency_key=key, event_type="reviewed", payload={"ok": True})
            self.assertIsNone(BundleStore(local_store.path).authority_grant(key))
        from unittest.mock import patch
        for expiry, denied in ((1000.0, True), (1001.0, False)):
            provider = AlteredAdmission()
            provider.changes = {"expires_at": expiry}
            key = "expiry-" + str(int(expiry))
            local_store = BundleStore(Path(self._temporary.name) / (key + ".sqlite"))
            candidate = self._receipt(target, key)
            from ub_execute.context_bundle.authority import authority_operation_sha256
            candidate["operation_sha256"] = authority_operation_sha256(target, "reviewed", {"ok": True})
            with patch("ub_execute.context_bundle.authority.time.time", return_value=1000.0):
                try:
                    result = AuthorityVerifier(provider, local_store).commit_transition(
                        candidate, target, idempotency_key=key,
                        event_type="reviewed", payload={"ok": True})
                except AuthorityError:
                    self.assertTrue(denied)
                else:
                    self.assertFalse(denied)
                    self.assertEqual(1, result.head.revision)

    def test_a7_classification_index_rejects_wrong_event_and_payload(self):
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.identity import sha256_json
        for index, fault in enumerate(("wrong_type", "nonmapping_payload", "mismatched_claim")):
            self.store = BundleStore(Path(self._temporary.name) / ("a7-" + str(index) + ".sqlite"))
            self.authority = AuthorityVerifier(self.host, self.store)
            target, _receipt, _payload, _source, _record = self._classification_case()
            db = sqlite3.connect(self.store.path)
            try:
                db.execute("DROP TRIGGER bundle_events_no_update")
                row = db.execute(
                    "SELECT revision,event_type,payload,parent_sha256 FROM bundle_events WHERE stream=?",
                    (target.workflow_stream,),
                ).fetchone()
                event_type, payload = row[1], json.loads(row[2])
                if fault == "wrong_type":
                    event_type = "other_event"
                elif fault == "nonmapping_payload":
                    payload = ["not", "a", "mapping"]
                else:
                    payload["policy_sha256"] = "0" * 64
                event_sha = sha256_json({
                    "identity_version": "bundle-event-v1", "stream": target.workflow_stream,
                    "revision": row[0], "event_type": event_type, "payload": payload,
                    "parent_sha256": row[3],
                })
                db.execute("UPDATE bundle_events SET event_type=?,payload=?,event_sha256=? WHERE stream=? AND revision=?",
                           (event_type, json.dumps(payload), event_sha, target.workflow_stream, row[0]))
                db.execute("UPDATE bundle_heads SET digest=? WHERE stream=?", (event_sha, target.workflow_stream))
                db.execute("UPDATE bundle_authority_transitions SET event_sha256=? WHERE idempotency_key=?",
                           (event_sha, "classification-case"))
                db.commit()
            finally:
                db.close()
            reopened = BundleStore(self.store.path)
            with self.subTest(fault=fault), self.assertRaises(DigestMismatchError):
                AuthorityVerifier(self.host, reopened).load_verified_authority_index(
                    policy_sha256=target.policy_sha256)

    # Insert S1-S2 in BundleStoreTests.
    def test_s1_public_artifact_reference_reports_exact_bytes(self):
        from ub_execute.context_bundle.errors import DigestMismatchError
        with tempfile.TemporaryDirectory() as directory:
            self.store = BundleStore(Path(directory) / "s1.sqlite")
            digest = self.store.put_artifact(b"payload", "application/octet-stream")
            ref = self.store.artifact_reference(digest)
            self.assertEqual((digest, "application/octet-stream", 7),
                             (ref.digest, ref.media_type, ref.byte_length))
            reopened = BundleStore(self.store.path).artifact_reference(digest)
            self.assertEqual(ref, reopened)
            with self.assertRaises((DigestMismatchError, ValidationError)):
                self.store.artifact_reference("0" * 64)

    def test_s2_public_authority_grant_distinguishes_write_and_exact_read_replay(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError
        with tempfile.TemporaryDirectory() as directory:
            self.store = BundleStore(Path(directory) / "s2.sqlite")
            self._s2_grant_cases(ConcurrentWriteError)

    def _s2_grant_cases(self, ConcurrentWriteError):
        admission = {"principal_id": "principal-A", "issuer": "issuer-A", "request_digest": "a" * 64}
        calls = []
        def fresh(permission):
            calls.append(permission)
            return dict(admission)
        first = self.store.resolve_authority_grant("grant-key", "receipt-A", fresh_admission=fresh)
        self.assertEqual(("write", False), (first["permission"], first["replayed"]))
        replay = self.store.resolve_authority_grant("grant-key", "receipt-A", fresh_admission=fresh)
        self.assertEqual(("read", True), (replay["permission"], replay["replayed"]))
        self.assertEqual(first["request_digest"], replay["request_digest"])
        self.assertEqual(["write", "read"], calls)
        with self.assertRaises(ConcurrentWriteError):
            self.store.resolve_authority_grant("grant-key", "receipt-B", fresh_admission=fresh)
        for field, value in (("principal_id", "principal-B"), ("issuer", "issuer-B"),
                             ("request_digest", "b" * 64)):
            changed = dict(admission)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ConcurrentWriteError):
                self.store.resolve_authority_grant(
                    "grant-key", "receipt-A", fresh_admission=lambda _permission, changed=changed: changed)
        self.store.revoke_authority_receipt("receipt-A")
        with self.assertRaises(ConcurrentWriteError):
            self.store.resolve_authority_grant("new-key", "receipt-A", fresh_admission=fresh)

    # Insert S3-S8 into ApprovedRepairContractTests.
    def _draft_capture_rows(self, key, expected_parent=None):
        """Create a valid observed capture using public store calls."""
        from ub_execute.context_bundle.identity import sha256_bytes
        before = self.store.put_artifact(b"before")
        packet = self.store.put_artifact(b"packet")
        after = self.store.put_artifact(b"after")
        self.store.begin_capture(key, {"request": key}, before, packet, expected_parent,
                                 "lease:" + key, {"principal_id": "fixture", "issuer": "test"})
        self.store.set_capture_state(key, "callback_running", None, {})
        outcome = {"category": "completed", "workspace_artifact_sha256": after}
        self.store.set_capture_state(key, "outcome_observed", after, outcome)
        return before, packet, after, outcome

    def test_s3_cleanup_requires_one_published_pending_row_and_event(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        for corrupt in ("missing", "state", "event"):
            store = BundleStore(Path(self._temporary.name) / ("s3-" + corrupt + ".sqlite"))
            self.store = store
            before, packet, after, outcome = self._draft_capture_rows("cleanup-" + corrupt)
            store.commit_capture("cleanup-" + corrupt, after, outcome)
            store.release_capture_lease("cleanup-" + corrupt)
            if corrupt != "missing":
                db = sqlite3.connect(store.path)
                try:
                    if corrupt == "state":
                        db.execute("UPDATE bundle_capture_operations SET state='incomplete' WHERE idempotency_key=?",
                                   ("cleanup-" + corrupt,))
                    else:
                        db.execute("UPDATE bundle_capture_operations SET committed_event_sha256=NULL WHERE idempotency_key=?",
                                   ("cleanup-" + corrupt,))
                    db.commit()
                finally:
                    db.close()
            key = "missing-row"
            if corrupt == "missing":
                with self.assertRaises(ConcurrentWriteError):
                    store.finish_capture_cleanup(key)
            else:
                with self.assertRaises(ConcurrentWriteError):
                    store.finish_capture_cleanup("cleanup-" + corrupt)
                self.assertEqual(1, len(BundleStore(store.path).events("workspace")))

        ok = BundleStore(Path(self._temporary.name) / "s3-ok.sqlite")
        self.store = ok
        _before, _packet, after, outcome = self._draft_capture_rows("cleanup-ok")
        ok.commit_capture("cleanup-ok", after, outcome)
        ok.release_capture_lease("cleanup-ok")
        ok.finish_capture_cleanup("cleanup-ok")
        self.assertEqual("committed", BundleStore(ok.path).capture_operation("cleanup-ok").state.value)

    def test_s4_capture_publication_checks_each_observed_input_and_revision(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        for corrupt in ("missing", "state", "outcome", "after", "lease", "parent", "success"):
            store = BundleStore(Path(self._temporary.name) / ("s4-" + corrupt + ".sqlite"))
            self.store = store
            if corrupt == "parent":
                store.append_event("workspace", 0, "seed", {"v": 1})
            key = "publish-" + corrupt
            if corrupt == "missing":
                with self.assertRaises(ConcurrentWriteError):
                    store.commit_capture(key, "a" * 64, {"category": "completed", "workspace_artifact_sha256": "a" * 64})
                self.assertEqual([], store.events("workspace"))
                continue
            before, packet, after, outcome = self._draft_capture_rows(
                key, store.read_head("workspace").digest if corrupt == "parent" else None)
            if corrupt == "state":
                db = sqlite3.connect(store.path)
                try:
                    db.execute("UPDATE bundle_capture_operations SET state='incomplete' WHERE idempotency_key=?", (key,))
                    db.commit()
                finally:
                    db.close()
                with self.assertRaises(ConcurrentWriteError):
                    store.commit_capture(key, after, outcome)
            elif corrupt == "outcome":
                with self.assertRaises(ConcurrentWriteError):
                    store.commit_capture(key, after, {**outcome, "workspace_artifact_sha256": "0" * 64})
            elif corrupt == "after":
                with self.assertRaises(ConcurrentWriteError):
                    store.commit_capture(key, "0" * 64, outcome)
            elif corrupt == "lease":
                store.release_capture_lease(key)
                with self.assertRaises(ConcurrentWriteError):
                    store.commit_capture(key, after, outcome)
            elif corrupt == "parent":
                store.append_event("workspace", 1, "concurrent", {"v": 2})
                with self.assertRaises(ConcurrentWriteError):
                    store.commit_capture(key, after, outcome)
            else:
                store.commit_capture(key, after, outcome)
                head = BundleStore(store.path).read_head("workspace")
                self.assertEqual(2, head.revision)
                self.assertEqual(2, len(store.events("workspace")))
            if corrupt != "success":
                self.assertEqual(1 if corrupt == "parent" else 0, len(store.events("workspace")))

    def test_s6_completed_transition_checks_each_event_field_and_current_read(self):
        from ub_execute.context_bundle.authority import AuthorityVerifier
        from unittest.mock import patch
        original_temp = self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(original_temp.cleanup)
        for corrupt in ("missing", "event_sha256", "event_type", "payload"):
            store = BundleStore(Path(original_temp.name) / ("s6-" + corrupt + ".sqlite"))
            target = self._target("task_review")
            receipt = self._receipt(target, "s6-write-" + corrupt)
            authority = AuthorityVerifier(self.host, store)
            from ub_execute.context_bundle.authority import authority_operation_sha256
            event_type, payload = "reviewed", {"ok": True}
            receipt["operation_sha256"] = authority_operation_sha256(target, event_type, payload)
            first = authority.commit_transition(receipt, target, idempotency_key="s6-" + corrupt,
                                                event_type=event_type, payload=payload)
            db = sqlite3.connect(store.path)
            try:
                db.execute("DROP TRIGGER bundle_events_no_update")
                if corrupt == "missing":
                    db.execute("DROP TRIGGER bundle_events_no_delete")
                    db.execute("DELETE FROM bundle_events WHERE stream=? AND revision=?",
                               (target.workflow_stream, first.event.revision))
                elif corrupt == "event_sha256":
                    db.execute("UPDATE bundle_events SET event_sha256=? WHERE stream=? AND revision=?",
                               ("0" * 64, target.workflow_stream, first.event.revision))
                elif corrupt == "event_type":
                    db.execute("UPDATE bundle_events SET event_type=? WHERE stream=? AND revision=?",
                               ("other", target.workflow_stream, first.event.revision))
                else:
                    db.execute("UPDATE bundle_events SET payload=? WHERE stream=? AND revision=?",
                               (json.dumps({"ok": False}), target.workflow_stream, first.event.revision))
                db.commit()
            finally:
                db.close()
            with self.assertRaises(AuthorityError):
                authority.commit_transition(receipt, target, idempotency_key="s6-" + corrupt,
                                            event_type=event_type, payload=payload)

        # A distinct current READ receipt must remain live for an exact replay.
        store = BundleStore(Path(original_temp.name) / "s6-read.sqlite")
        target = self._target("task_review")
        receipt = self._receipt(target, "s6-read-write")
        authority = AuthorityVerifier(self.host, store)
        from ub_execute.context_bundle.authority import authority_operation_sha256
        receipt["operation_sha256"] = authority_operation_sha256(target, "reviewed", {"ok": True})
        authority.commit_transition(receipt, target, idempotency_key="s6-read", event_type="reviewed", payload={"ok": True})
        self.host.mode = None
        authority.commit_transition(receipt, target, idempotency_key="s6-read", event_type="reviewed", payload={"ok": True})
        read_id = self.host.admissions[-1].receipt_id
        class BlankReadReceipt(type(self.host)):
            def admit_historical_read(inner, expected, *, operation_id, historical_result):
                admission = super(BlankReadReceipt, inner).admit_historical_read(
                    expected, operation_id=operation_id, historical_result=historical_result)
                object.__setattr__(admission, "receipt_id", " ")
                return admission
        with self.assertRaises(AuthorityError):
            AuthorityVerifier(BlankReadReceipt(), store).commit_transition(
                receipt, target, idempotency_key="s6-read", event_type="reviewed", payload={"ok": True})
        authority.revoke(read_id)
        before = BundleStore(store.path).read_head(target.workflow_stream)
        with self.assertRaises(AuthorityError):
            authority.commit_transition(receipt, target, idempotency_key="s6-read", event_type="reviewed", payload={"ok": True})
        self.assertEqual(before, BundleStore(store.path).read_head(target.workflow_stream))

    def test_s7_public_capture_state_and_patch_fields_are_exact(self):
        from ub_execute.context_bundle.errors import ValidationError
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        valid = "a" * 64
        accepted = (
            ("callback_running", None, {}),
            ("outcome_observed", valid, {"category": "completed", "workspace_artifact_sha256": valid}),
            ("incomplete", valid, {"category": "callback_error", "workspace_artifact_sha256": valid}),
            ("outcome_observed", valid, {"category": "completed", "workspace_artifact_sha256": valid,
                                          "patch_sha256": valid, "patch_artifact_sha256": valid}),
        )
        for i, (state, after, outcome) in enumerate(accepted):
            store = BundleStore(Path(self._temporary.name) / ("s7-ok-" + str(i) + ".sqlite"))
            self.store = store
            before = store.put_artifact(b"before")
            packet = store.put_artifact(b"packet")
            store.begin_capture("s7", {}, before, packet, None, "lease", {})
            if state != "callback_running":
                store.set_capture_state("s7", "callback_running", None, {})
            store.set_capture_state("s7", state, after, outcome)
            self.assertEqual(state, store.capture_operation("s7").state.value)
        for i, (state, after, outcome) in enumerate((
            ("callback_running", valid, {}),
            ("callback_running", None, {"category": "completed", "workspace_artifact_sha256": valid}),
            ("outcome_observed", "bad", {"category": "completed", "workspace_artifact_sha256": valid}),
            ("outcome_observed", valid, {"category": "completed", "workspace_artifact_sha256": valid, "patch_artifact_sha256": valid}),
            ("outcome_observed", valid, {"category": "completed", "workspace_artifact_sha256": valid,
                                          "patch_sha256": valid, "patch_artifact_sha256": "b" * 64}),
            (1, valid, {"category": "completed", "workspace_artifact_sha256": valid}),
            ("outcome_observed", valid, {"category": "completed", "workspace_artifact_sha256": valid, "extra": 1}),
            ("outcome_observed", valid, {"category": "wrong", "workspace_artifact_sha256": valid}),
            ("outcome_observed", valid, {"category": "completed", "workspace_artifact_sha256": "b" * 64}),
            ("outcome_observed", valid, {"category": "completed", "workspace_artifact_sha256": valid, "callback_return": 1}),
            ("outcome_observed", valid, {"category": "completed", "workspace_artifact_sha256": valid,
                                          "patch_sha256": "bad", "patch_artifact_sha256": "bad"}),
        )):
            with self.subTest(i=i), self.assertRaises(ValidationError):
                self.store.set_capture_state("absent", state, after, outcome)

        for bad_key in (None, " "):
            with self.subTest(bad_key=bad_key), self.assertRaises(ValidationError):
                self.store.set_capture_state(bad_key, "callback_running", None, {})

    def test_s8_capture_digest_boundary_rejects_length_case_and_alphabet_independently(self):
        from ub_execute.context_bundle.errors import ValidationError
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        valid = "a" * 64
        invalid = ("a" * 63, "a" * 65, "A" * 64, "g" + "a" * 63)
        for value in (valid, *invalid):
            store = BundleStore(Path(self._temporary.name) / ("s8-" + str(len(value)) + value[:1] + ".sqlite"))
            before = store.put_artifact(b"before")
            packet = store.put_artifact(b"packet")
            store.begin_capture("digest", {}, before, packet, None, "lease", {})
            store.set_capture_state("digest", "callback_running", None, {})
            outcome = {"category": "completed", "workspace_artifact_sha256": value}
            if value == valid:
                after = store.put_artifact(b"after")
                outcome["workspace_artifact_sha256"] = after
                store.set_capture_state("digest", "outcome_observed", after, outcome)
            else:
                with self.assertRaises(ValidationError):
                    store.set_capture_state("digest", "outcome_observed", value, outcome)

    # Insert S9 into AtomicAuthorityTransitionTests.
    def test_s9_context_write_rolls_back_for_independent_artifact_and_record_faults(self):
        from ub_execute.context_bundle.authority import StateWrite
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.identity import RecordRef
        target = self._target("task_review")
        payload = {"ok": True}
        faults = ("media_type", "byte_length", "record_id", "record_revision", "record_digest")
        for i, fault in enumerate(faults):
            # Each subcase receives an independent stream and idempotency key.
            key = "s9-" + str(i)
            valid = self._state_write(key, {"v": i})
            ref = valid.artifact_ref
            record_ref = valid.record_ref
            if fault == "media_type":
                bad_artifact = ArtifactReference(ref.digest, "text/plain", ref.byte_length)
                bad_record = record_ref
            elif fault == "byte_length":
                bad_artifact = ArtifactReference(ref.digest, ref.media_type, ref.byte_length + 1)
                bad_record = record_ref
            else:
                bad_artifact = ref
                if fault == "record_id":
                    bad_record = RecordRef("other", record_ref.revision, record_ref.kind,
                                           record_ref.schema_version, record_ref.content_sha256)
                elif fault == "record_revision":
                    bad_record = RecordRef(record_ref.id, record_ref.revision + 1, record_ref.kind,
                                           record_ref.schema_version, record_ref.content_sha256)
                else:
                    bad_record = RecordRef(record_ref.id, record_ref.revision, record_ref.kind,
                                           record_ref.schema_version, "0" * 64)
            write = StateWrite(valid.namespace, key, bad_record, bad_artifact)
            receipt = self._receipt(target, "receipt-" + key)
            with self.subTest(fault=fault), self.assertRaises(AuthorityError):
                self._commit(receipt, target, idempotency_key=key, event_type="reviewed",
                             payload=payload, state_writes=(write,))
            reopened = BundleStore(self.store.path)
            self.assertIsNone(reopened.authority_grant(key))
            self.assertIsNone(reopened.read_head(target.workflow_stream))
            self.assertIsNone(reopened.read_context_state(valid.namespace, key))


# A mixin would copy inherited test methods into discovery. Bind only these new methods.
# These target classes already define setUp and fixture builders in the frozen test files.
def bind_test_fragment(authority_module, core_module):
    authority_targets = {
        "test_a1_public_authority_value_shapes_reject_each_missing_field": authority_module.BundleAuthorityTests,
        **{name: authority_module.AtomicAuthorityTransitionTests for name in (
            "test_a2_classification_index_rechecks_target_grant_and_event_bindings",
            "test_a2_index_preserves_multiple_exact_versions_and_contexts",
            "test_a3_operation_identity_and_state_write_sequence_are_exact",
            "test_a4_authority_target_checks_each_scalar_reference_and_bound",
            "test_a5_historical_read_uses_independent_current_identity_and_parent",
            "test_a6_current_admission_field_and_expiry_boundaries_are_independent",
            "test_a7_classification_index_rejects_wrong_event_and_payload",
            "test_a8_source_approval_event_fields_are_independently_bound",
            "test_a9_source_operation_intent_and_legacy_form_are_checked",
            "test_a10_source_approval_proof_rejects_each_corrupt_storage_join",
            "test_a11_event_cursor_page_boundaries_and_tamper_detection",
            "test_a12_capture_recovery_records_gap_and_cleanup_retries_once",
            "test_a13_validated_freeze_rejects_each_inconsistent_source_inventory",
            "test_a14_source_dependencies_are_rechecked_atomically_before_freeze_publication",
            "test_a15_prepared_freeze_approval_fields_fail_before_any_grant",
            "test_a16_freeze_lease_identity_and_scope_are_checked_fieldwise",
            "test_a17_committed_freeze_recovery_rejects_corrupt_grant_intent_event_or_pointer",
            "test_a18_source_bearing_freeze_recovery_rechecks_pinned_artifact",
            "test_a19_persisted_operation_intent_rejects_blank_labels_and_bad_write_tuples",
            "test_a20_cleanup_repeat_fails_closed_on_a_corrupt_observation_tail",
            "test_a21_capture_observation_history_rejects_damaged_lineage_fields",
            "test_a22_first_capture_gap_starts_workspace_event_lineage_at_revision_one",
            "test_a23_cleanup_recovery_requires_its_exact_published_workspace_event",
            "test_a24_published_capture_event_fields_match_the_saved_operation",
            "test_s6_completed_transition_checks_each_event_field_and_current_read",
            "test_s9_context_write_rolls_back_for_independent_artifact_and_record_faults",
        )},
    }
    core_targets = {
        "test_s1_public_artifact_reference_reports_exact_bytes": core_module.BundleStoreTests,
        "test_s2_public_authority_grant_distinguishes_write_and_exact_read_replay": core_module.BundleStoreTests,
        **{name: core_module.ApprovedRepairContractTests for name in (
            "test_s3_cleanup_requires_one_published_pending_row_and_event",
            "test_s4_capture_publication_checks_each_observed_input_and_revision",
            "test_s7_public_capture_state_and_patch_fields_are_exact",
            "test_s8_capture_digest_boundary_rejects_length_case_and_alphabet_independently",
        )},
    }
    for name, target in {**authority_targets, **core_targets}.items():
        setattr(target, name, getattr(_AuthorityStorageDraftMethods, name))
    # Bind shared fixture builders only where the target class lacks them.
    for name in ("_classification_case", "_source_approval_case", "_source_freeze_case", "_raw_count", "_draft_capture_rows"):
        setattr(authority_module.AtomicAuthorityTransitionTests if name == "_classification_case"
                else (authority_module.AtomicAuthorityTransitionTests
                      if name in {"_source_approval_case", "_source_freeze_case", "_raw_count"}
                      else core_module.ApprovedRepairContractTests),
                name, getattr(_AuthorityStorageDraftMethods, name))


import sys as _sys
import test_bundle_core as _core_test_module

bind_test_fragment(_sys.modules[__name__], _core_test_module)


class AuthorityParentContractBoundaryTests(unittest.TestCase):
    def test_informative_parent_authority_does_not_create_required_inheritance(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import (
            CanonicalRecord, ClassificationContext, GraphEdge, RawSourceIdentity,
            classification_target_sha256_for, graph_binding_sha256, target_snapshot_sha256,
        )
        from ub_execute.context_bundle.contracts import CheckCatalog

        fixture = AtomicAuthorityTransitionTests(
            "test_store_loaded_current_review_proof_authorizes_informative_root_only"
        )
        fixture.setUp()
        try:
            source_bytes = b"parent source evidence"
            source_sha = fixture.store.put_artifact(source_bytes, "application/octet-stream")
            source_artifact = fixture.store.artifact_reference(source_sha)
            source = CanonicalRecord("SRC-PARENT", 1, "source", 1, {
                "authority": {"decision_status": "approved"}, "locator": "spec.md#parent",
                "raw_artifact_ref": {"digest": source_artifact.digest,
                                     "media_type": source_artifact.media_type,
                                     "byte_length": source_artifact.byte_length},
            })
            parent = CanonicalRecord("REQ-PARENT", 1, "requirement", 1, {
                "obligation": "informative", "criterion_ids": ["AC-CHILD"],
                "source_refs": ["SRC-PARENT"],
            })
            child = CanonicalRecord("AC-CHILD", 1, "acceptance_criterion", 1, {
                "obligation": "informative", "requirement_ids": ["REQ-PARENT"],
                "scenario_ids": ["SC-CHILD"], "accountable_task": "TASK-CHILD",
            })
            scenario = CanonicalRecord("SC-CHILD", 1, "scenario", 1, {
                "criterion_ids": ["AC-CHILD"], "applicability": {},
            })
            task = CanonicalRecord("TASK-CHILD", 1, "task", 1, {
                "requirement_ids": ["REQ-PARENT"], "criterion_ids": ["AC-CHILD"],
                "depends_on": [],
            })
            records = (source, parent, child, scenario, task)
            refs = {item.id: item.reference() for item in records}
            edges = (
                GraphEdge("requirement.source_refs.v1", refs["REQ-PARENT"], refs["SRC-PARENT"], {}),
                GraphEdge("requirement.criterion_ids.v1", refs["REQ-PARENT"], refs["AC-CHILD"], {}),
                GraphEdge("criterion.requirement_ids.v1", refs["AC-CHILD"], refs["REQ-PARENT"], {}),
                GraphEdge("criterion.scenario_ids.v1", refs["AC-CHILD"], refs["SC-CHILD"], {}),
                GraphEdge("criterion.accountable_task.v1", refs["AC-CHILD"], refs["TASK-CHILD"], {}),
                GraphEdge("scenario.criterion_ids.v1", refs["SC-CHILD"], refs["AC-CHILD"], {}),
                GraphEdge("task.requirement_ids.v1", refs["TASK-CHILD"], refs["REQ-PARENT"], {}),
                GraphEdge("task.criterion_ids.v1", refs["TASK-CHILD"], refs["AC-CHILD"], {}),
            )
            graph_sha = graph_binding_sha256(records, edges)
            target = fixture._target("classification_amendment")
            catalog = CheckCatalog(())
            context_value = ClassificationContext(
                (RawSourceIdentity(refs["SRC-PARENT"], source_sha, source_artifact.media_type, len(source_bytes)),),
                target_snapshot_sha256({}), catalog.content_sha256, {}, 0, None,
            )
            target = replace(
                target, workflow_stream="workflow:informative-parent",
                target_record_ref=refs["REQ-PARENT"], source_record_refs=(refs["SRC-PARENT"],),
                graph_binding_sha256=graph_sha,
                classification_context=context_value,
                classification_target_sha256=classification_target_sha256_for(
                    refs["REQ-PARENT"], (refs["SRC-PARENT"],), graph_sha,
                    target.policy_sha256, target.prior_manifest_sha256, context_value,
                ),
            )
            payload = {
                "record_ref": target.target_record_ref.to_mapping(),
                "classification_target_sha256": target.classification_target_sha256,
                "graph_binding_sha256": target.graph_binding_sha256,
                "policy_sha256": target.policy_sha256,
                "report_set_sha256": target.report_set_sha256,
                "prior_manifest_sha256": target.prior_manifest_sha256,
                "independent_intent_review_ref": target.independent_intent_review_ref.to_mapping(),
            }
            receipt = fixture._receipt(target, "informative-parent-proof")
            fixture._commit(
                receipt, target, idempotency_key="informative-parent-proof",
                event_type="classification_amended", payload=payload,
            )
            index = fixture.authority.load_verified_authority_index(
                policy_sha256=target.policy_sha256,
            )
            result = validate_graph_bundle(
                records, edges, mode="canonical", authority_index=index,
                prior_manifest_sha256=target.prior_manifest_sha256,
                classification_contexts={parent.id: context_value}, artifact_store=fixture.store,
                target_inputs={}, check_catalog=catalog,
            )
            self.assertNotIn("REQ-PARENT", result.obligations.required_ids)
            self.assertIn("AC-CHILD", result.obligations.required_ids)
            self.assertNotIn("inherited_obligation", {item.code for item in result.findings})
        finally:
            fixture.doCleanups()


class AuthorityDraftProofBoundaryTests(unittest.TestCase):
    def test_draft_record_without_target_cannot_use_any_loaded_proof_context(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import validate_bundle
        from ub_execute.context_bundle.identity import (
            RecordRef, classification_target_sha256_for, sha256_json,
        )

        fixture = AtomicAuthorityTransitionTests(
            "test_store_loaded_current_review_proof_authorizes_informative_root_only"
        )
        fixture.setUp()
        try:
            source = {
                "id": "SRC-DRAFT", "kind": "source", "revision": 1,
                "authority": {"decision_status": "approved"},
            }
            requirement = {
                "id": "REQ-DRAFT", "kind": "requirement", "revision": 1,
                "obligation": "informative", "source_refs": ["SRC-DRAFT"],
            }
            raw_digest = sha256_json(requirement)
            target_ref = RecordRef(
                "REQ-DRAFT", 1, "requirement", 1, raw_digest,
            )
            source_ref = RecordRef(
                "SRC-DRAFT", 1, "source", 1, "f" * 64,
            )
            target = fixture._target("classification_amendment")
            graph_sha = "e" * 64
            context_value = _classification_context(target_ref, (source_ref,))
            target = replace(
                target, workflow_stream="workflow:draft-no-target",
                target_record_ref=target_ref, source_record_refs=(source_ref,),
                graph_binding_sha256=graph_sha,
                classification_context=context_value,
                classification_target_sha256=classification_target_sha256_for(
                    target_ref, (source_ref,), graph_sha,
                    target.policy_sha256, target.prior_manifest_sha256, context_value,
                ),
            )
            payload = {
                "record_ref": target.target_record_ref.to_mapping(),
                "classification_target_sha256": target.classification_target_sha256,
                "graph_binding_sha256": target.graph_binding_sha256,
                "policy_sha256": target.policy_sha256,
                "report_set_sha256": target.report_set_sha256,
                "prior_manifest_sha256": target.prior_manifest_sha256,
                "independent_intent_review_ref": target.independent_intent_review_ref.to_mapping(),
            }
            receipt = fixture._receipt(target, "draft-no-target-proof")
            fixture._commit(
                receipt, target, idempotency_key="draft-no-target-proof",
                event_type="classification_amended", payload=payload,
            )
            index = fixture.authority.load_verified_authority_index(
                policy_sha256=target.policy_sha256,
            )
            result = validate_bundle(
                (source, requirement), mode="draft", authority_index=index,
                prior_manifest_sha256=target.prior_manifest_sha256,
            )
            self.assertIn("REQ-DRAFT", result.obligations.required_ids)
            self.assertIn("informative_authority", {item.code for item in result.findings})
        finally:
            fixture.doCleanups()


class PublicAuthorityIndexSubclassBoundaryTests(unittest.TestCase):
    def test_unsealed_public_subclass_cannot_remove_informative_requirement(self):
        from ub_execute.context_bundle.contracts import (
            VerifiedAuthorityIndex, validate_graph_bundle,
        )
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge

        class CallerSuppliedAuthorityIndex(VerifiedAuthorityIndex):
            def __init__(self):
                pass

            @property
            def policy_sha256(self):
                return "a" * 64

            def matching_proofs(self, *args, **kwargs):
                return ("caller-asserted-proof",)

        source = CanonicalRecord(
            "SRC-SUBCLASS", 1, "source", 1,
            {"authority": {"decision_status": "approved"}, "locator": "spec.md#req"},
        )
        requirement = CanonicalRecord(
            "REQ-SUBCLASS", 1, "requirement", 1,
            {"obligation": "informative", "source_refs": ["SRC-SUBCLASS"]},
        )
        edge = GraphEdge(
            "requirement.source_refs.v1", requirement.reference(), source.reference(), {},
        )

        result = validate_graph_bundle(
            (source, requirement), (edge,), mode="canonical",
            authority_index=CallerSuppliedAuthorityIndex(),
        )

        self.assertIn("REQ-SUBCLASS", result.obligations.required_ids)
        self.assertIn("informative_authority", {item.code for item in result.findings})


class _AuthoritySurvivorSupplement:
    """Focused public-boundary tests for authority survivors at source 718."""

    def test_survivor_trusted_freeze_composition_rejects_wrong_target_kind(self):
        from ub_execute.context_bundle.authority import _seal_validated_planning_freeze
        from ub_execute.context_bundle.identity import RecordRef

        invalid_ref = RecordRef("TASK-1", 1, "task", 1, "a" * 64)
        with self.assertRaisesRegex(
            AuthorityError, r"Freeze validation must pin one exact bundle revision\."
        ):
            _seal_validated_planning_freeze(
                review_content_sha256="b" * 64,
                target_ref=invalid_ref,
                source_inventory=(),
                graph_sha256="c" * 64,
                manifest_sha256="d" * 64,
                policy_sha256="e" * 64,
                catalog_sha256="1" * 64,
                target_inputs_sha256="2" * 64,
                derivation_policy_sha256="3" * 64,
                validator_version="test-v1",
                validation_result_sha256="4" * 64,
            )
        valid = self._validated_freeze(self._target(), (), {"review": "valid"})
        self.assertEqual("bundle", valid.target_ref.kind)

    def test_survivor_freeze_outcome_rejects_each_invalid_identity(self):
        from ub_execute.context_bundle.authority import PlanningFreezeOutcome

        cases = ((" ", "a" * 64), ("operation-1", "bad"))
        for operation_id, request_sha256 in cases:
            with self.subTest(operation_id=operation_id, request_sha256=request_sha256):
                with self.assertRaisesRegex(
                    AuthorityError,
                    "A freeze lease outcome must bind the exact operation and result\\."
                ):
                    PlanningFreezeOutcome("aborted", operation_id, request_sha256, None)
        self.assertEqual("operation-1", PlanningFreezeOutcome(
            "aborted", "operation-1", "a" * 64, None,
        ).operation_id)

    def test_survivor_prepare_requires_both_host_approval_calls(self):
        for missing in ("approve_planning_freeze", "verify_planning_freeze_approval"):
            target = self._target()
            validated = self._validated_freeze(target, (), {"bundle_sha256": "e" * 64})
            provider = HostVerifier()
            setattr(provider, missing, None)
            authority = AuthorityVerifier(provider, self.store)
            with self.subTest(missing=missing), self.assertRaisesRegex(
                AuthorityError,
                "The configured host has no authorized planning-freeze approval channel\\."
            ):
                authority.prepare_planning_freeze(validated, target, operation_id="missing-" + missing)
            self.assertEqual([], self.store.events(target.workflow_stream))
            self.assertIsNone(self.store.authority_grant("missing-" + missing))
        target = self._target()
        validated = self._validated_freeze(target, (), {"bundle_sha256": "e" * 64})
        self.assertIsNotNone(self.authority.prepare_planning_freeze(
            validated, target, operation_id="approval-channel-positive",
        ))

    def test_survivor_freeze_rejects_wrong_approval_content_digest_before_recheck(self):
        from ub_execute.context_bundle.authority import authority_operation_sha256

        class CountApprovalVerification(HostVerifier):
            def __init__(inner):
                super().__init__()
                inner.approval_verifications = 0

            def verify_planning_freeze_approval(inner, prepared):
                inner.approval_verifications += 1
                return super().verify_planning_freeze_approval(prepared)

        target = self._target()
        original_content = {"bundle_sha256": "e" * 64, "review": "same X"}
        validated = self._validated_freeze(target, (), original_content)
        provider = CountApprovalVerification()
        authority = AuthorityVerifier(provider, self.store)
        operation_id = "wrong-approval-content-digest"
        prepared = authority.prepare_planning_freeze(
            validated, target, operation_id=operation_id,
        )
        payload = {**original_content, "approval_content_sha256": "0" * 64}
        receipt = self._receipt(target, "receipt-" + operation_id)
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload, (),
        )

        with self.assertRaises(AuthorityError):
            authority.commit_transition(
                receipt, target, idempotency_key=operation_id,
                event_type="planning_frozen", payload=payload,
                validated_freeze=validated, prepared_approval=prepared,
            )

        self.assertEqual(1, provider.approval_verifications)
        self.assertEqual([], provider.freeze_leases)
        self.assertIsNone(self.store.authority_grant(operation_id))
        self.assertEqual([], self.store.events(target.workflow_stream))

    def test_survivor_freeze_rechecks_provider_approval_before_any_lease(self):
        from ub_execute.context_bundle.authority import authority_operation_sha256

        class CountApprovalVerification(HostVerifier):
            def __init__(inner):
                super().__init__()
                inner.approval_verifications = 0

            def verify_planning_freeze_approval(inner, prepared):
                inner.approval_verifications += 1
                return super().verify_planning_freeze_approval(prepared)

        target = self._target()
        base_payload = {"bundle_sha256": "e" * 64}
        validated = self._validated_freeze(target, (), base_payload)
        provider = CountApprovalVerification()
        authority = AuthorityVerifier(provider, self.store)
        operation_id = "provider-approval-revoked-before-lease"
        prepared = authority.prepare_planning_freeze(
            validated, target, operation_id=operation_id,
        )
        payload = {
            **base_payload,
            "approval_content_sha256": prepared.approval_content_record.content_sha256,
        }
        receipt = self._receipt(target, "receipt-" + operation_id)
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload, (),
        )
        provider.mode = "bad_freeze_approval"

        with self.assertRaises(AuthorityError):
            authority.commit_transition(
                receipt, target, idempotency_key=operation_id,
                event_type="planning_frozen", payload=payload,
                validated_freeze=validated, prepared_approval=prepared,
            )

        self.assertEqual(2, provider.approval_verifications)
        self.assertEqual([], provider.freeze_leases)
        self.assertIsNone(self.store.authority_grant(operation_id))
        self.assertEqual([], self.store.events(target.workflow_stream))

    def test_survivor_source_receipt_identity_checks_each_field(self):
        from ub_execute.context_bundle.authority import VerifiedPrincipal, authority_operation_sha256

        for index, field in enumerate(("principal_id", "issuer")):
            label = "identity-" + str(index)
            (_source, _review, _raw, source_target, _dependency, target, validated,
             _prepared, _payload, _receipt, operation_id) = self._source_freeze_case(label)
            source_receipt_id = "receipt-" + label

            class WrongSourceIdentity(type(self.host)):
                def verify_receipt(inner, receipt):
                    if receipt.get("receipt_id") == source_receipt_id:
                        values = {"principal_id": "host:user-42", "issuer": "test-host"}
                        values[field] = "wrong-" + field
                        return VerifiedPrincipal(**values)
                    return super(WrongSourceIdentity, inner).verify_receipt(receipt)

            provider = WrongSourceIdentity()
            authority = AuthorityVerifier(provider, self.store)
            prepared = authority.prepare_planning_freeze(validated, target, operation_id=operation_id)
            payload = {"bundle_sha256": "e" * 64,
                       "approval_content_sha256": prepared.approval_content_record.content_sha256}
            receipt = self._receipt(target, "receipt-final-" + label)
            receipt["operation_sha256"] = authority_operation_sha256(
                target, "planning_frozen", payload, (),
            )
            with self.subTest(field=field), self.assertRaises(AuthorityError):
                authority.commit_transition(
                    receipt, target, idempotency_key=operation_id,
                    event_type="planning_frozen", payload=payload,
                    validated_freeze=validated, prepared_approval=prepared,
                )
            self.assertIsNone(self.store.authority_grant(operation_id))
            self.assertEqual([], self.store.events(target.workflow_stream))
            self.assertEqual("source_approval", source_target.action)

    def test_survivor_committed_reconciliation_is_a_new_write_result(self):
        from ub_execute.context_bundle.authority import authority_operation_sha256

        class CommitThenSignalStore(BundleStore):
            def resolve_authority_transition(inner, **kwargs):
                result = super(CommitThenSignalStore, inner).resolve_authority_transition(**kwargs)
                raise RuntimeError("local caller lost the committed result")

        path = Path(self._temporary.name) / "commit-then-signal.sqlite"
        self.store = CommitThenSignalStore(path)
        self.authority = AuthorityVerifier(self.host, self.store)
        target = self._target()
        key = "commit-then-signal"
        base_payload = {"bundle_sha256": "e" * 64}
        validated = self._validated_freeze(target, (), base_payload)
        prepared = self.authority.prepare_planning_freeze(validated, target, operation_id=key)
        payload = {**base_payload,
                   "approval_content_sha256": prepared.approval_content_record.content_sha256}
        receipt = self._receipt(target, "receipt-" + key)
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload, (),
        )
        result = self.authority.commit_transition(
            receipt, target, idempotency_key=key, event_type="planning_frozen",
            payload=payload, validated_freeze=validated, prepared_approval=prepared,
        )
        self.assertFalse(result.replayed)
        self.assertEqual("write", result.grant.permission)
        self.assertEqual(1, len(self.store.events(target.workflow_stream)))
        self.assertEqual(result.event.event_sha256, self.store.events(target.workflow_stream)[0]["event_sha256"])

    def _survivor_interrupted_freeze(self, label):
        from ub_execute.context_bundle.authority import authority_operation_sha256

        path = Path(self._temporary.name) / ("interrupted-" + label + ".sqlite")
        self.store = BundleStore(path)
        self.host = HostVerifier()
        self.authority = AuthorityVerifier(self.host, self.store)
        target = self._target()
        operation_id = "interrupted-" + label
        base_payload = {"bundle_sha256": "e" * 64}
        validated = self._validated_freeze(target, (), base_payload)
        prepared = self.authority.prepare_planning_freeze(validated, target, operation_id=operation_id)
        payload = {**base_payload,
                   "approval_content_sha256": prepared.approval_content_record.content_sha256}
        receipt = self._receipt(target, "receipt-" + operation_id)
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload, (),
        )
        self.host.mode = "fail_release"
        with self.assertRaises(AuthorityError):
            self.authority.commit_transition(
                receipt, target, idempotency_key=operation_id, event_type="planning_frozen",
                payload=payload, validated_freeze=validated, prepared_approval=prepared,
            )
        self.host.mode = None
        return target, operation_id, validated, prepared, payload, receipt

    def test_survivor_recovery_requires_both_provider_methods(self):
        for method in ("recover_planning_freeze_lease", "verify_recovered_planning_freeze_lease"):
            target, key, validated, _prepared, payload, receipt = self._survivor_interrupted_freeze(method)
            setattr(self.host, method, None)
            with self.subTest(method=method), self.assertRaisesRegex(
                AuthorityError,
                "The configured host cannot recover its durable planning-freeze lease\\."
            ):
                self.authority.recover_planning_freeze(
                    receipt, target, idempotency_key=key, event_type="planning_frozen",
                    payload=payload, validated_freeze=validated,
                )
            self.assertEqual([], self.host.freeze_releases)
            self.assertEqual(1, len(self.store.events(target.workflow_stream)))

    def test_survivor_recovery_requires_typed_attested_exact_result(self):
        from dataclasses import replace as dc_replace

        for kind in ("untyped", "not_true", "wrong_operation", "wrong_request"):
            target, key, validated, _prepared, payload, receipt = self._survivor_interrupted_freeze(kind)
            original_recover = self.host.recover_planning_freeze_lease
            original_verify = self.host.verify_recovered_planning_freeze_lease
            if kind == "untyped":
                self.host.recover_planning_freeze_lease = lambda *_args: object()
                self.host.verify_recovered_planning_freeze_lease = lambda _value: True
            elif kind == "not_true":
                self.host.verify_recovered_planning_freeze_lease = lambda _value: 1
            else:
                def changed_recovery(operation_id, request_sha256, *, _kind=kind):
                    result = original_recover(operation_id, request_sha256)
                    if _kind == "wrong_operation":
                        return dc_replace(result, operation_id="another-operation")
                    return dc_replace(result, request_sha256="0" * 64)
                self.host.recover_planning_freeze_lease = changed_recovery
                self.host.verify_recovered_planning_freeze_lease = lambda _value: True
            with self.subTest(kind=kind), self.assertRaisesRegex(
                AuthorityError,
                "Provider recovery does not authenticate the exact operation key and request\\."
            ):
                self.authority.recover_planning_freeze(
                    receipt, target, idempotency_key=key, event_type="planning_frozen",
                    payload=payload, validated_freeze=validated,
                )
            self.assertEqual([], self.host.freeze_releases)
            self.assertEqual(1, len(self.store.events(target.workflow_stream)))

    def test_survivor_recovery_actor_checks_principal_and_issuer_separately(self):
        from ub_execute.context_bundle.authority import VerifiedPrincipal

        for index, field in enumerate(("principal_id", "issuer")):
            target, key, validated, _prepared, payload, receipt = self._survivor_interrupted_freeze(
                "actor-" + str(index),
            )
            original_verify_receipt = self.host.verify_receipt

            def wrong_final_actor(value, *, _field=field):
                if value.get("receipt_id") == receipt["receipt_id"]:
                    identity = {"principal_id": "host:user-42", "issuer": "test-host"}
                    identity[_field] = "wrong-" + _field
                    return VerifiedPrincipal(**identity)
                return original_verify_receipt(value)

            self.host.verify_receipt = wrong_final_actor
            with self.subTest(field=field), self.assertRaisesRegex(
                AuthorityError,
                "The recovered lease actor differs from the authenticated final receipt\\."
            ):
                self.authority.recover_planning_freeze(
                    receipt, target, idempotency_key=key, event_type="planning_frozen",
                    payload=payload, validated_freeze=validated,
                )
            self.assertEqual([], self.host.freeze_releases)
            self.assertEqual(1, len(self.store.events(target.workflow_stream)))

    def test_survivor_recovered_commit_returns_read_replay_grant(self):
        target, key, validated, _prepared, payload, receipt = self._survivor_interrupted_freeze(
            "read-replay",
        )
        result = self.authority.recover_planning_freeze(
            receipt, target, idempotency_key=key, event_type="planning_frozen",
            payload=payload, validated_freeze=validated,
        )
        self.assertEqual("committed", result["status"])
        self.assertEqual("read", result["grant"].permission)
        self.assertTrue(result["grant"].replayed)
        self.assertEqual(1, len(self.store.events(target.workflow_stream)))

    def test_survivor_freeze_rejects_unsealed_typed_input(self):
        from dataclasses import fields
        from ub_execute.context_bundle.authority import authority_operation_sha256

        target = self._target()
        key = "unsealed-freeze"
        base_payload = {"bundle_sha256": "e" * 64}
        valid = self._validated_freeze(target, (), base_payload)
        prepared = self.authority.prepare_planning_freeze(valid, target, operation_id=key)
        unsealed = object.__new__(type(valid))
        for field in fields(valid):
            if field.name != "_seal":
                object.__setattr__(unsealed, field.name, getattr(valid, field.name))
        payload = {**base_payload,
                   "approval_content_sha256": prepared.approval_content_record.content_sha256}
        receipt = self._receipt(target, "receipt-" + key)
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload, (),
        )
        with self.assertRaisesRegex(
            AuthorityError, "A new planning freeze needs sealed P1 bundle-validation evidence\\."
        ):
            self.authority.prepare_planning_freeze(unsealed, target, operation_id=key)
        self.assertIsNone(self.store.authority_grant(key))
        self.assertEqual([], self.store.events(target.workflow_stream))
        self.assertEqual(1, len(self.host.freeze_approvals))
        self.assertEqual([], self.host.freeze_leases)

    def test_survivor_freeze_binds_seal_to_exact_target_and_policy(self):
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.identity import RecordRef, classification_target_sha256_for

        target = self._target()
        payload = {"bundle_sha256": "e" * 64}
        variants = []
        other_ref = RecordRef("B-OTHER", 1, "bundle", 1, "9" * 64)
        other_target_ref = dc_replace(
            target, target_record_ref=other_ref,
            classification_target_sha256=classification_target_sha256_for(
                other_ref, target.source_record_refs, target.graph_binding_sha256,
                target.policy_sha256, target.prior_manifest_sha256,
                target.classification_context,
            ),
        )
        variants.append(("target_ref", other_target_ref))
        other_policy = "8" * 64
        other_policy_target = dc_replace(
            target, policy_sha256=other_policy,
            classification_target_sha256=classification_target_sha256_for(
                target.target_record_ref, target.source_record_refs,
                target.graph_binding_sha256, other_policy,
                target.prior_manifest_sha256, target.classification_context,
            ),
        )
        variants.append(("policy_sha256", other_policy_target))
        for name, producer_target in variants:
            validated = self._validated_freeze(producer_target, (), payload)
            with self.subTest(field=name), self.assertRaisesRegex(
                AuthorityError, "Sealed freeze validation does not match the exact target and policy\\."
            ):
                self.authority.prepare_planning_freeze(
                    validated, target, operation_id="seal-binding-" + name,
                )
            self.assertEqual([], self.store.events(target.workflow_stream))
        valid = self._validated_freeze(target, (), payload)
        self.assertIsNotNone(self.authority.prepare_planning_freeze(
            valid, target, operation_id="seal-binding-positive",
        ))

    def test_survivor_prepared_record_type_guard_rejects_structural_fake(self):
        from dataclasses import replace as dc_replace
        from types import SimpleNamespace

        class FakeRecordProvider(HostVerifier):
            def approve_planning_freeze(inner, request):
                prepared = super(FakeRecordProvider, inner).approve_planning_freeze(request)
                record = prepared.approval_content_record
                fake = SimpleNamespace(
                    id=record.id, revision=record.revision, kind=record.kind,
                    schema_version=record.schema_version, body=record.body,
                    content_sha256=record.content_sha256,
                )
                return dc_replace(prepared, approval_content_record=fake)

        target = self._target()
        validated = self._validated_freeze(target, (), {"bundle_sha256": "e" * 64})
        provider = FakeRecordProvider()
        authority = AuthorityVerifier(provider, self.store)
        with self.assertRaisesRegex(
            AuthorityError,
            "Prepared approval does not bind the exact closed request and authenticated actor\\."
        ):
            authority.prepare_planning_freeze(validated, target, operation_id="fake-approval-record")
        self.assertEqual([], self.store.events(target.workflow_stream))

    def test_survivor_prepared_actor_and_proof_guards_use_single_bad_fields(self):
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.authority import PreparedPlanningFreezeApproval
        from ub_execute.context_bundle.identity import CanonicalRecord

        for field in ("authenticated_actor_id", "authenticated_issuer"):
            class BlankActorProvider(HostVerifier):
                def approve_planning_freeze(inner, request):
                    actor = " " if field == "authenticated_actor_id" else "host:user-42"
                    issuer = " " if field == "authenticated_issuer" else "test-host"
                    record = CanonicalRecord(
                        "freeze-approval-content:" + request.operation_id, 1,
                        "freeze_approval_content", 1,
                        {"approval_request": request.to_mapping(),
                         "authenticated_actor_id": actor, "authenticated_issuer": issuer},
                    )
                    return PreparedPlanningFreezeApproval(
                        request.request_sha256, record, actor, issuer,
                        {"test_signature": "approval-valid"},
                    )

            target = self._target()
            validated = self._validated_freeze(target, (), {"bundle_sha256": "e" * 64})
            authority = AuthorityVerifier(BlankActorProvider(), self.store)
            with self.subTest(field=field), self.assertRaisesRegex(
                AuthorityError,
                "Prepared approval does not bind the exact closed request and authenticated actor\\."
            ):
                authority.prepare_planning_freeze(validated, target, operation_id="blank-" + field)

        for proof in ({}, [1]):
            class BadProofProvider(HostVerifier):
                def approve_planning_freeze(inner, request):
                    prepared = super(BadProofProvider, inner).approve_planning_freeze(request)
                    return dc_replace(prepared, signed_approval_proof=proof)

                def verify_planning_freeze_approval(inner, prepared):
                    return True

            target = self._target()
            validated = self._validated_freeze(target, (), {"bundle_sha256": "e" * 64})
            authority = AuthorityVerifier(BadProofProvider(), self.store)
            with self.subTest(proof_type=type(proof).__name__), self.assertRaisesRegex(
                AuthorityError,
                "Prepared approval does not bind the exact closed request and authenticated actor\\."
            ):
                authority.prepare_planning_freeze(
                    validated, target, operation_id="bad-proof-" + type(proof).__name__,
                )

    def test_survivor_freeze_lease_expiry_is_closed_at_equality(self):
        from dataclasses import replace as dc_replace
        from unittest.mock import patch
        from ub_execute.context_bundle.authority import authority_operation_sha256

        epoch = 5000.0
        class EqualExpiryProvider(HostVerifier):
            def __init__(inner):
                super().__init__()
                inner.checked_leases = []

            def admit_planning_freeze(inner, prepared, final_receipt, operation, dependencies):
                lease = super(EqualExpiryProvider, inner).admit_planning_freeze(
                    prepared, final_receipt, operation, dependencies,
                )
                return dc_replace(lease, expires_at=epoch)

            def check_planning_freeze_lease(inner, lease):
                inner.checked_leases.append(lease.lease_id)
                return super(EqualExpiryProvider, inner).check_planning_freeze_lease(lease)

        provider = EqualExpiryProvider()
        target = self._target()
        key = "lease-expiry-equality"
        payload_before = {"bundle_sha256": "e" * 64}
        validated = self._validated_freeze(target, (), payload_before)
        authority = AuthorityVerifier(provider, self.store)
        prepared = authority.prepare_planning_freeze(validated, target, operation_id=key)
        payload = {**payload_before,
                   "approval_content_sha256": prepared.approval_content_record.content_sha256}
        receipt = self._receipt(target, "receipt-" + key)
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_frozen", payload, (),
        )
        with patch("ub_execute.context_bundle.authority.time.time", return_value=epoch):
            with self.assertRaises(AuthorityError):
                authority.commit_transition(
                    receipt, target, idempotency_key=key, event_type="planning_frozen",
                    payload=payload, validated_freeze=validated, prepared_approval=prepared,
                )
        self.assertEqual([], provider.checked_leases)
        self.assertIsNone(self.store.authority_grant(key))
        self.assertEqual([], self.store.events(target.workflow_stream))

    def test_survivor_source_approval_requires_exact_public_event_type(self):
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.authority import authority_operation_sha256

        source, _review, raw_ref, _context, original_target, _old_receipt, payload = (
            self._source_approval_case("event-type-gate")
        )
        target = dc_replace(original_target, workflow_stream="workflow:source-event-type-gate")
        key = "source-event-type-gate"
        invalid_receipt = self._receipt(target, "receipt-" + key)
        invalid_receipt["operation_sha256"] = authority_operation_sha256(
            target, "reviewed", payload, (),
        )
        with self.assertRaisesRegex(
            AuthorityError,
            "Source approvals must publish the exact source, raw artifact, scope, policy, and review proof\\.",
        ):
            self.authority.commit_transition(
                invalid_receipt, target, idempotency_key=key,
                event_type="reviewed", payload=payload,
            )
        self.assertIsNone(self.store.authority_grant(key))
        self.assertEqual([], self.store.events(target.workflow_stream))

        valid_target = dc_replace(
            target, workflow_stream="workflow:source-event-type-positive",
        )
        valid_key = "source-event-type-positive"
        valid_receipt = self._receipt(valid_target, "receipt-" + valid_key)
        valid_receipt["operation_sha256"] = authority_operation_sha256(
            valid_target, "source_approved", payload, (),
        )
        result = self.authority.commit_transition(
            valid_receipt, valid_target, idempotency_key=valid_key,
            event_type="source_approved", payload=payload,
        )
        self.assertEqual("source_approved", result.event.event_type)
        index = self.authority.load_verified_authority_index(policy_sha256=valid_target.policy_sha256)
        self.assertIn(
            valid_target.workflow_stream,
            {proof.workflow_stream for proof in index.matching_source_approval(source.reference(), raw_ref.digest)},
        )

    def test_survivor_source_proof_missing_event_is_an_absent_proof(self):
        import shutil
        label = "missing-event-pointer"
        source, _review, raw_ref, _context, target, _receipt, _payload = self._source_approval_case(label)
        key = "grant-" + label
        path = Path(self._temporary.name) / "source-missing-event-pointer.sqlite"
        shutil.copy2(self.store.path, path)
        db = sqlite3.connect(path)
        try:
            db.execute(
                "UPDATE bundle_authority_transitions SET event_sha256=? WHERE idempotency_key=?",
                ("0" * 64, key),
            )
            db.commit()
        finally:
            db.close()
        class CountingProvider(HostVerifier):
            def __init__(inner):
                super().__init__()
                inner.historical_reads = []

            def admit_historical_read(inner, expected, *, operation_id, historical_result):
                inner.historical_reads.append((operation_id, historical_result))
                return super().admit_historical_read(
                    expected, operation_id=operation_id, historical_result=historical_result,
                )

        class CountingStore(BundleStore):
            def __init__(inner, db_path):
                super().__init__(db_path)
                inner.raw_reference_reads = []

            def read_artifact_reference(inner, reference):
                inner.raw_reference_reads.append(reference)
                return super().read_artifact_reference(reference)

        counting_provider = CountingProvider()
        counting_store = CountingStore(path)
        index = AuthorityVerifier(counting_provider, counting_store).load_verified_authority_index(
            policy_sha256=target.policy_sha256,
        )
        self.assertEqual((), index.matching_source_approval(source.reference(), raw_ref.digest))
        self.assertEqual([], counting_provider.historical_reads)
        self.assertEqual([], counting_store.raw_reference_reads)

        operation_path = Path(self._temporary.name) / "source-bad-operation-digest.sqlite"
        shutil.copy2(self.store.path, operation_path)
        db = sqlite3.connect(operation_path)
        try:
            db.execute("DROP TRIGGER IF EXISTS bundle_authority_transitions_no_update")
            row = db.execute(
                "SELECT receipt_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                (key,),
            ).fetchone()
            receipt = json.loads(row[0])
            receipt["operation_sha256"] = "0" * 64
            db.execute(
                "UPDATE bundle_authority_transitions SET receipt_json=? WHERE idempotency_key=?",
                (json.dumps(receipt, sort_keys=True, separators=(",", ":")), key),
            )
            db.commit()
        finally:
            db.close()
        operation_index = AuthorityVerifier(self.host, BundleStore(operation_path)).load_verified_authority_index(
            policy_sha256=target.policy_sha256,
        )
        self.assertEqual((), operation_index.matching_source_approval(source.reference(), raw_ref.digest))

    def test_survivor_classification_event_type_and_payload_type_are_distinct(self):
        import shutil
        from ub_execute.context_bundle.identity import context_identity_sha256

        for index_number, change in enumerate(("wrong_event_type", "non_mapping_payload")):
            label = "classification-shape-" + str(index_number)
            target, _receipt, _payload, _source, _record = self._classification_case(context=label)
            key = "classification-" + label
            source_path = self.store.path
            path = Path(self._temporary.name) / (label + ".sqlite")
            shutil.copy2(source_path, path)
            db = sqlite3.connect(path)
            try:
                row = db.execute(
                    "SELECT event_type,payload,parent_sha256 FROM bundle_events WHERE stream=? AND revision=1",
                    (target.workflow_stream,),
                ).fetchone()
                event_type, payload_json, parent_sha = row
                payload = json.loads(payload_json)
                if change == "wrong_event_type":
                    event_type = "reviewed"
                else:
                    payload = ["malformed", "payload"]
                event_sha = context_identity_sha256("event", {
                    "revision": 1, "event_type": event_type, "stream": target.workflow_stream,
                    "payload": payload, "parent_sha256": parent_sha,
                })
                for table in ("bundle_events", "bundle_heads", "bundle_authority_transitions"):
                    db.execute(f"DROP TRIGGER IF EXISTS {table}_no_update")
                db.execute(
                    "UPDATE bundle_events SET event_type=?,payload=?,event_sha256=? WHERE stream=? AND revision=1",
                    (event_type, json.dumps(payload, sort_keys=True, separators=(",", ":")),
                     event_sha, target.workflow_stream),
                )
                db.execute("UPDATE bundle_heads SET digest=? WHERE stream=?",
                           (event_sha, target.workflow_stream))
                db.execute("UPDATE bundle_authority_transitions SET event_sha256=? WHERE idempotency_key=?",
                           (event_sha, key))
                db.commit()
            finally:
                db.close()
            index = AuthorityVerifier(self.host, BundleStore(path)).load_verified_authority_index(
                policy_sha256=target.policy_sha256,
            )
            with self.subTest(change=change):
                self.assertFalse(
                    any(proof.workflow_stream == target.workflow_stream for proof in index.proofs.values()),
                    change,
                )

    def test_survivor_source_event_payload_type_is_checked_before_field_reads(self):
        import shutil
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.identity import canonical_json, context_identity_sha256, sha256_bytes

        label = "source-non-mapping-event"
        source, _review, raw_ref, _context, target, _receipt, _payload = self._source_approval_case(label)
        key = "grant-" + label
        path = Path(self._temporary.name) / (label + ".sqlite")
        shutil.copy2(self.store.path, path)
        malformed_payload = ["malformed", "source approval"]
        event = self.store.events(target.workflow_stream)[0]
        event_sha = context_identity_sha256("event", {
            "revision": event["revision"], "event_type": event["event_type"],
            "stream": event["stream"], "payload": malformed_payload,
            "parent_sha256": event["parent_sha256"],
        })
        operation_sha = context_identity_sha256("authority_operation", {
            "target": target.to_claim(), "event_type": event["event_type"],
            "payload": malformed_payload, "state_writes": [],
        })
        request_sha = context_identity_sha256("authority_transition_request", {
            "receipt_id": "receipt-" + label, "principal_id": "host:user-42",
            "issuer": "test-host", "delegation_id": target.delegation_id,
            "delegation_version": target.delegation_version, "target": target.to_claim(),
            "event_type": event["event_type"], "payload": malformed_payload,
            "state_writes": [],
        })
        db = sqlite3.connect(path)
        try:
            for table in ("bundle_events", "bundle_heads", "bundle_authority_transitions",
                          "bundle_authority_grants"):
                db.execute(f"DROP TRIGGER IF EXISTS {table}_no_update")
            db.execute(
                "UPDATE bundle_events SET payload=?,event_sha256=? WHERE stream=? AND revision=1",
                (json.dumps(malformed_payload, separators=(",", ":")), event_sha, target.workflow_stream),
            )
            db.execute("UPDATE bundle_heads SET digest=? WHERE stream=?", (event_sha, target.workflow_stream))
            row = db.execute(
                "SELECT target_json,receipt_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                (key,),
            ).fetchone()
            stored_target, receipt = json.loads(row[0]), json.loads(row[1])
            intent = stored_target["operation_intent"]
            intent["payload_sha256"] = sha256_bytes(canonical_json(malformed_payload))
            intent["operation_sha256"] = operation_sha
            receipt["operation_sha256"] = operation_sha
            db.execute(
                "UPDATE bundle_authority_transitions SET event_sha256=?,request_digest=?,target_json=?,receipt_json=? WHERE idempotency_key=?",
                (event_sha, request_sha,
                 json.dumps(stored_target, sort_keys=True, separators=(",", ":")),
                 json.dumps(receipt, sort_keys=True, separators=(",", ":")), key),
            )
            db.execute("UPDATE bundle_authority_grants SET request_digest=? WHERE idempotency_key=?",
                       (request_sha, key))
            db.commit()
        finally:
            db.close()
        index = AuthorityVerifier(self.host, BundleStore(path)).load_verified_authority_index(
            policy_sha256=target.policy_sha256,
        )
        self.assertEqual((), index.matching_source_approval(source.reference(), raw_ref.digest))


for _supplement_name in dir(_AuthoritySurvivorSupplement):
    if _supplement_name.startswith("test_"):
        setattr(
            AtomicAuthorityTransitionTests,
            _supplement_name,
            getattr(_AuthoritySurvivorSupplement, _supplement_name),
        )
setattr(
    AtomicAuthorityTransitionTests,
    "_survivor_interrupted_freeze",
    _AuthoritySurvivorSupplement._survivor_interrupted_freeze,
)


class _StorageSurvivorSupplement:
    """Public storage-boundary tests for the selected 6d6 survivor sites."""







    def test_storage_survivor_authority_reader_rejects_blank_write_labels(self):
        import sqlite3
        from ub_execute.context_bundle.errors import DigestMismatchError

        for field_index in (0, 1):
            with self.subTest(field_index=field_index):
                target = replace(
                    self._target("task_review"),
                    workflow_stream=f"workflow:blank-stored-write-{field_index}",
                )
                key = f"blank-stored-write-{field_index}"
                write = self._state_write(key, {"value": field_index})
                self._commit(
                    self._receipt(target, "receipt-" + key), target,
                    idempotency_key=key, event_type="reviewed", payload={"value": field_index},
                    state_writes=(write,),
                )
                path = Path(self._temporary.name) / f"{key}.sqlite"
                import shutil
                shutil.copy2(self.store.path, path)
                db = sqlite3.connect(path)
                try:
                    db.execute("DROP TRIGGER IF EXISTS bundle_authority_transitions_no_update")
                    row = db.execute(
                        "SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?", (key,),
                    ).fetchone()
                    stored = json.loads(row[0])
                    stored["operation_intent"]["state_writes"][0][field_index] = " "
                    db.execute(
                        "UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                        (json.dumps(stored, sort_keys=True, separators=(",", ":")), key),
                    )
                    db.commit()
                finally:
                    db.close()
                with self.assertRaisesRegex(
                    DigestMismatchError, "Persisted state-write intent is malformed\\."
                ):
                    BundleStore(path).authority_transitions()

    def test_storage_survivor_recovery_rejects_missing_or_bad_context_pointer(self):
        import sqlite3
        import shutil
        from ub_execute.context_bundle.errors import DigestMismatchError

        target = self._target("task_review")
        key = "recovered-pointer-boundary"
        write = self._state_write("pointer-key", {"value": "exact"})
        payload = {"saved": True}
        receipt = self._receipt(target, "receipt-" + key)
        self._commit(
            receipt, target, idempotency_key=key, event_type="reviewed", payload=payload,
            state_writes=(write,),
        )
        transition = next(item for item in self.store.authority_transitions()
                          if item["idempotency_key"] == key)
        original = self.store.path
        namespace, state_key, _value = write.to_tuple()
        for fault in ("missing", "digest"):
            path = Path(self._temporary.name) / f"{fault}-context-pointer.sqlite"
            shutil.copy2(original, path)
            db = sqlite3.connect(path)
            try:
                if fault == "missing":
                    db.execute(
                        "DELETE FROM bundle_context_state WHERE namespace=? AND state_key=?",
                        (namespace, state_key),
                    )
                else:
                    db.execute(
                        "UPDATE bundle_context_state SET value_sha256=? WHERE namespace=? AND state_key=?",
                        ("0" * 64, namespace, state_key),
                    )
                db.commit()
            finally:
                db.close()
            reopened = BundleStore(path)
            with self.subTest(fault=fault), self.assertRaisesRegex(
                DigestMismatchError, "A recovered context pointer is missing or has a bad digest\\."
            ):
                reopened.reconcile_authority_transition(
                    idempotency_key=key, stream=target.workflow_stream,
                    receipt_payload=transition["receipt"], target_payload=transition["target"],
                    event_type="reviewed", payload=payload, state_writes=(write.to_tuple(),),
                    operation_intent=transition["operation_intent"], absence_is_safe=False,
                )

    def test_storage_survivor_completed_legacy_retry_skips_absent_intent_safely(self):
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.identity import context_identity_sha256

        target = self._target("task_review")
        key = "legacy-intent-retry"
        payload = {"value": "legacy"}
        receipt = self._receipt(target, "receipt-" + key)
        receipt["operation_sha256"] = authority_operation_sha256(target, "reviewed", payload, ())
        request_digest = context_identity_sha256("authority_transition_request", {
            "receipt_id": receipt["receipt_id"], "principal_id": "host:user-42", "issuer": "test-host",
            "delegation_id": target.delegation_id, "delegation_version": target.delegation_version,
            "target": target.to_claim(), "event_type": "reviewed", "payload": payload, "state_writes": [],
        })
        def admission(permission, prior=None):
            return {
                "principal_id": "host:user-42", "issuer": "test-host", "request_digest": request_digest,
                "delegation_id": target.delegation_id, "delegation_version": target.delegation_version,
                "read_receipt_id": "current-read:" + key,
            }
        first = self.store.resolve_authority_transition(
            idempotency_key=key, receipt_id=receipt["receipt_id"], stream=target.workflow_stream,
            expected_revision=0, expected_head_sha256=None, event_type="reviewed", payload=payload,
            fresh_admission=admission, receipt_payload=receipt, target_payload=target.to_claim(),
        )
        retry = self.store.resolve_authority_transition(
            idempotency_key=key, receipt_id=receipt["receipt_id"], stream=target.workflow_stream,
            expected_revision=0, expected_head_sha256=None, event_type="reviewed", payload=payload,
            fresh_admission=admission, receipt_payload=receipt, target_payload=target.to_claim(),
        )
        self.assertTrue(retry["replayed"])
        self.assertEqual(first["event"]["event_sha256"], retry["event"]["event_sha256"])
        self.assertEqual(1, len(self.store.events(target.workflow_stream)))

    def test_storage_survivor_completed_retry_recomputes_corrupt_signed_intent(self):
        import sqlite3
        import shutil
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        target = self._target("task_review")
        key = "completed-intent-digest-recheck"
        write = self._state_write("retry-key", {"value": "signed"})
        payload = {"saved": True}
        receipt = self._receipt(target, "receipt-" + key)
        self._commit(
            receipt, target, idempotency_key=key, event_type="reviewed", payload=payload,
            state_writes=(write,),
        )
        path = Path(self._temporary.name) / "completed-intent-corrupt.sqlite"
        shutil.copy2(self.store.path, path)
        db = sqlite3.connect(path)
        try:
            db.execute("DROP TRIGGER IF EXISTS bundle_authority_transitions_no_update")
            row = db.execute(
                "SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?", (key,),
            ).fetchone()
            stored = json.loads(row[0])
            stored["operation_intent"]["operation_sha256"] = "0" * 64
            db.execute(
                "UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                (json.dumps(stored, sort_keys=True, separators=(",", ":")), key),
            )
            db.commit()
        finally:
            db.close()
        with self.assertRaisesRegex(
            ConcurrentWriteError, "The completed transition intent does not match its signed event\\."
        ):
            BundleStore(path).resolve_authority_transition(
                idempotency_key=key, receipt_id=receipt["receipt_id"], stream=target.workflow_stream,
                expected_revision=0, expected_head_sha256=None, event_type="reviewed", payload=payload,
                fresh_admission=lambda permission, prior=None: {
                    "principal_id": "host:user-42", "issuer": "test-host",
                    "request_digest": self.store.authority_transitions()[0]["request_digest"],
                    "delegation_id": target.delegation_id, "delegation_version": target.delegation_version,
                    "read_receipt_id": "current-read:" + key,
                },
                receipt_payload=receipt, target_payload=target.to_claim(),
                state_writes=(write.to_tuple(),), operation_intent=None,
            )


    def test_storage_survivor_freeze_dependencies_reject_duplicate_public_input(self):
        import sqlite3
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        _source, _review, _raw, _source_target, dependency, *_rest = self._source_freeze_case(
            "duplicate-dependency-validation",
        )
        db = sqlite3.connect(self.store.path)
        try:
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaisesRegex(
                ConcurrentWriteError, "Freeze source dependencies must be unique and in canonical order\\."
            ):
                self.store.validate_freeze_dependencies(db, (dependency, dependency))
            db.rollback()
        finally:
            db.close()
        db = sqlite3.connect(self.store.path)
        try:
            db.execute("BEGIN IMMEDIATE")
            proofs = self.store.validate_freeze_dependencies(db, (dependency,))
            self.assertEqual(1, len(proofs))
            db.rollback()
        finally:
            db.close()

    def test_storage_survivor_freeze_dependency_requires_both_transition_and_grant(self):
        import sqlite3
        import shutil
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        _source, _review, _raw, _source_target, dependency, *_rest = self._source_freeze_case(
            "missing-transition-or-grant",
        )
        original = self.store.path
        for missing in ("transition", "grant"):
            path = Path(self._temporary.name) / f"missing-{missing}.sqlite"
            shutil.copy2(original, path)
            db = sqlite3.connect(path)
            try:
                if missing == "transition":
                    db.execute("DROP TRIGGER IF EXISTS bundle_authority_transitions_no_delete")
                    db.execute("DELETE FROM bundle_authority_transitions WHERE idempotency_key=?", (dependency.grant_id,))
                else:
                    db.execute("DROP TRIGGER IF EXISTS bundle_authority_grants_no_delete")
                    db.execute("DELETE FROM bundle_authority_grants WHERE idempotency_key=?", (dependency.grant_id,))
                db.commit()
            finally:
                db.close()
            reopened = BundleStore(path)
            with self.subTest(missing=missing):
                db = sqlite3.connect(path)
                try:
                    db.execute("BEGIN IMMEDIATE")
                    with self.assertRaisesRegex(
                        ConcurrentWriteError, "A required source approval transition or grant is missing\\."
                    ):
                        reopened.validate_freeze_dependencies(db, (dependency,))
                    db.rollback()
                finally:
                    db.close()

    def test_storage_survivor_source_grant_receipt_fields_are_each_bound(self):
        import sqlite3
        import shutil
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        _source, _review, _raw, _source_target, dependency, *_rest = self._source_freeze_case(
            "corrupt-source-receipt-fields",
        )
        original = self.store.path
        for field in ("receipt_id", "target"):
            path = Path(self._temporary.name) / f"corrupt-receipt-{field}.sqlite"
            shutil.copy2(original, path)
            db = sqlite3.connect(path)
            try:
                db.execute("DROP TRIGGER IF EXISTS bundle_authority_transitions_no_update")
                row = db.execute(
                    "SELECT receipt_json FROM bundle_authority_transitions WHERE idempotency_key=?",
                    (dependency.grant_id,),
                ).fetchone()
                receipt = json.loads(row[0])
                if field == "receipt_id":
                    receipt[field] = "other-receipt"
                else:
                    receipt[field] = {**receipt[field], "policy_sha256": "0" * 64}
                db.execute(
                    "UPDATE bundle_authority_transitions SET receipt_json=? WHERE idempotency_key=?",
                    (json.dumps(receipt, sort_keys=True, separators=(",", ":")), dependency.grant_id),
                )
                db.commit()
            finally:
                db.close()
            reopened = BundleStore(path)
            db = sqlite3.connect(path)
            try:
                db.execute("BEGIN IMMEDIATE")
                with self.subTest(field=field), self.assertRaisesRegex(
                    ConcurrentWriteError, "The stored source approval receipt does not bind its exact target\\."
                ):
                    reopened.validate_freeze_dependencies(db, (dependency,))
                db.rollback()
            finally:
                db.close()

    def test_storage_survivor_source_dependency_rejects_a_rehashed_stream_gap(self):
        import sqlite3
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.identity import context_identity_sha256

        _source, _review, _raw, _source_target, dependency, *_rest = self._source_freeze_case(
            "source-stream-gap",
        )
        self.store.append_event(dependency.event_stream, 1, "followup", {"ok": True})
        db = sqlite3.connect(self.store.path)
        try:
            db.execute("DROP TRIGGER IF EXISTS bundle_events_no_update")
            db.execute("DROP TRIGGER IF EXISTS bundle_heads_no_update")
            row = db.execute(
                "SELECT event_type,payload,idempotency_key,created_at,parent_sha256 "
                "FROM bundle_events WHERE stream=? AND revision=2", (dependency.event_stream,),
            ).fetchone()
            event_type, payload_text, idempotency_key, created_at, parent = row
            payload = json.loads(payload_text)
            digest = context_identity_sha256("event", {
                "revision": 3, "event_type": event_type, "stream": dependency.event_stream,
                "payload": payload, "parent_sha256": parent,
            })
            db.execute(
                "UPDATE bundle_events SET revision=3,event_sha256=? WHERE stream=? AND revision=2",
                (digest, dependency.event_stream),
            )
            db.execute(
                "UPDATE bundle_heads SET revision=3,digest=? WHERE stream=?",
                (digest, dependency.event_stream),
            )
            db.commit()
        finally:
            db.close()
        db = sqlite3.connect(self.store.path)
        try:
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaisesRegex(
                DigestMismatchError, "The source approval event lineage is invalid\\."
            ):
                self.store.validate_freeze_dependencies(db, (dependency,))
            db.rollback()
        finally:
            db.close()

    def test_storage_survivor_recovery_recomputes_operation_digest_independently(self):
        import sqlite3
        import shutil
        from ub_execute.context_bundle.errors import DigestMismatchError

        target = self._target("task_review")
        key = "recover-operation-digest"
        write = self._state_write("recover-operation", {"saved": True})
        payload = {"saved": True}
        receipt = self._receipt(target, "receipt-" + key)
        self._commit(
            receipt, target, idempotency_key=key, event_type="reviewed", payload=payload,
            state_writes=(write,),
        )
        transition = next(item for item in self.store.authority_transitions()
                          if item["idempotency_key"] == key)
        path = Path(self._temporary.name) / "recovery-operation-digest-corrupt.sqlite"
        shutil.copy2(self.store.path, path)
        db = sqlite3.connect(path)
        try:
            db.execute("DROP TRIGGER IF EXISTS bundle_authority_transitions_no_update")
            row = db.execute(
                "SELECT target_json FROM bundle_authority_transitions WHERE idempotency_key=?", (key,),
            ).fetchone()
            stored = json.loads(row[0])
            stored["operation_intent"]["operation_sha256"] = "0" * 64
            db.execute(
                "UPDATE bundle_authority_transitions SET target_json=? WHERE idempotency_key=?",
                (json.dumps(stored, sort_keys=True, separators=(",", ":")), key),
            )
            db.commit()
        finally:
            db.close()
        recovered_store = BundleStore(path)
        transition = next(item for item in recovered_store.authority_transitions()
                          if item["idempotency_key"] == key)
        with self.assertRaisesRegex(
            DigestMismatchError, "The stored signed operation digest does not recompute\\."
        ):
            recovered_store.reconcile_authority_transition(
                idempotency_key=key, stream=target.workflow_stream,
                receipt_payload=transition["receipt"], target_payload=transition["target"],
                event_type="reviewed", payload=payload, state_writes=(write.to_tuple(),),
                operation_intent=transition["operation_intent"], absence_is_safe=False,
            )


def _bind_storage_survivor_supplement(module):
    atomic_tests = (
        "test_storage_survivor_authority_reader_rejects_blank_write_labels",
        "test_storage_survivor_recovery_rejects_missing_or_bad_context_pointer",
        "test_storage_survivor_completed_legacy_retry_skips_absent_intent_safely",
        "test_storage_survivor_completed_retry_recomputes_corrupt_signed_intent",
        "test_storage_survivor_freeze_dependencies_reject_duplicate_public_input",
        "test_storage_survivor_freeze_dependency_requires_both_transition_and_grant",
        "test_storage_survivor_source_grant_receipt_fields_are_each_bound",
        "test_storage_survivor_source_dependency_rejects_a_rehashed_stream_gap",
        "test_storage_survivor_recovery_recomputes_operation_digest_independently",
    )
    for name in atomic_tests:
        setattr(module.AtomicAuthorityTransitionTests, name, getattr(_StorageSurvivorSupplement, name))


_bind_storage_survivor_supplement(__import__(__name__))
class ProfileArtifactBudgetTests(unittest.TestCase):
    """Exercise bounded artifact admission through the composed verifier."""

    def _authority(self, store, provider):
        from ub_execute.context_bundle.authority import AuthorityVerifier

        class HostProvider:
            def verify_receipt(self, receipt):
                raise AssertionError("Artifact access does not use receipt verification.")

            def admit_current(self, receipt, expected, *, permission, operation_id):
                raise AssertionError("Artifact access uses its dedicated budget admission.")

            def admit_historical_read(self, expected, *, operation_id, historical_result):
                raise AssertionError("Artifact access uses its dedicated budget admission.")

        for name in ("verify_receipt", "admit_current", "admit_historical_read"):
            setattr(provider, name, getattr(HostProvider(), name))
        return AuthorityVerifier(provider, store)

    def test_profile_artifact_budget_rejects_each_invalid_public_field(self):
        from dataclasses import replace
        from ub_execute.context_bundle.storage import ProfileArtifactBudgetV1

        budget = ProfileArtifactBudgetV1("budget-shape", "1" * 64, 0, "context_profile_v1")
        invalid = (
            {"budget_id": " "}, {"policy_sha256": "bad"},
            {"byte_ceiling": True}, {"byte_ceiling": -1},
            {"profile_scope": " "},
        )
        for changes in invalid:
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                replace(budget, **changes)

    def test_profile_artifact_access_request_checks_scope_and_operation_id(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.storage import ProfileArtifactAccessRequestV1

        request = ProfileArtifactAccessRequestV1(
            "read", ArtifactReference("a" * 64, "application/octet-stream", 0),
            "budget-request", "b" * 64, 0, "context_profile_v1", "profile_artifact", "read-1",
        )
        for changes in ({"scope": "other_scope"}, {"operation_id": " "}):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                ValidationError, "fixed scope and operation ID"
            ):
                replace(request, **changes)

    def test_blank_operation_id_fails_before_provider_admission_or_storage(self):
        from contextlib import contextmanager
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.identity import sha256_bytes
        from ub_execute.context_bundle.storage import ProfileArtifactBudgetV1

        class Provider:
            calls = 0

            @contextmanager
            def admit_profile_artifact_access(self, request):
                self.calls += 1
                yield object()

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "blank-operation.sqlite3")
            provider = Provider()
            authority = self._authority(store, provider)
            budget = ProfileArtifactBudgetV1("budget-blank-op", "c" * 64, 32, "context_profile_v1")
            content = b"must not be stored"
            with self.assertRaisesRegex(ValidationError, "fixed scope and operation ID"):
                authority.write_profile_artifact(
                    content, "application/octet-stream", budget, operation_id=" ",
                )
            self.assertEqual(0, provider.calls)
            with self.assertRaisesRegex(DigestMismatchError, "unavailable"):
                store.read_artifact(sha256_bytes(content))

    def test_bounded_write_and_read_require_matching_live_provider_lease(self):
        from contextlib import contextmanager
        from ub_execute.context_bundle.storage import ProfileArtifactAdmissionV1, ProfileArtifactBudgetV1

        class Provider:
            def __init__(self):
                self.requests = []
                self.request_mutator = lambda request: request
                self.expires_at = None
                self.lease_guarantee = "through_operation"

            @contextmanager
            def admit_profile_artifact_access(self, request):
                self.requests.append(request)
                yield ProfileArtifactAdmissionV1(
                    request=self.request_mutator(request),
                    lease_id="lease-1",
                    expires_at=self.expires_at if self.expires_at is not None else time.time() + 60,
                    lease_guarantee=self.lease_guarantee,
                )

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "profile.sqlite3")
            provider = Provider()
            authority = self._authority(store, provider)
            budget = ProfileArtifactBudgetV1("budget-1", "a" * 64, 32, "context_profile_v1")

            reference = authority.write_profile_artifact(
                b"approved bytes", "application/octet-stream", budget, operation_id="op-write-1",
            )
            self.assertEqual(b"approved bytes", authority.read_profile_artifact(
                reference, budget, operation_id="op-read-1",
            ))
            self.assertEqual(["write", "read"], [request.action for request in provider.requests])
            self.assertEqual(
                {"budget_id": "budget-1", "policy_sha256": "a" * 64,
                 "byte_ceiling": 32, "profile_scope": "context_profile_v1"},
                {key: getattr(provider.requests[0], key) for key in (
                    "budget_id", "policy_sha256", "byte_ceiling", "profile_scope",
                )},
            )
            self.assertEqual(reference, provider.requests[0].artifact_reference)
            self.assertEqual(reference, provider.requests[1].artifact_reference)
            self.assertEqual("profile_artifact", provider.requests[0].scope)
            self.assertEqual("context_profile_v1", provider.requests[0].profile_scope)

            retry = authority.write_profile_artifact(
                b"approved bytes", "application/octet-stream", budget, operation_id="op-write-1",
            )
            self.assertEqual(reference, retry)
            self.assertEqual("write", provider.requests[-1].action)

            exact = b"exact-budget-bytes"
            exact_budget = ProfileArtifactBudgetV1(
                "budget-exact", "9" * 64, len(exact), "context_profile_v1",
            )
            exact_reference = authority.write_profile_artifact(
                exact, "application/octet-stream", exact_budget, operation_id="op-write-exact",
            )
            self.assertEqual(len(exact), exact_reference.byte_length)
            self.assertEqual(exact, authority.read_profile_artifact(
                exact_reference, exact_budget, operation_id="op-read-exact",
            ))

    def test_carrier_alone_and_mismatched_or_stale_admission_fail_closed(self):
        from contextlib import contextmanager
        from ub_execute.context_bundle.authority import AuthorityError
        from dataclasses import replace
        from ub_execute.context_bundle.storage import ProfileArtifactAdmissionV1, ProfileArtifactBudgetV1

        class NoAdmissionProvider:
            pass

        class Provider:
            def __init__(self):
                self.request_mutator = lambda request: request
                self.expires_at = None
                self.lease_guarantee = "through_operation"

            @contextmanager
            def admit_profile_artifact_access(self, request):
                yield ProfileArtifactAdmissionV1(
                    request=self.request_mutator(request), lease_id="lease-2",
                    expires_at=self.expires_at if self.expires_at is not None else time.time() + 60,
                    lease_guarantee=self.lease_guarantee,
                )

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "profile.sqlite3")
            digest = store.put_artifact(b"saved bytes")
            reference = store.artifact_reference(digest)
            budget = ProfileArtifactBudgetV1("budget-2", "b" * 64, 32, "context_profile_v1")
            no_admission = self._authority(store, NoAdmissionProvider())
            with self.assertRaisesRegex(AuthorityError, "does not admit bounded"):
                no_admission.read_profile_artifact(reference, budget, operation_id="op-read-no-provider")

            provider = Provider()
            authority = self._authority(store, provider)
            cases = (
                ("budget", lambda request: replace(request, budget_id="different-budget")),
                ("policy", lambda request: replace(request, policy_sha256="d" * 64)),
                ("ceiling", lambda request: replace(request, byte_ceiling=31)),
                ("profile", lambda request: replace(request, profile_scope="other_profile")),
                ("scope", lambda request: replace(request, scope="other_scope")),
                ("action", lambda request: replace(request, action="write")),
                ("operation", lambda request: replace(request, operation_id="other-operation")),
                ("artifact", lambda request: replace(
                    request, artifact_reference=replace(request.artifact_reference, digest="d" * 64),
                )),
                ("expired", lambda request: request),
                ("not_held", lambda request: request),
            )
            for case, mutator in cases:
                provider.request_mutator = mutator
                provider.expires_at = 0 if case == "expired" else None
                provider.lease_guarantee = "at_admission_only" if case == "not_held" else "through_operation"
                with self.subTest(case=case), self.assertRaises(AuthorityError):
                    authority.read_profile_artifact(reference, budget, operation_id="op-read-mismatch")

    def test_bounded_read_rejects_oversized_stored_blob_without_returning_bytes(self):
        from contextlib import contextmanager
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.storage import ProfileArtifactAdmissionV1, ProfileArtifactBudgetV1

        class Provider:
            def __init__(self):
                self.calls = 0

            @contextmanager
            def admit_profile_artifact_access(self, request):
                self.calls += 1
                yield ProfileArtifactAdmissionV1(
                    request, "lease-large", time.time() + 60, "through_operation",
                )

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "profile.sqlite3")
            digest = store.put_artifact(b"oversized stored bytes")
            claimed_reference = ArtifactReference(digest, "application/octet-stream", 3)
            budget = ProfileArtifactBudgetV1("budget-large", "e" * 64, 3, "context_profile_v1")
            provider = Provider()
            authority = self._authority(store, provider)
            with self.assertRaisesRegex(ValidationError, "Stored profile artifact exceeds"):
                authority.read_profile_artifact(
                    claimed_reference, budget, operation_id="op-read-large-store",
                )
            self.assertEqual(1, provider.calls)

    def test_bounded_read_normalizes_same_length_text_storage_corruption(self):
        import sqlite3
        from contextlib import contextmanager
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.storage import ProfileArtifactAdmissionV1, ProfileArtifactBudgetV1

        class Provider:
            @contextmanager
            def admit_profile_artifact_access(self, request):
                yield ProfileArtifactAdmissionV1(
                    request, "lease-text-corruption", time.time() + 60, "through_operation",
                )

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "text-corruption.sqlite3")
            original = b"same-length-bytes"
            digest = store.put_artifact(original)
            reference = store.artifact_reference(digest)
            with sqlite3.connect(store.path) as db:
                db.execute("DROP TRIGGER bundle_artifacts_no_update")
                db.execute(
                    "UPDATE bundle_artifacts SET content=? WHERE digest=?",
                    ("x" * len(original), digest),
                )
            authority = self._authority(store, Provider())
            budget = ProfileArtifactBudgetV1(
                "budget-text-corruption", "d" * 64, len(original), "context_profile_v1",
            )
            with self.assertRaisesRegex(DigestMismatchError, "bounded profile read returned incomplete"):
                authority.read_profile_artifact(
                    reference, budget, operation_id="read-text-corruption",
                )

    def test_storage_contract_rejects_overbudget_write_before_commit_guard(self):
        """The storage backstop remains effective if the public early guard is bypassed."""
        import hashlib
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.storage import ProfileArtifactBudgetV1

        content = b"five!"
        reference = ArtifactReference(
            hashlib.sha256(content).hexdigest(), "application/octet-stream", len(content),
        )
        budget = ProfileArtifactBudgetV1("budget-storage", "f" * 64, 4, "context_profile_v1")
        commit_calls = []
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "profile.sqlite3")
            with self.assertRaisesRegex(ValidationError, "exceeds its admitted byte ceiling"):
                store._write_profile_artifact(
                    content, reference, budget, lambda: commit_calls.append("committed"),
                )
            self.assertEqual([], commit_calls)
            with self.assertRaisesRegex(DigestMismatchError, "unavailable"):
                store.read_artifact(reference.digest)

    def test_profile_artifact_lease_fails_closed_at_provider_lifecycle_boundaries(self):
        from contextlib import contextmanager
        from ub_execute.context_bundle.authority import AuthorityError
        from ub_execute.context_bundle.storage import ProfileArtifactAdmissionV1, ProfileArtifactBudgetV1

        class Provider:
            mode = "admission_error"

            def admit_profile_artifact_access(self, request):
                if self.mode == "admission_error":
                    raise RuntimeError("provider unavailable")
                if self.mode == "missing_context_manager":
                    return object()
                if self.mode == "missing_enter":
                    return type("ExitOnly", (), {"__exit__": lambda *_args: False})()
                if self.mode == "missing_exit":
                    return type("EnterOnly", (), {"__enter__": lambda *_args: None})()
                provider = self

                class Lease:
                    def __enter__(self):
                        if provider.mode == "enter_error":
                            raise RuntimeError("lease unavailable")
                        return ProfileArtifactAdmissionV1(
                            request, "lease-lifecycle", time.time() + 60, "through_operation",
                        )

                    def __exit__(self, *_exc_info):
                        if provider.mode == "exit_error":
                            raise RuntimeError("lease release failed")
                        return False

                return Lease()

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "profile.sqlite3")
            digest = store.put_artifact(b"bounded")
            reference = store.artifact_reference(digest)
            budget = ProfileArtifactBudgetV1("budget-lifecycle", "3" * 64, 32, "context_profile_v1")
            provider = Provider()
            authority = self._authority(store, provider)
            for mode in (
                "admission_error", "missing_context_manager", "missing_enter", "missing_exit",
                "enter_error", "exit_error",
            ):
                provider.mode = mode
                with self.subTest(mode=mode), self.assertRaises(AuthorityError):
                    authority.read_profile_artifact(reference, budget, operation_id=f"op-{mode}")

    def test_enter_only_lease_with_valid_admission_is_rejected_before_write(self):
        from ub_execute.context_bundle.authority import AuthorityError
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.identity import sha256_bytes
        from ub_execute.context_bundle.storage import ProfileArtifactAdmissionV1, ProfileArtifactBudgetV1

        class Provider:
            def __init__(self):
                self.enter_calls = 0

            def admit_profile_artifact_access(self, request):
                provider = self

                class EnterOnly:
                    def __enter__(self):
                        provider.enter_calls += 1
                        return ProfileArtifactAdmissionV1(
                            request, "lease-enter-only", time.time() + 60, "through_operation",
                        )

                return EnterOnly()

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "enter-only-write.sqlite3")
            provider = Provider()
            authority = self._authority(store, provider)
            budget = ProfileArtifactBudgetV1("budget-enter-only", "e" * 64, 32, "context_profile_v1")
            content = b"no write without a held lease"
            with self.assertRaisesRegex(AuthorityError, "did not hold an artifact lease"):
                authority.write_profile_artifact(
                    content, "application/octet-stream", budget, operation_id="enter-only-write",
                )
            self.assertEqual(0, provider.enter_calls)
            with self.assertRaisesRegex(DigestMismatchError, "unavailable"):
                store.read_artifact(sha256_bytes(content))

    def test_profile_artifact_admission_rejects_invalid_and_boundary_expiry(self):
        from contextlib import contextmanager
        from unittest.mock import patch
        from ub_execute.context_bundle.authority import AuthorityError
        from ub_execute.context_bundle.storage import ProfileArtifactAdmissionV1, ProfileArtifactBudgetV1

        class Provider:
            expires_at = 100

            @contextmanager
            def admit_profile_artifact_access(self, request):
                yield ProfileArtifactAdmissionV1(
                    request, "lease-expiry", self.expires_at, "through_operation",
                )

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "profile-expiry.sqlite3")
            digest = store.put_artifact(b"expires")
            reference = store.artifact_reference(digest)
            budget = ProfileArtifactBudgetV1("budget-expiry", "8" * 64, 32, "context_profile_v1")
            provider = Provider()
            authority = self._authority(store, provider)
            invalid_expiries = ((True, "invalid expiry"), (float("nan"), "invalid expiry"),
                                (100, "has expired"))
            with patch("ub_execute.context_bundle.authority.time.time", return_value=100):
                for expiry, message in invalid_expiries:
                    provider.expires_at = expiry
                    with self.subTest(expiry=expiry), self.assertRaisesRegex(AuthorityError, message):
                        authority.read_profile_artifact(
                            reference, budget, operation_id=f"op-expiry-{type(expiry).__name__}",
                        )

    def test_bounded_read_rejects_missing_mismatched_and_corrupt_artifact_rows(self):
        from contextlib import closing, contextmanager
        from dataclasses import replace
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.storage import ProfileArtifactAdmissionV1, ProfileArtifactBudgetV1

        class Provider:
            @contextmanager
            def admit_profile_artifact_access(self, request):
                yield ProfileArtifactAdmissionV1(request, "lease-read-errors", time.time() + 60, "through_operation")

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "profile.sqlite3")
            content = b"valid bytes"
            digest = store.put_artifact(content, "application/octet-stream")
            reference = store.artifact_reference(digest)
            budget = ProfileArtifactBudgetV1("budget-read-errors", "2" * 64, 64, "context_profile_v1")
            authority = self._authority(store, Provider())
            cases = (
                (replace(reference, digest="f" * 64), "missing"),
                (replace(reference, media_type="application/json"), "metadata"),
            )
            for invalid, label in cases:
                with self.subTest(case=label), self.assertRaises(DigestMismatchError):
                    authority.read_profile_artifact(invalid, budget, operation_id=f"op-{label}")
            with closing(sqlite3.connect(store.path)) as db:
                db.execute("DROP TRIGGER bundle_artifacts_no_update")
                db.execute("UPDATE bundle_artifacts SET content=? WHERE digest=?", (b"evil bytes!", digest))
                db.commit()
            with self.assertRaises(DigestMismatchError):
                authority.read_profile_artifact(reference, budget, operation_id="op-corrupt")

    def test_bounded_write_checks_ceiling_before_provider_admission(self):
        from contextlib import contextmanager
        from ub_execute.context_bundle.storage import ProfileArtifactBudgetV1

        class Provider:
            def __init__(self):
                self.calls = 0

            @contextmanager
            def admit_profile_artifact_access(self, request):
                self.calls += 1
                yield None

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "profile.sqlite3")
            provider = Provider()
            authority = self._authority(store, provider)
            budget = ProfileArtifactBudgetV1("budget-3", "c" * 64, 3, "context_profile_v1")
            with self.assertRaises(ValidationError):
                authority.write_profile_artifact(
                    b"too long", "application/octet-stream", budget, operation_id="op-write-large",
                )
            self.assertEqual(0, provider.calls)

    def test_bounded_write_rejects_corrupt_existing_bytes_and_rolls_back(self):
        from contextlib import contextmanager, closing
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.storage import ProfileArtifactAdmissionV1, ProfileArtifactBudgetV1

        class Provider:
            def __init__(self):
                self.calls = 0

            @contextmanager
            def admit_profile_artifact_access(self, request):
                self.calls += 1
                yield ProfileArtifactAdmissionV1(
                    request, "lease-corrupt", time.time() + 60, "through_operation",
                )

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "profile.sqlite3")
            expected = b"original artifact"
            digest = store.put_artifact(expected, "application/octet-stream")
            with closing(sqlite3.connect(store.path)) as db:
                db.execute("DROP TRIGGER bundle_artifacts_no_update")
                db.execute("UPDATE bundle_artifacts SET content=? WHERE digest=?", (b"corrupt artifact!", digest))
                db.commit()

            provider = Provider()
            authority = self._authority(store, provider)
            budget = ProfileArtifactBudgetV1("budget-corrupt", "f" * 64, 64, "context_profile_v1")
            with self.assertRaises(DigestMismatchError):
                authority.write_profile_artifact(
                    expected, "application/octet-stream", budget, operation_id="op-write-corrupt",
                )
            with closing(sqlite3.connect(store.path)) as db:
                content = db.execute(
                    "SELECT content FROM bundle_artifacts WHERE digest=?", (digest,),
                ).fetchone()[0]
            self.assertEqual(b"corrupt artifact!", content)
            with self.assertRaises(ValidationError):
                authority.write_profile_artifact(
                    bytearray(b"mutable"), "application/octet-stream", budget, operation_id="op-write-mutable",
                )
            self.assertEqual(1, provider.calls)

    def test_provider_cleanup_failure_keeps_the_original_cancellation(self):
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.storage import ProfileArtifactAccessRequestV1
        from ub_execute.context_bundle.authority import _profile_artifact_lease

        class Provider:
            def admit_profile_artifact_access(self, request):
                return self

            def __enter__(self):
                return object()

            def __exit__(self, *_exc_info):
                raise RuntimeError("bounded cleanup failure")

        request = ProfileArtifactAccessRequestV1(
            "read", ArtifactReference("a" * 64, "application/octet-stream", 0),
            "budget-cancel", "b" * 64, 0, "context_profile_v1", "profile_artifact", "op-cancel",
        )
        with self.assertRaises(KeyboardInterrupt) as raised:
            with _profile_artifact_lease(Provider(), request):
                raise KeyboardInterrupt("cancelled operation")
        self.assertIsInstance(raised.exception.__cause__, RuntimeError)
        self.assertIn("failed to release", raised.exception.__notes__[0])
