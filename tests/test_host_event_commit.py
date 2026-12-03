"""Tests for the host-owned context event commit core."""

import hashlib
import hmac
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from contextlib import closing, contextmanager
from unittest.mock import patch

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.authority import (
    AuthorityTarget, AuthorityVerifier, CurrentAdmission, VerifiedPrincipal,
    authority_operation_sha256,
)
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.host_event_commit import (
    HostContextEventCommitService, verify_host_event_commit_proof,
)
from ub_execute.context_bundle.host_run_transition_lease import HostRunTransitionLease
from ub_execute.context_bundle.identity import (
    ClassificationContext, RecordRef, classification_target_sha256_for,
    context_identity_sha256, target_snapshot_sha256,
)
from ub_execute.context_bundle.storage import BundleStore


class TestKey:
    """Deterministic test-only signer; it does not qualify production keys."""

    def __init__(self):
        self.key = b"host-event-proof-test-key"

    def sign(self, message):
        return hmac.new(self.key, message, hashlib.sha256).digest()

    def verify(self, message, signature):
        return hmac.compare_digest(self.sign(message), signature)


class TestAuthorityProvider:
    def __init__(self):
        self.dependencies = None
        self.revoked = set()

    def verify_receipt(self, receipt):
        if receipt.get("host_signature") != "verified-fixture":
            raise AuthorityError("invalid fixture receipt")
        return VerifiedPrincipal("host-agent:fixture", "host-fixture")

    def admit_current(self, receipt, expected, *, permission, operation_id):
        target = {key: value for key, value in expected.items() if key != "operation_sha256"}
        return CurrentAdmission(
            principal_id="host-agent:fixture", issuer="host-fixture",
            receipt_id=receipt["receipt_id"], delegation_id=target["delegation_id"],
            delegation_version=target["delegation_version"], delegation_status="active",
            action=target["action"], scope=tuple(target["scope"]),
            policy_sha256=target["policy_sha256"],
            expected_parent_revision=target["expected_parent_revision"],
            expected_state_head_sha256=target["expected_state_head_sha256"],
            exact_target_sha256=context_identity_sha256("authority_target", dict(expected)),
            permission=permission, operation_id=operation_id,
            lease_id="fixture-admission:" + operation_id,
            lease_guarantee="through_commit" if permission == "write" else "through_operation",
            expires_at=10**12,
        )

    def admit_historical_read(self, expected, *, operation_id, historical_result):
        target = dict(expected)
        return CurrentAdmission(
            principal_id=historical_result["principal_id"], issuer=historical_result["issuer"],
            receipt_id="historical-read:" + operation_id,
            delegation_id=target["delegation_id"], delegation_version=target["delegation_version"],
            delegation_status="active", action=target["action"], scope=tuple(target["scope"]),
            policy_sha256=target["policy_sha256"],
            expected_parent_revision=target["expected_parent_revision"],
            expected_state_head_sha256=target["expected_state_head_sha256"],
            exact_target_sha256=context_identity_sha256("authority_target", target),
            permission="read", operation_id=operation_id,
            lease_id="fixture-history-read:" + operation_id,
            lease_guarantee="through_operation", expires_at=10**12,
        )

    def acquire_operation_lease(self, receipt, expected, *, operation_id, dependencies=()):
        self.dependencies = tuple(dependencies)
        target = {key: value for key, value in expected.items() if key != "operation_sha256"}
        return {"operation_id": operation_id, "receipt_id": receipt["receipt_id"],
                "operation_sha256": receipt["operation_sha256"],
                "target_sha256": context_identity_sha256("authority_target", target),
                "lease_id": "fixture-operation:" + operation_id,
                "principal_id": "host-agent:fixture", "issuer": "host-fixture",
                "expires_at": 10**12}

    acquire_index_lease = acquire_operation_lease

    def check_operation_lease(self, lease):
        return True

    def release_operation_lease(self, lease, *, status, event_sha256):
        return None


class HostEventCommitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="host-event-", dir="/private/tmp")
        self.root = Path(self.temp.name)
        self.store_path = self.root / "bundle.sqlite"
        self.store = BundleStore(self.store_path)
        os.chmod(self.store_path, 0o600)
        self.provider = TestAuthorityProvider()
        self.authority = AuthorityVerifier(self.provider, self.store)
        self.key = TestKey()
        self.revoked = set()
        self.lifecycle_preflight_current = True
        self.expected_dependencies = ()
        self._acl_library_patch = patch(
            "ub_execute.context_bundle.host_event_commit._libc", return_value=object(),
        )
        self._acl_check_patch = patch(
            "ub_execute.context_bundle.host_event_commit._require_no_acl", return_value=None,
        )
        self._acl_library_patch.start()
        self._acl_check_patch.start()
        self.service = HostContextEventCommitService(
            self.store_path, self.authority, signer=self.key, verifier=self.key,
            receipt_revoked=lambda receipt_id: receipt_id in self.revoked,
            admit_event=self._admit_event,
        )

    def tearDown(self):
        self.service.close()
        self._acl_check_patch.stop()
        self._acl_library_patch.stop()
        self.temp.cleanup()

    def _target(self, *, stream="context-run:run-1", action="context_run_create",
                revision=0, head=None, scope=("context:run:create",)):
        target_ref = RecordRef("RUN-1", 1, "bundle", 1, "a" * 64)
        review_ref = RecordRef("REVIEW-1", 1, "review", 1, "b" * 64)
        graph_sha, policy_sha = "c" * 64, "d" * 64
        context = ClassificationContext((), target_snapshot_sha256({}), "e" * 64, {}, 0, None)
        return AuthorityTarget(
            action, stream, target_ref, (), review_ref,
            classification_target_sha256_for(target_ref, (), graph_sha, policy_sha, None, context),
            graph_sha, None, "f" * 64, policy_sha, scope, revision, head,
            "fixture-delegation", 1, context,
        )

    @contextmanager
    def _admit_event(self, **request):
        self.assertIn(request["event_type"], {
            "runtime_initialized", "context_task_claimed",
            "context_task_submitted", "context_task_accepted",
        })
        owner = self

        class LifecycleLease:
            def current(self):
                return True

            def precommit_check(self):
                return owner.lifecycle_preflight_current

            def validate_event(self, *, receipt, target, event_type, payload, operation_receipts):
                return (receipt.get("target") == target.to_claim()
                        and payload.get("run_id") == target.workflow_stream.removeprefix("context-run:"))

            def validate_run_dependencies(self, operation_receipts):
                return tuple(operation_receipts) == owner.expected_dependencies

        lease = LifecycleLease()
        yield lease

    @staticmethod
    def _genesis_dependencies():
        return (
            {"action": "planning_freeze", "operation_id": "freeze-1",
             "receipt_id": "receipt:freeze", "target": {"action": "planning_freeze"}},
            {"action": "context_frozen_bundle_publish", "operation_id": "publish-1",
             "receipt_id": "receipt:publish", "target": {"action": "context_frozen_bundle_publish"}},
        )

    @classmethod
    def _genesis_dependencies_with_source(cls):
        return (
            *cls._genesis_dependencies(),
            {"action": "source_approval", "operation_id": "source-1",
             "receipt_id": "receipt:source", "target": {"action": "source_approval"}},
        )

    def _receipt(self, target, operation_id, event_type, payload, *, state_writes=()):
        digest = authority_operation_sha256(target, event_type, payload, state_writes)
        return ({**target.to_claim(), "receipt_id": "receipt:" + operation_id,
                 "operation_id": operation_id, "operation_sha256": digest,
                 "target": target.to_claim(),
                 "host_signature": "verified-fixture"})

    def _commit_genesis(self):
        target = self._target()
        payload = {"run_id": "run-1", "schema": "context-run-genesis-v1"}
        receipt = self._receipt(target, "genesis-1", "runtime_initialized", payload)
        dependencies = self._genesis_dependencies()
        self.expected_dependencies = dependencies
        result = self.service.commit_context_event(
            receipt, target, operation_id="genesis-1", event_type="runtime_initialized",
            payload=payload, operation_receipts=dependencies,
        )
        self.assertEqual(dependencies, self.provider.dependencies)
        self.assertTrue(self.service.verify_proof(result["proof"]))
        return result

    def test_host_verifies_committed_successor_before_final_lease_check(self):
        owner = self
        seen = []

        @contextmanager
        def admit(**request):
            initial = owner.service.store.read_head(request["target"].workflow_stream)

            class Lease:
                verified = False

                def current(self):
                    return owner.service.store.read_head(request["target"].workflow_stream) == initial or self.verified

                def precommit_check(self):
                    return True

                def validate_event(self, **_kwargs):
                    return True

                def validate_run_dependencies(self, dependencies):
                    return tuple(dependencies) == owner.expected_dependencies

                def finish_successor(self, event):
                    head = owner.service.store.read_head(event.stream)
                    if event.event_sha256 != head.digest or event.revision != head.revision:
                        raise AuthorityError("The committed successor differs from the run head.")
                    seen.append(event.event_sha256)
                    self.verified = True

            yield Lease()

        self.service.admit_event = admit
        result = self._commit_genesis()
        self.assertEqual([result["event"]["event_sha256"]], seen)
        replay = self._commit_genesis()
        self.assertTrue(replay["replayed"])
        self.assertEqual([result["event"]["event_sha256"]], seen)

    def test_genesis_requires_dependencies_and_through_commit_host_preflight(self):
        target = self._target()
        payload = {"run_id": "run-1", "schema": "context-run-genesis-v1"}
        receipt = self._receipt(target, "genesis-gated", "runtime_initialized", payload)
        self.expected_dependencies = self._genesis_dependencies()
        with self.assertRaisesRegex(AuthorityError, "freeze and publication"):
            self.service.commit_context_event(
                receipt, target, operation_id="genesis-gated", event_type="runtime_initialized",
                payload=payload,
            )
        self.lifecycle_preflight_current = False
        self.expected_dependencies = self._genesis_dependencies()
        with self.assertRaisesRegex(AuthorityError, "lifecycle lease"):
            self.service.commit_context_event(
                receipt, target, operation_id="genesis-gated", event_type="runtime_initialized",
                payload=payload, operation_receipts=self._genesis_dependencies(),
            )
        self.assertEqual([], self.service.store.events("context-run:run-1"))

    def test_genesis_rolls_back_if_host_preflight_expires_after_event_insert(self):
        from ub_execute.context_bundle import storage

        target = self._target()
        payload = {"run_id": "run-1", "schema": "context-run-genesis-v1"}
        receipt = self._receipt(target, "genesis-expired", "runtime_initialized", payload)
        dependencies = self._genesis_dependencies()
        self.expected_dependencies = dependencies
        publish = storage._publish_new_transition

        def expire_after_insert(*args, **kwargs):
            result = publish(*args, **kwargs)
            self.lifecycle_preflight_current = False
            return result

        with patch.object(storage, "_publish_new_transition", side_effect=expire_after_insert):
            with self.assertRaises(AuthorityError):
                self.service.commit_context_event(
                    receipt, target, operation_id="genesis-expired",
                    event_type="runtime_initialized", payload=payload,
                    operation_receipts=dependencies,
                )
        self.assertEqual([], self.service.store.events("context-run:run-1"))
        self.assertEqual([], self.service.store.bounded_authority_transitions(
            "context-run:run-1", max_rows=10, max_bytes=100000,
        ))

    def test_root_service_identity_is_rejected(self):
        with patch("ub_execute.context_bundle.host_event_commit.os.geteuid", return_value=0):
            with self.assertRaisesRegex(AuthorityError, "non-root"):
                HostContextEventCommitService(
                    self.store_path, self.authority, signer=self.key, verifier=self.key,
                    receipt_revoked=lambda receipt_id: False, admit_event=self._admit_event,
                    service_uid=0,
                )

    def test_genesis_rejects_source_receipts_outside_the_exact_freeze_inventory(self):
        target = self._target()
        payload = {"run_id": "run-1", "schema": "context-run-genesis-v1"}
        receipt = self._receipt(target, "genesis-wrong-source", "runtime_initialized", payload)
        self.expected_dependencies = self._genesis_dependencies()
        changed = self._genesis_dependencies_with_source()
        with self.assertRaisesRegex(AuthorityError, "exact frozen run dependency inventory"):
            self.service.commit_context_event(
                receipt, target, operation_id="genesis-wrong-source", event_type="runtime_initialized",
                payload=payload, operation_receipts=changed,
            )
        self.assertEqual([], self.service.store.events("context-run:run-1"))

    def test_commit_proof_comes_from_actual_committed_event_and_transition(self):
        committed = self._commit_genesis()
        event = committed["event"]
        proof = committed["proof"]
        self.assertEqual(event["event_sha256"], proof["event_sha256"])
        self.assertEqual(event["payload"], proof["payload"])
        with closing(self.service.store._connect()) as db:
            saved = db.execute(
                "SELECT proof_json FROM host_context_event_commit_proofs WHERE operation_id=?",
                ("genesis-1",),
            ).fetchone()
        self.assertIsNotNone(saved)

    def test_caller_cannot_substitute_payload_for_the_receipted_operation(self):
        target = self._target()
        payload = {"run_id": "run-1", "schema": "context-run-genesis-v1"}
        receipt = self._receipt(target, "genesis-fake", "runtime_initialized", payload)
        with self.assertRaises(AuthorityError):
            self.service.commit_context_event(
                receipt, target, operation_id="genesis-fake", event_type="runtime_initialized",
                payload={**payload, "caller_claimed_event_sha256": "0" * 64},
                operation_receipts=self._genesis_dependencies(),
            )
        self.assertEqual([], self.service.store.events("context-run:run-1"))

    def test_proof_detects_event_field_or_digest_tampering(self):
        proof = self._commit_genesis()["proof"]
        changed = {**proof, "payload": {"run_id": "run-1", "schema": "fake"}}
        with self.assertRaises(AuthorityError):
            verify_host_event_commit_proof(self.key, changed)
        changed_hash = {**proof, "event_sha256": "0" * 64}
        with self.assertRaises(AuthorityError):
            verify_host_event_commit_proof(self.key, changed_hash)

    def test_crash_after_event_commit_recovers_proof_on_exact_retry(self):
        target = self._target()
        payload = {"run_id": "run-1", "schema": "context-run-genesis-v1"}
        receipt = self._receipt(target, "genesis-crash", "runtime_initialized", payload)
        self.expected_dependencies = self._genesis_dependencies()
        persist = self.service._persist_proof

        def interrupted(*args, **kwargs):
            raise RuntimeError("simulated crash after event commit")

        self.service._persist_proof = interrupted
        with self.assertRaisesRegex(RuntimeError, "simulated crash"):
            self.service.commit_context_event(
                receipt, target, operation_id="genesis-crash", event_type="runtime_initialized",
                payload=payload,
                operation_receipts=self._genesis_dependencies(),
            )
        self.service._persist_proof = persist
        replay = self.service.commit_context_event(
            receipt, target, operation_id="genesis-crash", event_type="runtime_initialized",
            payload=payload,
            operation_receipts=self._genesis_dependencies(),
        )
        self.assertTrue(replay["replayed"])
        self.assertTrue(self.service.verify_proof(replay["proof"]))
        self.assertEqual(1, len(self.service.store.events("context-run:run-1")))

    def test_bounded_history_needs_current_exact_reader_and_honors_revocation(self):
        self._commit_genesis()
        binding = self.service.history_read_binding("run-1")
        target = self._target(
            stream=binding["stream"], action="context_run_history_read",
            revision=binding["head"]["revision"], head=binding["head"]["event_sha256"],
            scope=("context:run-history:" + binding["history_sha256"],),
        )
        request_binding = {"run_id": "run-1", "history_sha256": binding["history_sha256"],
                           "head": binding["head"]}
        receipt = self._receipt(target, "history-read-1", "context_run_history_read", request_binding)
        history = self.service.read_authenticated_history(
            "run-1", receipt, target, operation_id="history-read-1",
        )
        self.assertEqual(1, len(history["events"]))
        self.assertEqual("host-agent:fixture", history["reader"]["principal_id"])
        self.revoked.add("receipt:genesis-1")
        with self.assertRaises(AuthorityError):
            self.service.read_authenticated_history(
                "run-1", receipt, target, operation_id="history-read-1",
            )

    def test_run_scoped_history_still_requires_the_exact_current_head_and_payload(self):
        genesis = self._commit_genesis()
        binding = self.service.history_read_binding("run-1")
        target = self._target(action="context_run_history_read", revision=binding["head"]["revision"],
                              head=binding["head"]["event_sha256"],
                              scope=("context:run-history-run:run-1",))
        read_payload = {"run_id": "run-1", "history_sha256": binding["history_sha256"],
                        "head": binding["head"]}
        receipt = self._receipt(target, "stable-history-read", "context_run_history_read", read_payload)
        history = self.service.read_authenticated_history("run-1", receipt, target,
                                                          operation_id="stable-history-read")
        self.assertEqual(1, len(history["events"]))
        claim_target = self._target(action="context_task_claim", revision=1,
                                    head=genesis["event"]["event_sha256"],
                                    scope=("context:run-task:run-1:task-1:claim",))
        claim_payload = {"run_id": "run-1", "task_id": "task-1"}
        claim_receipt = self._receipt(claim_target, "stable-claim", "context_task_claimed", claim_payload)
        self.service.commit_context_event(claim_receipt, claim_target, operation_id="stable-claim",
                                          event_type="context_task_claimed", payload=claim_payload)
        with self.assertRaises(AuthorityError):
            self.service.read_authenticated_history("run-1", receipt, target,
                                                    operation_id="stable-history-read")

    def test_run_transition_lease_accepts_only_exact_authenticated_durable_successor(self):
        from types import SimpleNamespace
        from ub_execute.context_bundle.host_event_admission import _TaskMapHistoryLease

        genesis = self._commit_genesis()
        genesis_event = genesis["event"]
        owner = SimpleNamespace(
            provider=self.provider,
            planning=SimpleNamespace(authority=self.authority, _check_state=lambda: None),
            event_service=self.service,
            host_principal_id="host-agent:fixture",
        )
        base_lease = _TaskMapHistoryLease(
            owner, {"operation_id": "map-fence"}, object(), object(), (),
            "plan-1", None, "run-1", self.store.read_head("context-run:run-1"), None,
        )
        target = self._target(
            action="context_task_claim", revision=1,
            head=genesis_event["event_sha256"],
            scope=("context:run-task:run-1:task-1:claim",),
        )
        payload = {"schema": "fixture-claim-v1", "run_id": "run-1", "task_id": "task-1"}
        receipt = self._receipt(target, "lease-claim-1", "context_task_claimed", payload)
        lease = HostRunTransitionLease(
            base_lease, self.service, receipt=receipt, target=target,
            operation_id="lease-claim-1", event_type="context_task_claimed", payload=payload,
        )
        payload["task_id"] = "caller-mutated"
        receipt["target"]["scope"] = ["caller-mutated"]
        self.assertEqual("task-1", lease.payload["task_id"])
        self.assertEqual(target.to_claim(), lease.receipt["target"])
        payload["task_id"] = "task-1"
        receipt = self._receipt(target, "lease-claim-1", "context_task_claimed", payload)
        self.service.admit_event = lambda **_request: lease
        result = self.service.commit_context_event(
            receipt, target, operation_id="lease-claim-1",
            event_type="context_task_claimed", payload=payload,
        )
        self.assertEqual("context_task_claimed", result["event"]["event_type"])
        self.assertTrue(self.service.verify_proof(result["proof"]))
        self.assertTrue(base_lease.finished_current())
        self.assertFalse(lease.current())

        replay_head = self.store.read_head("context-run:run-1")
        replay_base = _TaskMapHistoryLease(
            owner, {"operation_id": "map-fence-replay"}, object(), object(), (),
            "plan-1", None, "run-1", replay_head, None,
        )
        replay_lease = HostRunTransitionLease(
            replay_base, self.service, receipt=receipt, target=target,
            operation_id="lease-claim-1", event_type="context_task_claimed", payload=payload,
        )
        self.service.admit_event = lambda **_request: replay_lease
        replay = self.service.commit_context_event(
            receipt, target, operation_id="lease-claim-1",
            event_type="context_task_claimed", payload=payload,
        )
        self.assertTrue(replay["replayed"])
        self.assertEqual(result["event"]["event_sha256"], replay["event"]["event_sha256"])
        self.assertFalse(replay_lease.current())

        changed_base = _TaskMapHistoryLease(
            owner, {"operation_id": "map-fence-changed"}, object(), object(), (),
            "plan-1", None, "run-1", replay_head, None,
        )
        with self.assertRaises(AuthorityError):
            HostRunTransitionLease(
                changed_base, self.service, receipt=receipt, target=target,
                operation_id="lease-claim-1", event_type="context_task_claimed",
                payload={**payload, "task_id": "changed"},
            )

        map_change_base = _TaskMapHistoryLease(
            owner, {"operation_id": "map-fence-stale"}, object(), object(), (),
            "plan-1", None, "run-1", replay_head, None,
        )
        stale_lease = HostRunTransitionLease(
            map_change_base, self.service, receipt=receipt, target=target,
            operation_id="lease-claim-1", event_type="context_task_claimed", payload=payload,
        )
        self.store.append_event("context-task-map:run-1", 0, "fixture_map_change", {},
                               idempotency_key="fixture-map-change")
        self.assertFalse(stale_lease.current())

        revoked_base = _TaskMapHistoryLease(
            owner, {"operation_id": "map-fence-revoked"}, object(), object(), (),
            "plan-1", None, "run-1", replay_head,
            self.store.read_head("context-task-map:run-1"),
        )
        revoked_lease = HostRunTransitionLease(
            revoked_base, self.service, receipt=receipt, target=target,
            operation_id="lease-claim-1", event_type="context_task_claimed", payload=payload,
        )
        self.revoked.add(receipt["receipt_id"])
        self.assertFalse(revoked_lease.current())

        # A second commit with a receipt for another payload must fail before
        # any event is written, even though the action and task are the same.
        head = self.store.read_head("context-run:run-1")
        wrong_payload = {**payload, "task_id": "task-2"}
        wrong_receipt = self._receipt(target, "lease-claim-2", "context_task_claimed", wrong_payload)
        next_base = _TaskMapHistoryLease(
            owner, {"operation_id": "map-fence-2"}, object(), object(), (),
            "plan-1", None, "run-1", head, None,
        )
        with self.assertRaises(AuthorityError):
            HostRunTransitionLease(
                next_base, self.service, receipt=wrong_receipt, target=target,
                operation_id="lease-claim-2", event_type="context_task_claimed", payload=payload,
            )

    def test_run_transition_rejects_fabricated_or_changed_successor_envelope(self):
        from types import SimpleNamespace
        from ub_execute.context_bundle.host_event_admission import _TaskMapHistoryLease

        genesis = self._commit_genesis()
        head = self.store.read_head("context-run:run-1")
        owner = SimpleNamespace(
            provider=self.provider,
            planning=SimpleNamespace(authority=self.authority, _check_state=lambda: None),
            event_service=self.service,
            host_principal_id="host-agent:fixture",
        )
        base_lease = _TaskMapHistoryLease(
            owner, {"operation_id": "map-fence"}, object(), object(), (),
            "plan-1", None, "run-1", head, None,
        )
        target = self._target(action="context_task_claim", revision=head.revision,
                              head=head.digest,
                              scope=("context:run-task:run-1:task-1:claim",))
        payload = {"schema": "fixture-claim-v1", "run_id": "run-1", "task_id": "task-1"}
        receipt = self._receipt(target, "lease-claim-fake", "context_task_claimed", payload)
        lease = HostRunTransitionLease(
            base_lease, self.service, receipt=receipt, target=target,
            operation_id="lease-claim-fake", event_type="context_task_claimed", payload=payload,
        )
        fabricated = SimpleNamespace(
            stream="context-run:run-1", revision=head.revision + 1,
            event_type="context_task_claimed", parent_sha256=head.digest,
            idempotency_key="lease-claim-fake", payload={**payload, "task_id": "other"},
            event_sha256="e" * 64,
        )
        with self.assertRaises(AuthorityError):
            lease.finish_successor(fabricated)
        self.assertEqual(genesis["event"]["event_sha256"], self.store.read_head("context-run:run-1").digest)

    def test_dangling_sidecar_symlink_is_rejected(self):
        sidecar = Path(str(self.store_path) + "-wal")
        sidecar.symlink_to(self.root / "missing-wal")
        with self.assertRaisesRegex(AuthorityError, "symbolic links"):
            self.service._check_store_protection()

    def test_fifo_sidecar_is_rejected_without_waiting_for_a_writer(self):
        sidecar = Path(str(self.store_path) + "-wal")
        os.mkfifo(sidecar, 0o600)
        with self.assertRaisesRegex(AuthorityError, "sidecar"):
            self.service._check_store_protection()

    def test_database_inode_replacement_is_rejected(self):
        original = Path(str(self.store_path) + ".old")
        self.store_path.rename(original)
        self.store_path.write_bytes(original.read_bytes())
        os.chmod(self.store_path, 0o600)
        with self.assertRaisesRegex(AuthorityError, "changed identity"):
            self.service._check_store_protection()

    def test_ancestor_inode_replacement_is_rejected(self):
        saved = self.root.with_name(self.root.name + "-saved")
        try:
            self.root.rename(saved)
            self.root.mkdir(mode=0o700)
            shutil.copyfile(saved / "bundle.sqlite", self.store_path)
            os.chmod(self.store_path, 0o600)
            with self.assertRaisesRegex(AuthorityError, "ancestor changed identity"):
                self.service._check_store_protection()
        finally:
            if self.root.exists():
                shutil.rmtree(self.root)
            saved.rename(self.root)

    def test_symbolic_link_ancestor_is_rejected(self):
        alias = self.root.with_name(self.root.name + "-alias")
        alias.symlink_to(self.root, target_is_directory=True)
        try:
            with self.assertRaisesRegex(AuthorityError, "without following links"):
                HostContextEventCommitService(
                    alias / "bundle.sqlite", self.authority, signer=self.key, verifier=self.key,
                    receipt_revoked=lambda receipt_id: False,
                    admit_event=self._admit_event,
                )
        finally:
            alias.unlink()

    def test_acl_inspection_failure_is_fail_closed(self):
        with patch("ub_execute.context_bundle.host_event_commit._require_no_acl",
                   side_effect=AuthorityError("ACL inspection failed")):
            with self.assertRaisesRegex(AuthorityError, "no ACL"):
                self.service._check_store_protection()


if __name__ == "__main__":
    unittest.main()
