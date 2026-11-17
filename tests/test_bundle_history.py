"""Behavior tests for SHA-linked append-only runtime history."""

from contextlib import AbstractContextManager
import hashlib
import tempfile
from pathlib import Path
import unittest

from ub_execute.context_bundle.contracts import ArtifactReference
from ub_execute.context_bundle.errors import ConcurrentWriteError, ValidationError
from ub_execute.context_bundle.history import (
    ReversionRequestV1, RuntimeChangeV1, RuntimeHistory, apply_authorized_reversion,
)
from ub_execute.context_bundle.storage import BundleStore


def sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class TestArtifactReader:
    def __init__(self, artifacts):
        self.artifacts = artifacts
        self.calls = []

    def read_profile_artifact(self, reference, budget, *, operation_id):
        self.calls.append((reference, operation_id))
        return self.artifacts[reference.digest]


class TestReversionLease(AbstractContextManager):
    def __init__(self, request_sha256):
        self.request_sha256 = request_sha256
        self.lease_id = "lease-1"
        self.live = True

    def valid(self):
        return self.live

    def __enter__(self):
        if not self.live:
            raise RuntimeError("lease expired")
        return self

    def __exit__(self, exc_type, exc, tb):
        self.live = False
        return False


class TestReversionAdmission:
    def __init__(self):
        self.requests = []

    def admit_reversion(self, request):
        self.requests.append(request)
        return TestReversionLease(request.request_sha256)


class TestReversionWorkspace:
    def __init__(self, current, new_current=None, *, owned=True, in_scope=True, conflicting_lease=False):
        self.current = current
        self.new_current = new_current or sha("after revert")
        self.owned = owned
        self.in_scope = in_scope
        self.conflicting_lease = conflicting_lease
        self.applied = []

    def current_snapshot_sha256(self):
        return self.current

    def actor_owns_change(self, actor_assignment_id, change_event_sha256):
        return self.owned

    def scope_allows(self, scope_sha256, inverse_patch):
        return self.in_scope

    def has_conflicting_lease(self):
        return self.conflicting_lease

    def apply_inverse(self, inverse_patch):
        self.applied.append(inverse_patch)
        self.current = self.new_current
        return self.current


class RuntimeHistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = BundleStore(Path(self.temp.name) / "profile" / "store.sqlite")
        self.history = RuntimeHistory(self.store, "run:test")

    def tearDown(self):
        self.temp.cleanup()

    def test_start_and_change_bind_exact_sha_inputs_and_full_genesis_traversal(self):
        """Traversal returns exact events only after it verifies the stored stream head."""
        self.history.initialize(
            expected_revision=0, idempotency_key="start-1", baseline_sha256=sha("baseline"),
            approved_bundle_sha256=sha("bundle"), starting_tree_sha256=sha("tree"),
        )
        change = self._change()
        self.history.append_change(change, expected_revision=1, idempotency_key="change-1")
        self.history.append(
            "runtime_outcome", {"status": "failed", "candidate_sha256": sha("failed candidate")},
            expected_revision=2, idempotency_key="outcome-1",
        )

        result = self.history.traverse(target_revision=2)
        self.assertEqual([event.revision for event in result.events], [1, 2, 3])
        self.assertEqual(result.target.event_type, "runtime_change_observed")
        self.assertEqual(result.target.payload["after_snapshot_sha256"], sha("after"))
        self.assertTrue(result.ancestry_verified)
        self.assertTrue(result.stream_head_verified)
        self.assertEqual(result.head.revision, 3)

    def test_idempotent_retry_preserves_one_event_and_stale_revision_is_rejected(self):
        """An exact retry returns its original revision and a new stale write fails."""
        payload = {"status": "failed", "candidate_sha256": sha("candidate")}
        self.history.append("runtime_outcome", payload, expected_revision=0, idempotency_key="same")
        self.assertEqual(self.history.append("runtime_outcome", payload, expected_revision=0, idempotency_key="same"), 1)
        with self.assertRaises(ConcurrentWriteError):
            self.history.append("diagnosis_recorded", {"status": "fixed"}, expected_revision=0, idempotency_key="new")
        self.assertEqual(len(self.store.events("run:test")), 1)

    def test_exact_walk_rejects_unknown_targets_and_bounds(self):
        """The reader rejects an unknown SHA and never claims an incomplete walk."""
        self.history.initialize(
            expected_revision=0, idempotency_key="start", baseline_sha256=sha("base"),
            approved_bundle_sha256=sha("bundle"), starting_tree_sha256=sha("tree"),
        )
        with self.assertRaisesRegex(ValidationError, "unavailable"):
            self.history.traverse(target_sha256=sha("missing"))
        with self.assertRaisesRegex(ValidationError, "bounds"):
            self.history.traverse(target_revision=1, max_records=0)

    def test_runtime_change_requires_complete_typed_provenance(self):
        """A source change cannot omit exact baseline, packet, scope, or policy identities."""
        with self.assertRaisesRegex(ValidationError, "baseline Git SHA"):
            RuntimeChangeV1(
                run_id="run", task_id="task", attempt_id="attempt", actor_assignment_id="actor",
                operation_id="op", parent_change_ids=(), baseline_git_sha="bad",
                before_snapshot_sha256=sha("before"), after_snapshot_sha256=sha("after"),
                patch_sha256=None, resulting_git_sha=None, requirement_shas=(), criterion_shas=(),
                scope_sha256=sha("scope"), authority_sha256=sha("authority"), supplied_packet_shas=(),
                workflow_sha256=sha("workflow"), tool_schema_sha256=sha("tools"),
                model_policy_sha256=sha("models"), runtime_sha256=sha("runtime"),
                retrieval_profile_sha256=sha("retrieval"), objective="fix defect", evidence_shas=(),
                alternatives=(), rationale="observed behavior",
            )

    def test_authorized_reversion_appends_new_inverse_and_keeps_failed_event(self):
        """A live host lease permits one exact isolated inverse with fresh evidence."""
        self.history.append(
            "runtime_change_observed", {"candidate_sha256": sha("failed")},
            expected_revision=0, idempotency_key="failed-change",
        )
        failed_snapshot = b"failed"
        patch = b"inverse patch bytes"
        failed_ref = ArtifactReference(sha256_bytes(failed_snapshot), "application/octet-stream", len(failed_snapshot))
        reference = ArtifactReference(sha256_bytes(patch), "application/octet-stream", len(patch))
        request = ReversionRequestV1(
            "run:test", self.store.events("run:test")[0]["event_sha256"], sha("failed"), sha("failed"),
            failed_ref, reference, "actor-assignment", sha("scope"), "repair failed source change", (sha("req"),),
        )
        workspace = TestReversionWorkspace(sha("failed"))
        admission = TestReversionAdmission()
        reader = TestArtifactReader({failed_ref.digest: failed_snapshot, reference.digest: patch})
        result_sha = apply_authorized_reversion(
            self.history, request, admission, workspace, reader, object(),
            operation_id="revert-1", expected_revision=1, idempotency_key="revert-event",
        )
        events = self.store.events("run:test")
        self.assertEqual(result_sha, sha("after revert"))
        self.assertEqual([item["event_type"] for item in events], [
            "runtime_change_observed", "reversion_proposed", "reversion_applied",
        ])
        self.assertEqual(events[0]["payload"]["candidate_sha256"], sha("failed"))
        self.assertEqual(events[1]["payload"]["failed_snapshot"]["digest"], failed_ref.digest)
        self.assertEqual(events[2]["payload"]["reverses_event_sha256"], events[0]["event_sha256"])
        self.assertTrue(events[2]["payload"]["evidence_invalidated"])
        self.assertEqual(workspace.applied, [patch])
        self.assertEqual(admission.requests, [request])
        repeated = apply_authorized_reversion(
            self.history, request, admission, workspace, reader, object(),
            operation_id="revert-retry", expected_revision=1, idempotency_key="revert-event",
        )
        self.assertEqual(repeated, result_sha)
        self.assertEqual(workspace.applied, [patch])

    def test_failed_postflight_reports_inverse_applied_and_candidate_not_preserved(self):
        self.history.append(
            "runtime_change_observed", {"candidate_sha256": sha("failed")},
            expected_revision=0, idempotency_key="failed-change-postflight",
        )
        failed_snapshot = b"failed"
        patch = b"inverse patch bytes"
        failed_ref = ArtifactReference(sha256_bytes(failed_snapshot), "application/octet-stream", len(failed_snapshot))
        patch_ref = ArtifactReference(sha256_bytes(patch), "application/octet-stream", len(patch))
        request = ReversionRequestV1(
            "run:test", self.store.events("run:test")[0]["event_sha256"], sha("failed"), sha("failed"),
            failed_ref, patch_ref, "actor-assignment", sha("scope"), "repair failed source change", (sha("req"),),
        )

        class PostflightFailureWorkspace(TestReversionWorkspace):
            def apply_inverse(self, inverse_patch):
                super().apply_inverse(inverse_patch)
                raise RuntimeError("postflight authority expired")

        workspace = PostflightFailureWorkspace(sha("failed"))
        with self.assertRaisesRegex(RuntimeError, "authority expired"):
            apply_authorized_reversion(
                self.history, request, TestReversionAdmission(), workspace,
                TestArtifactReader({failed_ref.digest: failed_snapshot, patch_ref.digest: patch}), object(),
                operation_id="revert-postflight", expected_revision=1,
                idempotency_key="revert-postflight",
            )
        outcome = self.store.events("run:test")[-1]["payload"]
        self.assertFalse(outcome["candidate_preserved"])
        self.assertEqual(sha("after revert"), outcome["current_source_snapshot_sha256"])

    def test_reversion_rejects_stale_owner_scope_conflicting_lease_and_unauthorized_host(self):
        """The reversion guard checks current SHA, authorship, scope, leases, and host admission."""
        patch = b"inverse"
        failed_snapshot = b"failed"
        failed_ref = ArtifactReference(sha256_bytes(failed_snapshot), "application/octet-stream", len(failed_snapshot))
        reference = ArtifactReference(sha256_bytes(patch), "application/octet-stream", len(patch))
        event_sha = sha("change event")
        request = ReversionRequestV1(
            "run:test", event_sha, sha("failed"), sha("failed"), failed_ref, reference,
            "actor-assignment", sha("scope"), "repair", (),
        )
        invalid_workspaces = (
            TestReversionWorkspace(sha("stale")),
            TestReversionWorkspace(sha("failed"), owned=False),
            TestReversionWorkspace(sha("failed"), in_scope=False),
            TestReversionWorkspace(sha("failed"), conflicting_lease=True),
        )
        for workspace in invalid_workspaces:
            with self.subTest(workspace=workspace):
                with self.assertRaises((ValidationError, ConcurrentWriteError)):
                    apply_authorized_reversion(
                        self.history, request, TestReversionAdmission(), workspace,
                        TestArtifactReader(patch), object(), operation_id="revert",
                        expected_revision=0, idempotency_key="revert",
                    )
                self.assertEqual(workspace.applied, [])

    def _change(self):
        return RuntimeChangeV1(
            run_id="run", task_id="task", attempt_id="attempt", actor_assignment_id="actor",
            operation_id="op", parent_change_ids=("parent-change",), baseline_git_sha="a" * 40,
            before_snapshot_sha256=sha("before"), after_snapshot_sha256=sha("after"),
            patch_sha256=sha("patch"), resulting_git_sha=None, requirement_shas=(sha("req"),),
            criterion_shas=(sha("criterion"),), scope_sha256=sha("scope"), authority_sha256=sha("authority"),
            supplied_packet_shas=(sha("packet"),), workflow_sha256=sha("workflow"),
            tool_schema_sha256=sha("tools"), model_policy_sha256=sha("models"),
            runtime_sha256=sha("runtime"), retrieval_profile_sha256=sha("retrieval"),
            objective="fix the observed defect", evidence_shas=(sha("evidence"),),
            alternatives=("retain the candidate",), rationale="the candidate failed a required check",
            outcome_sha256=sha("outcome"), diagnosis_status="confirmed",
            unavailable_artifact_reasons=("provider fixture unavailable",),
        )


def sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


if __name__ == "__main__":
    unittest.main()
