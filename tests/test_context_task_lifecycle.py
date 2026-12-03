"""Tests for the separate context-run task lifecycle."""

import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.reviews import (
    REQUIRED_REVIEW_CHECKS, REVIEW_ROLES, ReviewAssignment, ReviewCheckpoint, ReviewReport,
)
from ub_execute.context_bundle.task_lifecycle import (
    _acceptance_bindings, _claim_response, _commit_under_lease, _finish_lease_successor, _replay_by_operation,
    _submission_bindings, claim,
)
from ub_execute.runtime import Runtime
from ub_execute.tools import call, catalog


class ContextTaskLifecycleTests(unittest.TestCase):
    def test_replayed_transition_does_not_advance_the_lease(self):
        seen = []
        lease = SimpleNamespace(finish_successor=seen.append)
        _finish_lease_successor(lease, SimpleNamespace(event=object(), replayed=True))
        self.assertEqual([], seen)

    def test_commit_allows_host_to_verify_exact_successor_before_final_lease_check(self):
        old_head = object()
        event = object()
        state = {"head": old_head, "verified": False}

        class Lease:
            def current(self):
                return state["head"] is old_head or state["verified"]

            def finish_successor(self, observed):
                if observed is not event:
                    raise AuthorityError("The committed successor differs.")
                state["verified"] = True

        def commit(*args, **kwargs):
            self.assertTrue(kwargs["precommit_check"]())
            state["head"] = event
            return SimpleNamespace(event=event, replayed=False)

        runtime = SimpleNamespace(context_host_event_ipc=SimpleNamespace(commit_transition=commit))
        request = {"receipt": {}, "operation_id": "submit"}
        with patch("ub_execute.context_bundle.task_lifecycle._live_run_head", return_value=old_head):
            result = _commit_under_lease(runtime, Lease(), request, object(), "run", old_head,
                                         "context_task_submitted", {})
        self.assertIs(result.event, event)
        self.assertTrue(state["verified"])

    def test_new_lifecycle_tools_do_not_alias_legacy_task_tools(self):
        names = {item["name"] for item in catalog()}
        self.assertTrue({
            "context_task_claim", "context_task_state", "context_task_submit",
            "context_task_accept",
        } <= names)
        self.assertIn("task_claim", names)
        self.assertNotEqual("context_task_claim", "task_claim")

    def test_claim_fails_closed_without_host_admission(self):
        request = {"run_id": "run", "task_id": "task", "agent_assignment_id": "agent",
                   "envelope_read": {}, "operation_id": "claim",
                   "target": {}, "receipt": {}}
        with tempfile.TemporaryDirectory() as directory:
            runtime = Runtime(directory)
            with self.assertRaises(AuthorityError):
                call(runtime, "context_task_claim", {"request": request})

    def test_claim_replay_returns_original_event_without_claiming_dispatch_is_current(self):
        event = SimpleNamespace(event_type="context_task_claimed", idempotency_key="claim-op",
            event_sha256="e" * 64, revision=2, parent_sha256="f" * 64,
            payload={"run_id": "run", "task_id": "task", "agent_assignment_id": "agent"})
        target = SimpleNamespace(action="context_task_claim", expected_parent_revision=1,
                                 expected_state_head_sha256="f" * 64)
        result = SimpleNamespace(event=event, replayed=True)
        store = SimpleNamespace(bounded_authority_transitions=lambda *args, **kwargs: [{
            "event_sha256": event.event_sha256, "target": {"saved": "target"}}])
        verifier = SimpleNamespace(_store=store, commit_transition=lambda *args, **kwargs: result)
        request = {"run_id": "run", "task_id": "task", "agent_assignment_id": "agent",
                   "envelope_read": {}, "operation_id": "claim-op", "target": {},
                   "receipt": {"operation_sha256": "b" * 64}}
        with patch("ub_execute.context_bundle.task_lifecycle._run_history",
                   return_value=("context-run:run", [event], object())), \
             patch("ub_execute.context_bundle.task_lifecycle._context_store", return_value=verifier), \
             patch("ub_execute.context_bundle.task_lifecycle._target", return_value=target), \
             patch("ub_execute.context_bundle.task_lifecycle.authority_operation_sha256", return_value="b" * 64):
            response = claim(SimpleNamespace(), request)
            self.assertEqual(event.event_sha256, response["event_sha256"])
            self.assertFalse(response["dispatch_ready"])
            request["agent_assignment_id"] = "another-agent"
            with self.assertRaises(AuthorityError):
                claim(SimpleNamespace(), request)

    def test_concurrent_claim_replay_requires_fresh_dispatch_admission(self):
        event = SimpleNamespace(event_sha256="e" * 64, revision=2)
        request = {"run_id": "run", "task_id": "task"}
        first = _claim_response(request, SimpleNamespace(event=event, replayed=False))
        second = _claim_response(request, SimpleNamespace(event=event, replayed=True))
        self.assertTrue(first["dispatch_ready"])
        self.assertFalse(second["dispatch_ready"])
        self.assertEqual(["fresh_dispatch_admission_required"], second["blockers"])

    def test_submission_and_acceptance_fail_closed_without_evidence_hosts(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime = Runtime(directory)
            with self.assertRaises(AuthorityError):
                call(runtime, "context_task_submit", {"request": {
                    "run_id": "run", "task_id": "task", "candidate_sha256": "a" * 64,
                    "operation_id": "submit", "target": {}, "receipt": {},
                }})
            with self.assertRaises(AuthorityError):
                call(runtime, "context_task_accept", {"request": {
                    "run_id": "run", "task_id": "task", "candidate_sha256": "a" * 64,
                    "operation_id": "accept", "target": {}, "receipt": {},
                }})

    def test_submission_accepts_current_check_and_tdd_bindings(self):
        candidate = "a" * 64
        claim = SimpleNamespace(event_sha256="e" * 64, payload={
            "agent_assignment_id": "agent", "plan_revision_sha256": "b" * 64,
            "task_packet_sha256": "c" * 64, "admission": {
                "task_map_sha256": "d" * 64, "budget_sha256": "e" * 64,
                "task_scope_sha256": "f" * 64, "dependency_state_sha256": "1" * 64,
                "required_check_ids": ["unit"],
            },
        })
        bindings = {
            "schema": "context-task-submission-evidence-v1", "run_id": "run",
            "task_id": "task", "attempt_id": "attempt", "agent_assignment_id": "agent",
            "plan_revision_sha256": "b" * 64, "task_packet_sha256": "c" * 64,
            "task_map_sha256": "d" * 64, "budget_sha256": "e" * 64,
            "task_scope_sha256": "f" * 64, "dependency_state_sha256": "1" * 64,
            "claim_event_sha256": "e" * 64, "candidate_sha256": candidate,
            "source_snapshot_sha256": "2" * 64, "required_check_ids": ["unit"],
            "checks": [{"check_id": "unit", "status": "passed", "candidate_sha256": candidate,
                        "source_snapshot_sha256": "2" * 64,
                        "check_configuration_sha256": "3" * 64, "result_sha256": "4" * 64}],
            "tdd_evidence": {"schema": "context-task-tdd-cycle-v1", "mode": "cycle",
                             "candidate_sha256": candidate, "test_sha256": "5" * 64,
                             "red_result_sha256": "6" * 64,
                             "red_confirmation_sha256": "7" * 64,
                             "green_result_sha256": "8" * 64},
        }
        lease = SimpleNamespace(guarantee="through_commit", current=lambda: True, bindings=bindings)
        result = _submission_bindings(lease, {"run_id": "run", "task_id": "task",
                                               "candidate_sha256": candidate}, claim)
        self.assertEqual(result["candidate_sha256"], candidate)
        self.assertEqual(len(result["check_evidence_sha256"]), 64)
        bindings["checks"][0]["status"] = "failed"
        with self.assertRaises(AuthorityError):
            _submission_bindings(lease, {"run_id": "run", "task_id": "task",
                                         "candidate_sha256": candidate}, claim)

    def test_acceptance_requires_five_fresh_authenticated_reviewers(self):
        candidate = "a" * 64
        content_sha = "b" * 64
        assignments = tuple(ReviewAssignment(role, f"reviewer-{index}", f"assignment-{index}")
                            for index, role in enumerate(REVIEW_ROLES))
        reports = tuple(ReviewReport.create(
            assignment, revision=1, review_content_sha256=content_sha,
            rubric_complete=True, interpretation="Reviewed the candidate.", evidence=("review evidence",),
            rubric_results={check: True for check in REQUIRED_REVIEW_CHECKS[assignment.role]},
            inspected_artifact_sha256s=("c" * 64,),
        ) for assignment in assignments)
        checkpoint = ReviewCheckpoint.start(
            checkpoint_id="checkpoint", kind="task_candidate", revision=1,
            review_content_sha256=content_sha, candidate_author="agent", assignments=assignments,
        )
        for report in reports:
            checkpoint = checkpoint.record(report)
        attestation_rows = [{
            "role": assignment.role, "reviewer_id": assignment.reviewer_id,
            "assignment_id": assignment.assignment_id, "report_sha256": report.report_sha256,
            "candidate_sha256": candidate, "provenance_sha256": "d" * 64,
            "authenticated": True, "independent": True, "fresh_context": True,
        } for assignment, report in zip(assignments, reports)]
        checkpoint_body = {
            "checkpoint_id": checkpoint.checkpoint_id, "kind": checkpoint.kind,
            "revision": checkpoint.revision, "review_content_sha256": content_sha,
            "candidate_author": "agent",
            "assignments": [item.__dict__ for item in assignments],
            "reports": [{
                "assignment_id": report.assignment_id, "role": report.role,
                "reviewer_id": report.reviewer_id, "reviewed_revision": report.reviewed_revision,
                "review_content_sha256": report.review_content_sha256,
                "rubric_complete": report.rubric_complete, "interpretation": report.interpretation,
                "evidence": report.evidence, "omissions": report.omissions, "findings": (),
                "report_sha256": report.report_sha256, "rubric_results": dict(report.rubric_results),
                "inspected_artifact_sha256s": report.inspected_artifact_sha256s,
            } for report in reports],
        }
        submission_event = SimpleNamespace(event_sha256="e" * 64, payload={
            "agent_assignment_id": "agent", "check_evidence_sha256": "f" * 64,
            "task_map_sha256": "1" * 64, "budget_sha256": "2" * 64,
            "task_scope_sha256": "3" * 64, "dependency_state_sha256": "4" * 64,
            "source_snapshot_sha256": "5" * 64, "required_check_ids": ["unit"],
        })
        evidence = {
            "schema": "context-task-acceptance-evidence-v1", "run_id": "run", "task_id": "task",
            "candidate_sha256": candidate, "submission_event_sha256": "e" * 64,
            "check_evidence_sha256": "f" * 64, "review_content_sha256": content_sha,
            "task_map_sha256": "1" * 64, "budget_sha256": "2" * 64,
            "task_scope_sha256": "3" * 64, "dependency_state_sha256": "4" * 64,
            "source_snapshot_sha256": "5" * 64, "required_check_ids": ["unit"],
            "task_state": "submitted",
            "review_candidate_sha256": candidate, "checkpoint": checkpoint_body,
            "reviewer_attestations": attestation_rows, "findings_resolved": True,
            "resolved_finding_ids": [], "finding_resolution_sha256": "9" * 64,
            "unresolved_material_findings": [],
        }
        lease = SimpleNamespace(guarantee="through_commit", current=lambda: True, bindings=evidence)
        result = _acceptance_bindings(lease, {"run_id": "run", "task_id": "task",
                                               "candidate_sha256": candidate}, submission_event)
        self.assertEqual(result["review_checkpoint_sha256"], checkpoint.report_set_sha256)
        evidence["reviewer_attestations"] = attestation_rows[:-1]
        with self.assertRaises(AuthorityError):
            _acceptance_bindings(lease, {"run_id": "run", "task_id": "task",
                                         "candidate_sha256": candidate}, submission_event)

    def test_submission_and_acceptance_replay_original_commits(self):
        event = SimpleNamespace(
            event_type="context_task_submitted", idempotency_key="submit-op",
            event_sha256="e" * 64, revision=2, parent_sha256="f" * 64,
            payload={"run_id": "run", "task_id": "task", "candidate_sha256": "a" * 64},
        )
        target = SimpleNamespace(
            action="context_task_submit", expected_parent_revision=1,
            expected_state_head_sha256="f" * 64,
        )
        result = SimpleNamespace(event=event, replayed=True)
        store = SimpleNamespace(bounded_authority_transitions=lambda *args, **kwargs: [{
            "event_sha256": event.event_sha256, "target": {"saved": "target"},
        }])
        verifier = SimpleNamespace(_store=store, commit_transition=lambda *args, **kwargs: result)
        request = {"run_id": "run", "task_id": "task", "candidate_sha256": "a" * 64,
                   "operation_id": "submit-op", "target": {"target": "saved"},
                   "receipt": {"operation_sha256": "b" * 64}}
        with patch("ub_execute.context_bundle.task_lifecycle._context_store", return_value=verifier), \
             patch("ub_execute.context_bundle.task_lifecycle._target", return_value=target), \
             patch("ub_execute.context_bundle.task_lifecycle.authority_operation_sha256",
                   return_value="b" * 64):
            replay = _replay_by_operation(
                SimpleNamespace(), request, [event], "context-run:run",
                "context_task_submitted", "context_task_submit",
            )
        self.assertIs(replay, result)

        request["candidate_sha256"] = "c" * 64
        with patch("ub_execute.context_bundle.task_lifecycle._context_store", return_value=verifier):
            with self.assertRaises(AuthorityError):
                _replay_by_operation(
                    SimpleNamespace(), request, [event], "context-run:run",
                    "context_task_submitted", "context_task_submit",
                )


if __name__ == "__main__":
    unittest.main()
