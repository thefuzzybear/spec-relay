"""Behavior tests for the P3 context and bounded execution services."""

import tempfile
import unittest
from unittest.mock import patch
from dataclasses import replace
import math
from pathlib import Path

import test_bundle_core as _context_test_bootstrap  # noqa: F401

from ub_execute.context_bundle.errors import ConcurrentWriteError, ValidationError
from ub_execute.context_bundle.execution import (
    CancellationRequested,
    PermanentWorkerFailure,
    TransientWorkerFailure,
    run_bounded_worker,
)
from ub_execute.context_bundle.identity import CanonicalRecord, context_identity_sha256
from ub_execute.context_bundle.history import RuntimeHistory
from ub_execute.context_bundle.planning import compile_planning_snapshot
from ub_execute.context_bundle.budgets import (
    ExecutionBudgetLedger,
    ExecutionPolicyV1,
    RecoveryCycleAdmission,
)
from ub_execute.context_bundle.task_map import (
    TaskMapAmendmentV1,
    TaskMapRevisionV1,
    TaskMapTaskV1,
    publish_task_map_amendment,
    replay_task_map,
)
from ub_execute.context_bundle.context import (
    ContextDeliveryPolicyV1,
    build_task_briefing,
    context_readiness,
    context_search,
    continue_task_briefing,
    exact_context_read,
    record_context_page_supplied,
)
from ub_execute.context_bundle.storage import BundleStore


def _snapshot():
    source = CanonicalRecord("SRC-P3", 1, "source", 1, {
        "authority": {"source_type": "approved_spec", "decision_status": "draft"},
        "locator": "spec.md#review", "inclusion_reason": "Defines review behavior.",
        "raw_artifact_ref": {"digest": "a" * 64, "media_type": "text/plain", "byte_length": 4},
    })
    requirement = CanonicalRecord("REQ-P3", 1, "requirement", 1, {
        "observable_outcome": "The reviewer receives the full task context.",
        "criterion_ids": ["AC-P3"], "source_refs": ["SRC-P3"],
    })
    criterion = CanonicalRecord("AC-P3", 1, "acceptance_criterion", 1, {
        "preconditions": ["A frozen plan exists."], "action": "Dispatch the task.",
        "expected_observations": ["All governing records are supplied."],
        "negative_conditions": [], "evidence_needs": ["A complete context packet."],
        "requirement_ids": ["REQ-P3"], "scenario_ids": ["SC-P3"],
        "accountable_task": "TASK-P3",
    })
    scenario = CanonicalRecord("SC-P3", 1, "scenario", 1, {
        "steps": ["Dispatch the task."],
        "assertions": ["All governing records are supplied."],
        "criterion_ids": ["AC-P3"],
    })
    concept = CanonicalRecord("CONCEPT-P3", 1, "domain_concept", 1, {
        "meaning": "Mandatory context remains authoritative.", "examples": [], "distinctions": [],
    })
    supporting = CanonicalRecord("CONCEPT-SUPPORT", 1, "domain_concept", 1, {
        "meaning": "Reviewers use relevant task context packets and history.",
        "examples": [], "distinctions": [],
    })
    task = CanonicalRecord("TASK-P3", 1, "task", 1, {
        "accountable_owner": "implementation", "criterion_ids": ["AC-P3"],
        "requirement_ids": ["REQ-P3"], "context_refs": ["CONCEPT-P3"],
        "scope": "Build the task context service.", "depends_on": [], "checks": [],
        "tdd_contract": "Prove full context and bounded delivery.",
    })
    return compile_planning_snapshot(
        (source, requirement, criterion, scenario, concept, supporting, task), (), target_inputs={},
    )


class ContextBriefingTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = _snapshot()

    def test_required_context_sources_are_included_for_source_delivery(self):
        from ub_execute.context_bundle.identity import json_value
        from ub_execute.context_bundle.public_source_delivery import _source_records

        source = CanonicalRecord("SRC-CONTEXT", 1, "source", 1, {
            "authority": {"source_type": "approved_spec", "decision_status": "draft"},
            "locator": "spec.md#context", "inclusion_reason": "Defines the required concept.",
            "raw_artifact_ref": {"digest": "d" * 64, "media_type": "text/plain", "byte_length": 3},
        })
        records = []
        for record in self.snapshot.records:
            if record.id == "CONCEPT-P3":
                body = json_value(record.body)
                body["source_refs"] = [source.reference().to_mapping()]
                record = CanonicalRecord(record.id, record.revision, record.kind, record.schema_version, body)
            records.append(record)
        snapshot = compile_planning_snapshot((*records, source), (), target_inputs={})
        packet = build_task_briefing(snapshot, "TASK-P3", revision_sha256="a" * 64)
        self.assertIn("SRC-CONTEXT", packet.required_record_ids)
        self.assertEqual(source.reference(), _source_records(snapshot, packet)["SRC-CONTEXT"].reference())

    def test_linked_journeys_add_transitive_scenarios_and_sources(self):
        from types import SimpleNamespace
        from ub_execute.context_bundle.context import _mandatory_closure

        def record(record_id, kind, **body):
            return SimpleNamespace(id=record_id, kind=kind, body=body)
        records = (record("task", "task", requirement_ids=["req-1"]),
                   record("req-1", "requirement", criterion_ids=["criterion-1"]),
                   record("criterion-1", "acceptance_criterion", requirement_ids=["req-1"]),
                   record("journey", "user_journey", requirement_ids=["req-1"], scenario_ids=["scenario"]),
                   record("scenario", "scenario", criterion_ids=["criterion-2"], source_refs=["source"]),
                   record("criterion-2", "acceptance_criterion", requirement_ids=["req-2"]),
                   record("req-2", "requirement", criterion_ids=["criterion-2"]),
                   record("source", "source"))
        snapshot = SimpleNamespace(records=records, manifest=SimpleNamespace(owners={}))
        found = _mandatory_closure(snapshot, records[0], {item.id: item for item in records})
        self.assertEqual({item.id for item in records}, set(found))

    def test_briefing_delivers_required_closure_in_stable_parts_and_exact_references(self):
        packet = build_task_briefing(self.snapshot, "TASK-P3", revision_sha256="b" * 64)

        self.assertEqual(tuple(f"part_{index}" for index in range(1, 9)), packet.part_names)
        self.assertEqual(
            {"TASK-P3", "REQ-P3", "AC-P3", "SC-P3", "SRC-P3", "CONCEPT-P3", "CONCEPT-SUPPORT"},
            {reference.id for reference in packet.record_refs},
        )
        self.assertTrue(packet.required_complete)
        self.assertEqual("lexical_only", packet.retrieval_mode)
        self.assertEqual(packet.packet_sha256, build_task_briefing(
            self.snapshot, "TASK-P3", revision_sha256="b" * 64,
        ).packet_sha256)

    def test_required_context_overflow_has_stable_continuation_pages(self):
        policy = ContextDeliveryPolicyV1(page_bytes=1800, max_pages=16)
        first = build_task_briefing(
            self.snapshot, "TASK-P3", revision_sha256="b" * 64, policy=policy,
        )

        self.assertGreater(len(first.pages), 1)
        self.assertTrue(first.overflow)
        self.assertEqual(tuple(range(len(first.pages))), tuple(page.index for page in first.pages))
        self.assertTrue(all(page.continuation_token for page in first.pages[:-1]))
        self.assertIsNone(first.pages[-1].continuation_token)
        self.assertEqual(first.packet_sha256, build_task_briefing(
            self.snapshot, "TASK-P3", revision_sha256="b" * 64, policy=policy,
        ).packet_sha256)
        if first.total_pages > len(first.pages):
            continued = continue_task_briefing(
                self.snapshot, "TASK-P3", revision_sha256="b" * 64,
                packet_sha256=first.packet_sha256, page_index=len(first.pages), policy=policy,
            )
            self.assertEqual(len(first.pages), continued.index)

    def test_exact_read_checks_the_complete_reference_and_readiness_keeps_semantic_gate(self):
        packet = build_task_briefing(self.snapshot, "TASK-P3", revision_sha256="b" * 64)
        reference = next(item for item in packet.record_refs if item.id == "REQ-P3")
        self.assertEqual("REQ-P3", exact_context_read(self.snapshot, reference).id)
        forged = type(reference)(reference.id, reference.revision, reference.kind,
                                 reference.schema_version, "f" * 64)
        with self.assertRaisesRegex(ValidationError, "exact pinned reference"):
            exact_context_read(self.snapshot, forged)
        with tempfile.TemporaryDirectory() as directory:
            history = RuntimeHistory(BundleStore(Path(directory) / "history.sqlite3"), "context:test")
            readiness = context_readiness(
                packet, history=history, semantic_required=True, semantic_state="unavailable",
            )
            self.assertFalse(readiness.ready)
            self.assertIn("semantic_retrieval:unavailable", readiness.blockers)
            for page in packet.pages:
                record_context_page_supplied(history, packet, page)
            readiness = context_readiness(
                packet, history=history, semantic_required=False, semantic_state="unavailable",
            )
            self.assertEqual(tuple(range(packet.total_pages)), readiness.delivered_page_indexes)

    def test_search_is_snapshot_scoped_and_labels_lexical_results(self):
        result = context_search(self.snapshot, "reviewer full task context")

        self.assertEqual("lexical_only", result.mode)
        self.assertTrue(result.results)
        self.assertTrue(all(item.reference.id in {record.id for record in self.snapshot.records}
                            for item in result.results))


class ExecutionBudgetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = BundleStore(Path(self.temp.name) / "runtime.sqlite3")
        self.policy = ExecutionPolicyV1(
            policy_sha256="c" * 64, task_attempt_ceiling=5, initial_cycles=3,
            recovery_cycles=2, implementation_slots=2, reviewer_slots=5,
            mutation_slots=2, embedding_workers=1,
        )
        self.ledger = ExecutionBudgetLedger(self.store, "execution:budget", self.policy, _RecoveryAuthority())

    def test_concurrent_reservations_cannot_spend_the_same_slot_and_release_is_idempotent(self):
        first = self.ledger.reserve("implementation", "reservation-1", owner="agent-1")
        second = self.ledger.reserve("implementation", "reservation-2", owner="agent-2")
        with self.assertRaisesRegex(ConcurrentWriteError, "capacity"):
            self.ledger.reserve("implementation", "reservation-3", owner="agent-3")
        self.assertTrue(self.ledger.release(first.reservation_id, "release-1"))
        self.assertTrue(self.ledger.release(first.reservation_id, "release-1"))
        third = self.ledger.reserve("implementation", "reservation-3", owner="agent-3")
        self.assertEqual("agent-3", third.owner)
        self.assertEqual(2, self.ledger.state().active_reservations["implementation"])

    def test_cycle_consumption_survives_reassignment_and_caps_recovery_at_five(self):
        for number in range(1, 4):
            self.ledger.consume_candidate_cycle(
                logical_task_id="TASK-LINEAGE", cycle_id=f"cycle-{number}",
                candidate_sha256=str(number) * 64, diagnosis_sha256=None,
            )
        admission = RecoveryCycleAdmission(
            logical_task_id="TASK-LINEAGE", diagnosis_sha256="d" * 64,
            independent_diagnosis_ref="review:diagnosis-1", independent_reviewer_id="reviewer-1",
            candidate_author_id="agent-1", authority_ref="authority:recovery-1",
        )
        self.ledger.consume_recovery_cycle(
            admission, candidate_sha256="4" * 64, idempotency_key="recovery-4",
        )
        self.ledger.consume_recovery_cycle(
            admission, candidate_sha256="5" * 64, idempotency_key="recovery-5",
        )
        state = self.ledger.state()
        self.assertEqual(5, state.cycles_by_logical_task["TASK-LINEAGE"])
        with self.assertRaisesRegex(ConcurrentWriteError, "recovery cycle or existing attempt ceiling"):
            self.ledger.consume_recovery_cycle(
                admission, candidate_sha256="6" * 64, idempotency_key="recovery-6",
            )

    def test_recovery_cycle_rejects_self_review_and_unknown_resource_meters(self):
        with self.assertRaisesRegex(ValidationError, "independent reviewer"):
            RecoveryCycleAdmission(
                logical_task_id="TASK-LINEAGE", diagnosis_sha256="d" * 64,
                independent_diagnosis_ref="review:diagnosis-1", independent_reviewer_id="agent-1",
                candidate_author_id="agent-1", authority_ref="authority:recovery-1",
            )
        with self.assertRaisesRegex(ValidationError, "cannot claim a hard ceiling"):
            ExecutionPolicyV1(
                policy_sha256="c" * 64, task_attempt_ceiling=5, initial_cycles=3,
                recovery_cycles=2, implementation_slots=2, reviewer_slots=5,
                mutation_slots=2, embedding_workers=1, hard_memory_bytes=0,
            )

    def test_recovery_retry_preserves_original_ordinal_after_later_cycles(self):
        admission = RecoveryCycleAdmission(
            logical_task_id="TASK-LINEAGE", diagnosis_sha256="d" * 64,
            independent_diagnosis_ref="review:diagnosis-1", independent_reviewer_id="reviewer-1",
            candidate_author_id="agent-1", authority_ref="authority:recovery-1",
        )
        first = self.ledger.consume_recovery_cycle(admission, candidate_sha256="4" * 64, idempotency_key="recovery-4")
        self.ledger.consume_recovery_cycle(admission, candidate_sha256="5" * 64, idempotency_key="recovery-5")
        self.assertEqual(first, self.ledger.consume_recovery_cycle(
            admission, candidate_sha256="4" * 64, idempotency_key="recovery-4"))
        self.assertEqual(2, self.ledger.state().recovery_cycles_by_logical_task["TASK-LINEAGE"])
        with self.assertRaises(ConcurrentWriteError):
            self.ledger.consume_recovery_cycle(admission, candidate_sha256="6" * 64, idempotency_key="recovery-4")

    def test_concurrent_recovery_cannot_commit_a_stale_ordinal(self):
        admission = RecoveryCycleAdmission(
            logical_task_id="TASK-LINEAGE", diagnosis_sha256="d" * 64,
            independent_diagnosis_ref="review:diagnosis-1", independent_reviewer_id="reviewer-1",
            candidate_author_id="agent-1", authority_ref="authority:recovery-1",
        )
        other = ExecutionBudgetLedger(self.store, "execution:budget", self.policy, _RecoveryAuthority())

        class RacingAuthority:
            def admit_recovery_cycle(inner_self, request):
                other.consume_recovery_cycle(request, candidate_sha256="4" * 64, idempotency_key="other-cycle")
                return _RecoveryLease(request)

        self.ledger.recovery_authority = RacingAuthority()
        with self.assertRaisesRegex(ConcurrentWriteError, "sequence changed"):
            self.ledger.consume_recovery_cycle(admission, candidate_sha256="5" * 64, idempotency_key="outer-cycle")
        self.assertEqual(1, self.ledger.state().recovery_cycles_by_logical_task["TASK-LINEAGE"])
        self.ledger.recovery_authority = _RecoveryAuthority()
        self.ledger.consume_recovery_cycle(admission, candidate_sha256="5" * 64, idempotency_key="outer-cycle")
        self.assertEqual(2, self.ledger.state().recovery_cycles_by_logical_task["TASK-LINEAGE"])

    def test_recovery_cycles_do_not_raise_the_existing_task_attempt_cap(self):
        capped = ExecutionBudgetLedger(
            self.store, "execution:existing-cap",
            replace(self.policy, task_attempt_ceiling=3), _RecoveryAuthority(),
        )
        for number in range(1, 4):
            capped.consume_candidate_cycle(
                logical_task_id="TASK-CAPPED", cycle_id=f"cycle-{number}",
                candidate_sha256=str(number) * 64, diagnosis_sha256=None,
            )
        admission = RecoveryCycleAdmission(
            logical_task_id="TASK-CAPPED", diagnosis_sha256="d" * 64,
            independent_diagnosis_ref="review:diagnosis-1", independent_reviewer_id="reviewer-1",
            candidate_author_id="agent-1", authority_ref="authority:recovery-1",
        )
        with self.assertRaisesRegex(ConcurrentWriteError, "existing attempt ceiling"):
            capped.consume_recovery_cycle(
                admission, candidate_sha256="4" * 64, idempotency_key="capped-recovery",
            )


class TaskMapTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = _snapshot()
        self.task_map = TaskMapRevisionV1.from_snapshot(
            self.snapshot, implementation_area_paths=("src/ub_execute/context_bundle", "tests"),
        )

    def test_task_map_preserves_compact_and_exact_reference_ids(self):
        from ub_execute.context_bundle.identity import json_value

        criterion = next(record for record in self.snapshot.records if record.id == "AC-P3")
        records = []
        for record in self.snapshot.records:
            if record.kind == "task":
                body = json_value(record.body)
                body.update(requirement_ids=[{"id": "REQ-P3", "revision": 1}],
                            criterion_ids=[criterion.reference().to_mapping()],
                            checks=["unit", {"id": "untrusted", "extra": "unreviewed"}],
                            change_paths=[{"id": "not-a-path"}, "tests/test_context.py"])
                record = CanonicalRecord(record.id, record.revision, record.kind, record.schema_version, body)
            records.append(record)
        snapshot = compile_planning_snapshot(records, (), target_inputs={})
        task_map = TaskMapRevisionV1.from_snapshot(snapshot, implementation_area_paths=("tests",))
        task = task_map.tasks[0]
        self.assertEqual(("REQ-P3",), task.requirement_ids)
        self.assertEqual(("AC-P3",), task.criterion_ids)
        self.assertEqual(("unit",), task.checks)
        self.assertEqual(("tests/test_context.py",), task.paths)

    def test_task_map_amendment_preserves_criteria_lineage_and_publishes_sha_link(self):
        amendment = TaskMapAmendmentV1.create(
            expected_revision=self.task_map.revision,
            expected_sha256=self.task_map.map_sha256,
            proposer_id="orchestrator-1", task_id="TASK-P3", requirement_ids=("REQ-P3",),
            criterion_ids=("AC-P3",), reason="Add a required test fixture.",
            necessity_evidence=("finding:F-1",),
            added_paths=("tests/test_bundle_context.py",),
            operation_types=("add_test",),
        )
        following = self.task_map.propose(amendment)
        with self.assertRaisesRegex(ConcurrentWriteError, "active lease"):
            self.task_map.propose(amendment, active_leases=("TASK-P3",))

        self.assertEqual(self.task_map.map_sha256, following.parent_sha256)
        self.assertEqual(self.task_map.revision + 1, following.revision)
        self.assertEqual(self.task_map.criterion_owners, following.criterion_owners)
        self.assertEqual(self.task_map.tasks[0].lineage_id, following.tasks[0].lineage_id)

    def test_task_map_rejects_out_of_area_scope_stale_revision_and_gate_weakening(self):
        request = TaskMapAmendmentV1.create(
            expected_revision=self.task_map.revision, expected_sha256=self.task_map.map_sha256,
            proposer_id="orchestrator-1", task_id="TASK-P3", requirement_ids=("REQ-P3",),
            criterion_ids=("AC-P3",), reason="Add a fixture.",
            necessity_evidence=("finding:F-1",), added_paths=("src/secret.py",),
            operation_types=("add_test",),
        )
        with self.assertRaisesRegex(ValidationError, "outside the declared implementation area"):
            self.task_map.propose(request)
        with self.assertRaisesRegex(ConcurrentWriteError, "current map revision"):
            self.task_map.propose(TaskMapAmendmentV1.create(
                expected_revision=8, expected_sha256=self.task_map.map_sha256,
                proposer_id="orchestrator-1", task_id="TASK-P3", requirement_ids=("REQ-P3",),
                criterion_ids=("AC-P3",), reason="Add a fixture.",
                necessity_evidence=("finding:F-1",), added_paths=("tests/test_x.py",),
                operation_types=("add_test",),
            ))
        with self.assertRaisesRegex(ValidationError, "cannot remove acceptance coverage"):
            self.task_map.propose(TaskMapAmendmentV1.create(
                expected_revision=self.task_map.revision, expected_sha256=self.task_map.map_sha256,
                proposer_id="orchestrator-1", task_id="TASK-P3", requirement_ids=("REQ-P3",),
                criterion_ids=("AC-P3",), reason="Reduce work.", necessity_evidence=("finding:F-1",),
                added_paths=(), operation_types=("add_test",),
                updated_tasks=(replace(self.task_map.tasks[0], criterion_ids=()),),
            ))

    def test_material_adjustment_requires_distinct_review_and_conflicting_lease_blocks(self):
        request = TaskMapAmendmentV1.create(
            expected_revision=self.task_map.revision, expected_sha256=self.task_map.map_sha256,
            proposer_id="orchestrator-1", task_id="TASK-P3", requirement_ids=("REQ-P3",), criterion_ids=("AC-P3",),
            reason="Change an internal shared contract.", necessity_evidence=("finding:F-2",),
            added_paths=("src/ub_execute/context_bundle/new_contract.py",),
            operation_types=("shared_contract",),
        )
        with self.assertRaisesRegex(ValidationError, "independent review"):
            self.task_map.propose(request)
        reviewed = TaskMapAmendmentV1.create(
            expected_revision=self.task_map.revision, expected_sha256=self.task_map.map_sha256,
            proposer_id="orchestrator-1", task_id="TASK-P3", requirement_ids=("REQ-P3",),
            criterion_ids=("AC-P3",), reason="Change an internal shared contract.",
            necessity_evidence=("finding:F-2",),
            added_paths=("src/ub_execute/context_bundle/new_contract.py",),
            operation_types=("shared_contract",), independent_review_ref="review:independent-1",
            independent_reviewer_id="reviewer-1",
        )
        with self.assertRaisesRegex(ConcurrentWriteError, "active lease"):
            self.task_map.propose(reviewed, active_leases=("src/ub_execute/context_bundle/new_contract.py",))

    def test_task_map_rejects_cycles_and_preserves_attempt_consumption(self):
        task = self.task_map.tasks[0]
        prerequisite = TaskMapTaskV1(
            "TASK-PREREQUISITE", task.lineage_id, task.owner, (), (), (task.task_id,),
            ("tests/test_bundle_execution.py",), (),
        )
        amendment = TaskMapAmendmentV1.create(
            expected_revision=self.task_map.revision, expected_sha256=self.task_map.map_sha256,
            proposer_id="orchestrator-1", task_id=task.task_id,
            requirement_ids=("REQ-P3",), criterion_ids=("AC-P3",),
            reason="Add a prerequisite under the same logical task lineage.",
            necessity_evidence=("finding:F-3",), added_paths=("tests/test_bundle_execution.py",),
            operation_types=("private_wiring",),
            updated_tasks=(replace(task, depends_on=(prerequisite.task_id,)),),
            new_tasks=(prerequisite,),
        )
        with self.assertRaisesRegex(ValidationError, "cycle"):
            self.task_map.propose(amendment)
        with self.assertRaisesRegex(ValidationError, "consumed attempts"):
            self.task_map.propose(TaskMapAmendmentV1.create(
                expected_revision=self.task_map.revision, expected_sha256=self.task_map.map_sha256,
                proposer_id="orchestrator-1", task_id=task.task_id,
                requirement_ids=("REQ-P3",), criterion_ids=("AC-P3",),
                reason="Reassign a pending task.", necessity_evidence=("finding:F-4",),
                added_paths=(), operation_types=("private_wiring",),
                updated_tasks=(replace(task, attempts_consumed=1),),
            ))

    def test_task_map_publication_keeps_full_sha_linked_amendment_history(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        store = BundleStore(Path(self.temp.name) / "history.sqlite3")
        amendment = TaskMapAmendmentV1.create(
            expected_revision=self.task_map.revision, expected_sha256=self.task_map.map_sha256,
            proposer_id="orchestrator-1", task_id="TASK-P3", requirement_ids=("REQ-P3",),
            criterion_ids=("AC-P3",), reason="Add a required test fixture.",
            necessity_evidence=("finding:F-1",), added_paths=("tests/test_bundle_context.py",),
            operation_types=("add_test",),
        )
        candidate = self.task_map.propose(amendment)
        authority = _TaskMapAuthority(amendment)
        revision = publish_task_map_amendment(
            self.task_map, amendment, candidate, store=store, stream="task-map:test",
            expected_event_revision=0, authority=authority, idempotency_key="map-amendment-1",
        )
        event = store.events("task-map:test")[0]

        self.assertEqual(1, revision)
        self.assertEqual(amendment.amendment_sha256, event["payload"]["amendment_sha256"])
        self.assertEqual("finding:F-1", event["payload"]["amendment"]["necessity_evidence"][0])
        self.assertEqual(candidate.map_sha256, event["payload"]["candidate_map_sha256"])
        replayed, head = replay_task_map(self.task_map, store=store, stream="task-map:test")
        self.assertEqual(candidate, replayed)
        self.assertEqual(1, head.revision)
        next_amendment = TaskMapAmendmentV1.create(
            expected_revision=candidate.revision, expected_sha256=candidate.map_sha256,
            proposer_id="orchestrator-1", task_id="TASK-P3", requirement_ids=("REQ-P3",),
            criterion_ids=("AC-P3",), reason="Add another test.", necessity_evidence=("finding:F-2",),
            added_paths=("tests/test_other.py",), operation_types=("add_test",))
        next_map = candidate.propose(next_amendment)
        publish_task_map_amendment(candidate, next_amendment, next_map, store=store, stream="task-map:test",
                                   expected_event_revision=1, authority=_TaskMapAuthority(next_amendment),
                                   idempotency_key="map-amendment-2")
        replayed, head = replay_task_map(self.task_map, store=store, stream="task-map:test")
        self.assertEqual(next_map, replayed)
        self.assertEqual(2, head.revision)
        self.assertEqual((self.task_map, None), replay_task_map(
            self.task_map, store=store, stream="task-map:empty"))
        RuntimeHistory(store, "task-map:unknown").append(
            "runtime_initialized", {}, expected_revision=0, idempotency_key="unknown-map-event")
        with self.assertRaisesRegex(ValidationError, "unsupported event"):
            replay_task_map(self.task_map, store=store, stream="task-map:unknown")
        import copy
        altered = copy.deepcopy(event["payload"])
        altered["amendment"]["reason"] = "A different reason."
        RuntimeHistory(store, "task-map:altered").append(
            "task_map_amended", altered, expected_revision=0, idempotency_key="altered-amendment")
        with self.assertRaisesRegex(ValidationError, "does not match its identity"):
            replay_task_map(self.task_map, store=store, stream="task-map:altered")
        bad = dict(event["payload"])
        bad["prior_map_sha256"] = "0" * 64
        RuntimeHistory(store, "task-map:test").append(
            "task_map_amended", bad, expected_revision=2, idempotency_key="corrupt-successor")
        with self.assertRaisesRegex(ValidationError, "current map"):
            replay_task_map(self.task_map, store=store, stream="task-map:test")

    def test_authenticated_task_map_publication_and_replay_require_current_receipt(self):
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.errors import AuthorityError
        from ub_execute.context_bundle.identity import classification_target_sha256_for
        from ub_execute.context_bundle.task_map import (_amendment_body, _task_map_body,
            publish_authenticated_task_map_amendment, replay_authenticated_task_map)

        fixture = AtomicAuthorityTransitionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        amendment = TaskMapAmendmentV1.create(
            expected_revision=0, expected_sha256=self.task_map.map_sha256,
            proposer_id="host:user-42", task_id="TASK-P3", requirement_ids=("REQ-P3",),
            criterion_ids=("AC-P3",), reason="Add a fixture.", necessity_evidence=("finding:F-1",),
            added_paths=("tests/new_fixture.py",), operation_types=("add_test",))
        candidate = self.task_map.propose(amendment)
        base = fixture._target("context_task_map_amend")
        ref = next(record for record in self.snapshot.records if record.id == "TASK-P3").reference()
        target = replace(base, target_record_ref=ref, scope=("context:task-map:" + candidate.map_sha256,),
            classification_target_sha256=classification_target_sha256_for(
                ref, base.source_record_refs, base.graph_binding_sha256, base.policy_sha256,
                base.prior_manifest_sha256, base.classification_context))
        receipt = fixture._receipt(target, "receipt-map-amendment")
        payload = {"schema": "task-map-amendment-v1", "prior_map_sha256": self.task_map.map_sha256,
                   "candidate_map_sha256": candidate.map_sha256, "amendment_sha256": amendment.amendment_sha256,
                   "principal_id": "host:user-42", "issuer": "test-host",
                   "amendment": _amendment_body(amendment), "candidate": _task_map_body(candidate)}
        receipt["operation_sha256"] = authority_operation_sha256(target, "task_map_amended", payload)
        kwargs = dict(verifier=fixture.authority, stream=target.workflow_stream, target=target, receipt=receipt,
                      idempotency_key="authenticated-map", active_leases=(), precommit_check=lambda: True)
        with self.assertRaises(AuthorityError):
            publish_authenticated_task_map_amendment(
                self.task_map, amendment, **{**kwargs, "stream": "task-map:other"})
        material = TaskMapAmendmentV1.create(
            expected_revision=0, expected_sha256=self.task_map.map_sha256,
            proposer_id="host:user-42", task_id="TASK-P3", requirement_ids=("REQ-P3",),
            criterion_ids=("AC-P3",), reason="Change an interface.", necessity_evidence=("finding:F-2",),
            added_paths=("tests/new_fixture.py",), operation_types=("public_interface",),
            independent_review_ref="review:1", independent_reviewer_id="reviewer-1")
        with self.assertRaisesRegex(AuthorityError, "verified review authority"):
            publish_authenticated_task_map_amendment(self.task_map, material, **kwargs)
        disguised = replace(amendment, updated_tasks=(replace(self.task_map.tasks[0], checks=("different",)),))
        with self.assertRaisesRegex(AuthorityError, "verified review authority"):
            publish_authenticated_task_map_amendment(self.task_map, disguised, **kwargs)
        with self.assertRaises(AuthorityError):
            publish_authenticated_task_map_amendment(
                self.task_map, amendment, **{**kwargs, "precommit_check": lambda: False})
        self.assertIsNone(fixture.store.read_head(target.workflow_stream))
        saved, result = publish_authenticated_task_map_amendment(self.task_map, amendment, **kwargs)
        self.assertEqual(candidate, saved)
        self.assertEqual(1, result.event.revision)
        repeated, retry = publish_authenticated_task_map_amendment(self.task_map, amendment, **kwargs)
        self.assertEqual(candidate, repeated)
        self.assertTrue(retry.replayed)
        with self.assertRaises(AuthorityError):
            publish_authenticated_task_map_amendment(self.task_map, amendment,
                **{**kwargs, "receipt": {**receipt, "host_signature": "changed"}})
        replayed, head = replay_authenticated_task_map(
            self.task_map, verifier=fixture.authority, stream=target.workflow_stream)
        self.assertEqual(candidate, replayed)
        self.assertEqual(1, head.revision)
        later = TaskMapAmendmentV1.create(
            expected_revision=1, expected_sha256=candidate.map_sha256,
            proposer_id="host:user-42", task_id="TASK-P3", requirement_ids=("REQ-P3",),
            criterion_ids=("AC-P3",), reason="Add another fixture.", necessity_evidence=("finding:F-2",),
            added_paths=("tests/later.py",), operation_types=("add_test",))
        later_candidate = candidate.propose(later)
        later_target = replace(target, scope=("context:task-map:" + later_candidate.map_sha256,),
                               expected_parent_revision=1, expected_state_head_sha256=head.digest)
        later_payload = {"schema": "task-map-amendment-v1", "prior_map_sha256": candidate.map_sha256,
                         "candidate_map_sha256": later_candidate.map_sha256, "amendment_sha256": later.amendment_sha256,
                         "principal_id": "host:user-42", "issuer": "test-host",
                         "amendment": _amendment_body(later), "candidate": _task_map_body(later_candidate)}
        later_receipt = fixture._receipt(later_target, "receipt-map-later")
        later_receipt["operation_sha256"] = authority_operation_sha256(later_target, "task_map_amended", later_payload)
        publish_authenticated_task_map_amendment(self.task_map, later, verifier=fixture.authority,
            stream=target.workflow_stream, target=later_target, receipt=later_receipt,
            idempotency_key="authenticated-map-later", active_leases=(), precommit_check=lambda: True)
        old_candidate, old_retry = publish_authenticated_task_map_amendment(self.task_map, amendment, **kwargs)
        self.assertEqual(candidate, old_candidate)
        self.assertTrue(old_retry.replayed)
        rows = fixture.store.bounded_authority_transitions(
            target.workflow_stream, max_rows=4096, max_bytes=64 * 1024 * 1024)
        with patch.object(fixture.store, "bounded_authority_transitions", return_value=rows + rows):
            with self.assertRaises(AuthorityError):
                replay_authenticated_task_map(self.task_map, verifier=fixture.authority,
                                              stream=target.workflow_stream)
        publish_task_map_amendment(self.task_map, amendment, candidate, store=fixture.store,
            stream="task-map:legacy", expected_event_revision=0, authority=_TaskMapAuthority(amendment),
            idempotency_key="legacy-map")
        with self.assertRaises(AuthorityError):
            replay_authenticated_task_map(self.task_map, verifier=fixture.authority, stream="task-map:legacy")
        fixture.authority.revoke(receipt["receipt_id"])
        with self.assertRaises(AuthorityError):
            replay_authenticated_task_map(self.task_map, verifier=fixture.authority, stream=target.workflow_stream)


class BoundedWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = BundleStore(Path(self.temp.name) / "runtime.sqlite3")
        self.history = RuntimeHistory(self.store, "execution:worker")
        self.admission = _WorkerAdmission()

    def test_transient_retries_repeat_preflight_and_preserve_every_execution(self):
        executions, preflights, delays = [], [], []

        def worker(operation_id, attempt):
            executions.append((operation_id, attempt))
            if attempt < 3:
                raise TransientWorkerFailure("service busy")
            return "passed"

        result = run_bounded_worker(
            "operation-1", worker, preflight=lambda: preflights.append("checked"),
            sleep=delays.append, cancelled=lambda: False, history=self.history,
            operation_sha256="e" * 64, admission=self.admission,
        )

        self.assertEqual("passed", result.status)
        self.assertEqual([("operation-1", 1), ("operation-1", 2), ("operation-1", 3)], executions)
        self.assertEqual(3, len(preflights))
        self.assertEqual([2, 10], delays)
        self.assertEqual(3, len(result.outcomes))

    def test_worker_does_not_retry_acceptance_uncertainty_or_cancelled_delays(self):
        attempts = []
        delays = []
        with self.assertRaisesRegex(PermanentWorkerFailure, "acceptance failure"):
            run_bounded_worker(
                "acceptance", lambda *_: (_ for _ in ()).throw(PermanentWorkerFailure("acceptance failure")),
                preflight=lambda: None, sleep=delays.append, cancelled=lambda: False,
                history=self.history, operation_sha256="f" * 64, admission=self.admission,
            )
        with self.assertRaisesRegex(ValidationError, "side effects are uncertain"):
            run_bounded_worker(
                "uncertain", lambda *_: (_ for _ in ()).throw(TransientWorkerFailure(
                    "lost result", side_effect_state="uncertain",
                )), preflight=lambda: None, sleep=delays.append, cancelled=lambda: False,
                history=self.history, operation_sha256="a" * 64, admission=self.admission,
            )
        with self.assertRaises(CancellationRequested):
            cancellation_states = iter((False, False, False, False, True))
            run_bounded_worker(
                "cancel-delay", lambda *_: (_ for _ in ()).throw(TransientWorkerFailure("busy")),
                preflight=lambda: attempts.append("checked"), sleep=delays.append,
                cancelled=lambda: next(cancellation_states), history=self.history,
                operation_sha256="b" * 64, admission=self.admission,
            )
        self.assertEqual([2], delays)
        self.assertEqual(["checked"], attempts)

    def test_worker_cannot_pass_after_cancellation_or_deadline(self):
        cancelled = {"value": False}

        def cancel_during_work(*_args):
            cancelled["value"] = True
            return "late-result"

        with self.assertRaises(CancellationRequested):
            run_bounded_worker("cancel-after-start", cancel_during_work, preflight=lambda: None,
                sleep=lambda _: None, cancelled=lambda: cancelled["value"], history=self.history,
                operation_sha256="1" * 64, admission=self.admission)

        clock = {"value": 0}

        def finish_late(*_args):
            clock["value"] = 10
            return "late-result"

        with self.assertRaises(PermanentWorkerFailure):
            run_bounded_worker("deadline-after-start", finish_late, preflight=lambda: None,
                sleep=lambda _: None, cancelled=lambda: False, history=self.history,
                operation_sha256="2" * 64, admission=self.admission,
                deadline_seconds=5, monotonic=lambda: clock["value"])
        head = self.store.read_head(self.history.stream)
        outcomes = [event.payload for event in self.history.traverse(target_revision=head.revision).events
                    if event.event_type == "worker_execution_outcome"]
        self.assertEqual(["cancelled", "failed"], [item["status"] for item in outcomes])

    def test_cancelled_preflight_does_not_start_worker(self):
        cancelled = {"value": False}
        with self.assertRaises(CancellationRequested):
            run_bounded_worker("cancel-preflight", lambda *_: self.fail("worker must not start"),
                preflight=lambda: cancelled.update(value=True), sleep=lambda _: None,
                cancelled=lambda: cancelled["value"], history=self.history,
                operation_sha256="3" * 64, admission=self.admission)
        self.assertIsNone(self.store.read_head(self.history.stream))

    def test_terminal_failure_replay_returns_events_and_nonfinite_deadlines_are_rejected(self):
        run_args = {
            "preflight": lambda: None, "sleep": lambda _: None,
            "cancelled": lambda: False, "history": self.history,
            "operation_sha256": "c" * 64, "admission": self.admission,
        }
        with self.assertRaises(PermanentWorkerFailure):
            run_bounded_worker(
                "terminal", lambda *_: (_ for _ in ()).throw(PermanentWorkerFailure("permanent")),
                **run_args,
            )
        replay = run_bounded_worker("terminal", lambda *_: self.fail("terminal failures must not rerun"),
                                    **run_args)
        self.assertEqual("failed", replay.status)
        self.assertEqual(1, replay.attempts)
        self.assertEqual("PermanentWorkerFailure", replay.outcomes[0].error_type)

        for deadline in (math.nan, math.inf, -math.inf):
            with self.subTest(deadline=deadline), self.assertRaisesRegex(ValidationError, "positive finite"):
                run_bounded_worker(
                    "invalid-deadline", lambda *_: None, **{**run_args, "deadline_seconds": deadline},
                )

    def test_exact_operation_retry_replays_result_and_rejects_changed_inputs(self):
        calls = []
        run_args = {
            "preflight": lambda: None, "sleep": lambda _: None,
            "cancelled": lambda: False, "history": self.history,
            "operation_sha256": "d" * 64, "admission": self.admission,
        }
        first = run_bounded_worker("stable-operation", lambda *_: calls.append("ran") or "passed", **run_args)
        second = run_bounded_worker("stable-operation", lambda *_: calls.append("replayed") or "changed", **run_args)

        self.assertEqual("passed", first.value)
        self.assertEqual("passed", second.value)
        self.assertEqual(["ran"], calls)
        with self.assertRaisesRegex(ConcurrentWriteError, "changed inputs"):
            run_bounded_worker(
                "stable-operation", lambda *_: calls.append("changed"),
                **{**run_args, "operation_sha256": "e" * 64},
            )

    def test_interrupted_started_execution_blocks_replay_until_reconciliation(self):
        self.history.append(
            "worker_execution_started",
            {"schema": "worker-execution-v1", "operation_id": "interrupted",
             "operation_sha256": "f" * 64, "attempt": 1, "status": "started"},
            expected_revision=0, idempotency_key="worker:interrupted:1:start",
        )
        with self.assertRaisesRegex(ValidationError, "state is uncertain"):
            run_bounded_worker(
                "interrupted", lambda *_: self.fail("uncertain command must not replay"),
                preflight=lambda: None, sleep=lambda _: None, cancelled=lambda: False,
                history=self.history, operation_sha256="f" * 64, admission=self.admission,
            )


if __name__ == "__main__":
    unittest.main()


class _RecoveryLease:
    def __init__(self, request):
        self.request_sha256 = request.request_sha256
        self.principal_id = "reviewer-1"
        self.issuer = "test-host"

    def valid(self):
        return True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _RecoveryAuthority:
    def admit_recovery_cycle(self, request):
        return _RecoveryLease(request)


class _WorkerLease:
    def __init__(self, operation_id, operation_sha256):
        self.request_sha256 = context_identity_sha256("review_content", {
            "operation_id": operation_id, "operation_sha256": operation_sha256,
        })
        self.lease_id = "worker-lease-1"

    def valid(self):
        return True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _WorkerAdmission:
    def admit_worker(self, operation_id, operation_sha256):
        return _WorkerLease(operation_id, operation_sha256)


class _TaskMapLease:
    def __init__(self, amendment):
        self.request_sha256 = amendment.amendment_sha256
        self.principal_id = amendment.proposer_id
        self.issuer = "test-host"

    def valid(self):
        return True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _TaskMapAuthority:
    def __init__(self, amendment):
        self.amendment = amendment
        self.leases = {}

    def admit_task_map_amendment(self, amendment, candidate, operation_id):
        if amendment != self.amendment:
            raise AssertionError("Test admission received changed amendment input.")
        return self.leases.setdefault(operation_id, _TaskMapLease(amendment))
