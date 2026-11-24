"""Behavior tests for the source-bound P1 planning workflow."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

# Reuse the coordinator-approved overlay and receipt checks before package imports.
import test_bundle_core as _context_test_bootstrap  # noqa: F401

from ub_execute.context_bundle.contracts import PARENT_APPLICABILITY_V1_VERSION
from ub_execute.context_bundle.authority import AuthorityTarget, AuthorityVerifier
from ub_execute.context_bundle.errors import ValidationError
from ub_execute.context_bundle.identity import (
    CanonicalRecord, ClassificationContext, GraphEdge,
    classification_target_sha256_for, RecordRef,
    context_identity_sha256, json_value, target_snapshot_sha256,
    review_content_sha256,
)
from ub_execute.context_bundle.planning import (
    PARENT_APPLICABILITY_RULE,
    PARENT_APPLICABILITY_RULE_SHA256,
    PlanningArtifactPublisher,
    PlanningEventStore,
    compile_planning_snapshot,
    freeze_validation,
    prepare_freeze_approval,
    commit_planning_freeze,
    readiness_for,
    render_markdown,
)
from ub_execute.context_bundle.reviews import (
    PLANNING_REVIEW_ROLES,
    REVIEW_ROLES,
    ReviewAssignment,
    ReviewCheckpoint,
    ReviewReport,
    PlanningFinding,
    FindingDisposition,
    FindingReopening,
    FindingLifecycleState,
    ReviewConflict,
    apply_disposition,
)
from ub_execute.context_bundle.storage import BundleStore, ProfileArtifactBudgetV1


_ROLE_CHECKS = {
    "scope_intent_comprehension": ("source_authority", "requirement_coverage"),
    "implementation_integration": ("interface_consistency", "dependency_coverage"),
    "tests_acceptance": ("acceptance_coverage", "negative_case_coverage"),
    "security_privacy": ("trust_boundaries", "authorization_coverage"),
    "data_contracts_compatibility": ("provenance", "compatibility_coverage"),
}


def _concept(record_id="CONCEPT-1"):
    return CanonicalRecord(record_id, 1, "domain_concept", 1, {
        "meaning": "A named concept.", "examples": ["example"], "distinctions": [],
    })


def _raw_event_identity(event_type, revision, content_sha, body):
    """Encode the public planning event identity from its documented fields."""
    return context_identity_sha256("review_content", {
        "event_type": event_type,
        "planning_revision": revision,
        "review_content_sha256": content_sha,
        "body": body,
    })


def _raw_source_snapshot_payload(snapshot):
    """Build the stored source projection independently of P1's event encoder."""
    records = [{
        "id": item.id, "revision": item.revision, "kind": item.kind,
        "schema_version": item.schema_version, "body": json_value(item.body),
        "content_sha256": item.content_sha256,
    } for item in sorted(snapshot.records, key=lambda row: row.id)]
    foundation, inherited, manifest = snapshot.foundation, snapshot.inherited_applicability, snapshot.manifest
    rule = json_value(PARENT_APPLICABILITY_RULE)
    record_body = {
        "schema_version": "context-planning-v1", "records": records,
        "legacy_edges": [], "semantic_edges": [],
        "target_inputs": json_value(snapshot.target_inputs),
        "foundation_sha256": foundation.foundation_sha256,
        "parent_applicability_sha256": inherited.digest,
        "parent_applicability_rule_descriptor": rule,
        "parent_applicability_rule_id": rule["rule_id"],
        "parent_applicability_rule_sha256": PARENT_APPLICABILITY_RULE_SHA256,
        "resolved_obligation_manifest_v2_sha256": manifest.manifest_sha256,
        "p0_projection_policy_id": manifest.p0_policy_id,
        "p0_projection_policy_sha256": manifest.p0_policy_sha256,
        "p0_projection_policy": json_value(manifest.p0_policy),
        "prior_manifest_v1_sha256": foundation.generic_validation.obligations.digest,
        "record_set_sha256": foundation.record_set_sha256,
        "strict_graph_sha256": foundation.strict_graph_sha256,
        "target_snapshot_sha256": foundation.target_snapshot_sha256,
        "direct_applicability_v2_sha256": foundation.direct_applicability_v2.digest,
        "content_schema_sha256": foundation.content_completeness.registry_sha256,
        "content_completeness_sha256": foundation.content_completeness.digest,
        "relation_registry_sha256": foundation.strict_links.registry_sha256,
        "authority_snapshot_sha256": foundation.authority_snapshot_sha256,
        "authority_policy_sha256": foundation.authority_policy_sha256,
        "check_catalog_sha256": foundation.check_catalog_sha256,
        "coverage_inputs_sha256": foundation.coverage_inputs_sha256,
        "markdown_views": dict(snapshot.markdown),
    }
    return {
        "revision": snapshot.revision,
        "review_content_sha256": snapshot.review_content_sha256,
        "review_content_body": record_body,
        "records": records,
        "legacy_edges": [], "semantic_edges": [],
        "target_inputs": json_value(snapshot.target_inputs),
        "foundation_sha256": foundation.foundation_sha256,
        "parent_applicability_sha256": inherited.digest,
        "parent_applicability_rule_descriptor": rule,
        "parent_applicability_rule_sha256": record_body["parent_applicability_rule_sha256"],
        "p0_projection_policy": json_value(manifest.p0_policy),
        "p0_projection_policy_sha256": manifest.p0_policy_sha256,
        "resolved_obligation_manifest_v2_sha256": manifest.manifest_sha256,
        "prior_manifest_v1_sha256": foundation.generic_validation.obligations.digest,
        "markdown_views": dict(snapshot.markdown),
    }


def _raw_edge_mapping(edge):
    """Encode an edge from its public endpoints without using P1's event encoder."""
    return {
        "relation_schema_id": edge.relation_schema_id,
        "source": edge.source.to_mapping(),
        "target": edge.target.to_mapping(),
        "properties": json_value(edge.properties),
        "edge_sha256": edge.edge_sha256,
    }


def _raw_authority_target(snapshot, stream, *, action, parent_revision, parent_head, report_set_sha256):
    bundle_ref = RecordRef("BUNDLE-RAW", 1, "bundle", 1, snapshot.review_content_sha256)
    review_ref = RecordRef("REVIEW-RAW", 1, "review", 1, "f" * 64)
    graph_sha = snapshot.foundation.strict_graph_sha256
    policy_sha = "c" * 64
    context = ClassificationContext((), target_snapshot_sha256({}), "b" * 64,
                                    {}, parent_revision, parent_head)
    classification_sha = classification_target_sha256_for(
        bundle_ref, (), graph_sha, policy_sha,
        snapshot.foundation.generic_validation.obligations.digest, context,
    )
    return AuthorityTarget(
        action=action, workflow_stream=stream, target_record_ref=bundle_ref,
        source_record_refs=(), independent_intent_review_ref=review_ref,
        classification_target_sha256=classification_sha, graph_binding_sha256=graph_sha,
        prior_manifest_sha256=snapshot.foundation.generic_validation.obligations.digest,
        report_set_sha256=report_set_sha256, policy_sha256=policy_sha,
        scope=("planning:freeze" if action == "planning_freeze" else "planning:update",),
        expected_parent_revision=parent_revision, expected_state_head_sha256=parent_head,
        delegation_id="delegation-1", delegation_version=7,
        classification_context=context,
    )


def _commit_raw_planning_event(fixture, authority, target, *, event_type, revision,
                               content_sha, body, operation, principal_id=None,
                               principal_by_receipt=None):
    from ub_execute.context_bundle.authority import authority_operation_sha256

    payload = {
        "event_schema": "planning-event-v1", "event_type": event_type,
        "planning_revision": revision, "review_content_sha256": content_sha,
        "body": body,
    }
    payload["event_sha256"] = _raw_event_identity(event_type, revision, content_sha, body)
    receipt = fixture._receipt(target, operation + "-receipt")
    if principal_id is not None and principal_by_receipt is not None:
        principal_by_receipt[receipt["receipt_id"]] = principal_id
    receipt["operation_sha256"] = authority_operation_sha256(target, event_type, payload, ())
    return authority.commit_transition(
        receipt, target, idempotency_key=operation,
        event_type=event_type, payload=payload,
    )


def _raw_finding_mapping(finding):
    return {
        "finding_id": finding.finding_id, "role": finding.role,
        "reviewer_id": finding.reviewer_id, "summary": finding.summary,
        "severity": finding.severity, "affected_record_ids": list(finding.affected_record_ids),
        "criterion_ids": list(finding.criterion_ids), "evidence": list(finding.evidence),
        "closure_condition": finding.closure_condition,
        "content_sha256": finding.content_sha256, "state": finding.state,
        "linked_finding_ids": list(finding.linked_finding_ids),
    }


def _raw_report_mapping(report):
    return {
        "assignment_id": report.assignment_id, "role": report.role,
        "reviewer_id": report.reviewer_id, "reviewed_revision": report.reviewed_revision,
        "review_content_sha256": report.review_content_sha256,
        "rubric_complete": report.rubric_complete,
        "interpretation": report.interpretation, "evidence": list(report.evidence),
        "omissions": list(report.omissions),
        "findings": [_raw_finding_mapping(item) for item in report.findings],
        "report_sha256": report.report_sha256,
        "rubric_results": json_value(report.rubric_results),
        "inspected_artifact_sha256s": list(report.inspected_artifact_sha256s),
    }


def _raw_checkpoint_mapping(checkpoint):
    return {
        "checkpoint_id": checkpoint.checkpoint_id, "kind": checkpoint.kind,
        "revision": checkpoint.revision,
        "review_content_sha256": checkpoint.review_content_sha256,
        "candidate_author": checkpoint.candidate_author,
        "assignments": [{
            "role": item.role, "reviewer_id": item.reviewer_id,
            "assignment_id": item.assignment_id,
        } for item in checkpoint.assignments],
        "reports": [_raw_report_mapping(item) for item in checkpoint.reports],
    }


def _raw_disposition_mapping(disposition):
    return {
        "finding_id": disposition.finding_id, "disposition": disposition.disposition,
        "actor_id": disposition.actor_id, "evidence": list(disposition.evidence),
        "authority_ref": disposition.authority_ref,
        "input_sha256": disposition.input_sha256,
        "adjudicator_id": disposition.adjudicator_id,
        "event_sha256": disposition.event_sha256,
        "finding_sha256": disposition.finding_sha256,
        "duplicate_of": disposition.duplicate_of,
        "repair_author_id": disposition.repair_author_id,
    }


def _raw_reopening_mapping(reopening):
    return {
        "finding_id": reopening.finding_id,
        "prior_disposition_sha256": reopening.prior_disposition_sha256,
        "reason": reopening.reason, "evidence": list(reopening.evidence),
        "affected_gate_ids": list(reopening.affected_gate_ids),
        "event_sha256": reopening.event_sha256,
    }


class PlanningCompilationTests(unittest.TestCase):
    def test_public_compiler_defaults_and_markdown_heading_precedence(self):
        records = (_concept(),)
        omitted = compile_planning_snapshot(records, ())
        explicit_empty = compile_planning_snapshot(records, (), target_inputs={})
        explicit_revision = compile_planning_snapshot(records, (), target_inputs={}, revision=4)
        self.assertEqual(0, omitted.revision)
        self.assertEqual({}, dict(omitted.target_inputs))
        self.assertEqual({}, dict(explicit_empty.target_inputs))
        self.assertEqual(omitted.review_content_sha256, explicit_empty.review_content_sha256)
        self.assertEqual(4, explicit_revision.revision)

        titled = CanonicalRecord("HEADINGS", 1, "domain_concept", 1, {
            "meaning": "Stable meaning.", "examples": [], "distinctions": [],
            "title": "First heading", "goal": "Second heading",
            "observable_outcome": "Third heading",
        })
        rendered = render_markdown((titled,))
        self.assertTrue(rendered["domain_concept"].startswith("## First heading"))
        self.assertNotIn("## Second heading", rendered["domain_concept"])
        self.assertEqual(rendered, render_markdown((titled,)))
        for fields, expected in (
            ({"goal": "Goal fallback"}, "Goal fallback"),
            ({"observable_outcome": "Outcome fallback"}, "Outcome fallback"),
            ({}, "ID-FALLBACK"),
        ):
            record = CanonicalRecord(
                "ID-FALLBACK", 1, "domain_concept", 1,
                {"meaning": "Stable meaning.", "examples": [], "distinctions": [], **fields},
            )
            with self.subTest(heading_fields=fields):
                self.assertTrue(render_markdown((record,))["domain_concept"].startswith(
                    f"## {expected} {{#record-",
                ))

    def test_structured_headings_follow_canonical_record_identity(self):
        structured_first = CanonicalRecord("STRUCTURED-HEADING", 1, "domain_concept", 1, {
            "meaning": "A structured heading.", "examples": [], "distinctions": [],
            "title": {"b": "second", "a": "first"},
        })
        structured_second = CanonicalRecord("STRUCTURED-HEADING", 1, "domain_concept", 1, {
            "meaning": "A structured heading.", "examples": [], "distinctions": [],
            "title": {"a": "first", "b": "second"},
        })
        self.assertEqual(structured_first.content_sha256, structured_second.content_sha256)
        self.assertEqual(render_markdown((structured_first,)), render_markdown((structured_second,)))
        self.assertIn('`{"a":"first","b":"second"}`',
                      render_markdown((structured_first,))["domain_concept"])

    def test_markdown_integer_headings_follow_canonical_number_identity(self):
        integer = CanonicalRecord("NUMBER-HEADING", 1, "domain_concept", 1, {
            "meaning": "A numeric heading.", "examples": [], "distinctions": [], "title": 1,
        })
        integral_float = CanonicalRecord("NUMBER-HEADING", 1, "domain_concept", 1, {
            "meaning": "A numeric heading.", "examples": [], "distinctions": [], "title": 1.0,
        })
        self.assertEqual(integer.content_sha256, integral_float.content_sha256)
        self.assertEqual(render_markdown((integer,)), render_markdown((integral_float,)))
        self.assertRegex(render_markdown((integer,))["domain_concept"],
                         r"## 1 \{#record-[0-9a-f]{64}\}")

    def test_markdown_zero_headings_follow_canonical_number_identity(self):
        positive_zero = CanonicalRecord("ZERO-HEADING", 1, "domain_concept", 1, {
            "meaning": "A zero heading.", "examples": [], "distinctions": [], "title": 0,
        })
        negative_float_zero = CanonicalRecord("ZERO-HEADING", 1, "domain_concept", 1, {
            "meaning": "A zero heading.", "examples": [], "distinctions": [], "title": -0.0,
        })
        self.assertEqual(positive_zero.content_sha256, negative_float_zero.content_sha256)
        self.assertEqual(render_markdown((positive_zero,)), render_markdown((negative_float_zero,)))
        zero_markdown = render_markdown((negative_float_zero,))["domain_concept"]
        self.assertRegex(zero_markdown, r"## ZERO-HEADING \{#record-[0-9a-f]{64}\}")
        self.assertIn("- **title:** 0", zero_markdown)

    def test_snapshot_and_readiness_public_values_reject_bad_identity_states(self):
        snapshot = compile_planning_snapshot((_concept(),), (), target_inputs={})
        with self.assertRaisesRegex(ValidationError, "non-negative integer"):
            replace(snapshot, revision=-1)
        with self.assertRaisesRegex(ValidationError, "Markdown views"):
            replace(snapshot, markdown={})
        with self.assertRaisesRegex(ValidationError, "snapshot content"):
            replace(snapshot, target_inputs={"platform": "web"})
        with self.assertRaisesRegex(ValidationError, "known name"):
            from ub_execute.context_bundle.planning import ReadinessDimension
            ReadinessDimension("unknown", True)
        with self.assertRaisesRegex(ValidationError, "each separate dimension"):
            from ub_execute.context_bundle.planning import PlanningReadiness
            PlanningReadiness({})
        state_type = __import__(
            "ub_execute.context_bundle.planning", fromlist=["PlanningState"],
        ).PlanningState
        with self.assertRaisesRegex(ValidationError, "verified durable replay"):
            state_type("stream", 0, None, None, None, None, (), (), "a" * 64, False, None)

    def test_readiness_dimensions_reject_each_invalid_property_with_valid_controls(self):
        from ub_execute.context_bundle.planning import ReadinessDimension, PlanningReadiness, READINESS_DIMENSIONS

        valid = {name: ReadinessDimension(name, True) for name in READINESS_DIMENSIONS}
        self.assertTrue(PlanningReadiness(valid).ready)
        mismatched = dict(valid)
        first_key = next(iter(READINESS_DIMENSIONS))
        other_name = next(name for name in READINESS_DIMENSIONS if name != first_key)
        mismatched[first_key] = ReadinessDimension(other_name, True)
        with self.assertRaisesRegex(ValidationError, "each separate dimension"):
            PlanningReadiness(mismatched)
        for name, ready, blockers in (
            ("unknown", True, ()),
            (first_key, 1, ()),
            (first_key, True, (" ",)),
            (first_key, True, ("blocked",)),
        ):
            with self.subTest(name=name, ready=ready, blockers=blockers), self.assertRaises(ValidationError):
                ReadinessDimension(name, ready, blockers)
        with self.assertRaisesRegex(ValidationError, "each separate dimension"):
            PlanningReadiness({**valid, "extra": ReadinessDimension(first_key, True)})

    def test_verified_planning_state_revision_boundaries(self):
        from ub_execute.context_bundle.planning import (
            _make_planning_state, _planning_state_sha256,
        )

        def state(event_revision, planning_revision):
            return _make_planning_state(
                "workflow:revision-boundary", event_revision, None, planning_revision,
                None, None, (), (), "a" * 64, False,
            )

        self.assertEqual(0, state(0, 0).planning_revision)
        valid = state(0, 0)
        forged_seal = (object(), _planning_state_sha256(valid))
        with self.assertRaisesRegex(ValidationError, "verified durable replay"):
            replace(valid, _seal=forged_seal)
        for event_revision, planning_revision in (
            (-1, 0),
            (True, 0),
            (0, -1),
            (0, True),
        ):
            with self.subTest(event_revision=event_revision, planning_revision=planning_revision):
                with self.assertRaises(ValidationError):
                    state(event_revision, planning_revision)

    def test_p1_inherits_false_applicability_and_binds_the_selected_rule(self):
        requirement = CanonicalRecord("REQ-1", 1, "requirement", 1, {
            "observable_outcome": "A payment can be reviewed.", "criterion_ids": ["AC-1"],
        })
        criterion = CanonicalRecord("AC-1", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Review a payment.",
            "expected_observations": ["Details appear."], "negative_conditions": [],
            "evidence_needs": [], "requirement_ids": ["REQ-1"], "scenario_ids": [],
            "applicability": {"equals": {"platform": "ios"}},
        })
        snapshot = compile_planning_snapshot(
            (requirement, criterion), (), target_inputs={"platform": "web"},
        )
        inherited = snapshot.inherited_applicability
        self.assertEqual(PARENT_APPLICABILITY_V1_VERSION, inherited.schema_version)
        self.assertEqual(PARENT_APPLICABILITY_RULE_SHA256, inherited.rule_sha256)
        entry = next(item for item in inherited.entries if item.record_ref.id == "AC-1")
        self.assertEqual(requirement.reference(), entry.parent_ref)
        self.assertFalse(entry.value)
        self.assertEqual(inherited.digest, snapshot.manifest.parent_applicability_sha256)

    def test_applicability_uses_one_exact_parent_and_requires_its_foundation(self):
        from ub_execute.context_bundle.planning import derive_parent_applicability

        requirement = CanonicalRecord("REQ-TRUE", 1, "requirement", 1, {
            "observable_outcome": "The payment is visible.", "criterion_ids": [],
        })
        criterion = CanonicalRecord("AC-TRUE", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Open the payment.",
            "expected_observations": ["The payment details appear."],
            "negative_conditions": [], "evidence_needs": [],
            "requirement_ids": ["REQ-TRUE"], "scenario_ids": [],
        })
        snapshot = compile_planning_snapshot((requirement, criterion), (), target_inputs={})
        entry = next(item for item in snapshot.inherited_applicability.entries
                     if item.record_ref.id == "AC-TRUE")
        self.assertEqual(requirement.reference(), entry.parent_ref)
        self.assertTrue(entry.value)
        altered = CanonicalRecord("REQ-TRUE", 2, "requirement", 1, {
            "observable_outcome": "A different revision.", "criterion_ids": [],
        })
        with self.assertRaisesRegex(ValidationError, "exact canonical records"):
            derive_parent_applicability(snapshot.foundation, (altered, criterion))

    def test_applicability_uses_external_parent_without_body_projection(self):
        requirement = CanonicalRecord("REQ-EXT-ONLY", 1, "requirement", 1, {
            "observable_outcome": "The result appears.", "criterion_ids": [],
        })
        criterion = CanonicalRecord("AC-EXT-ONLY", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Open the result.",
            "expected_observations": ["The result appears."],
            "negative_conditions": [], "evidence_needs": [], "scenario_ids": [],
        })
        external_parent = GraphEdge(
            "criterion.requirement_ids.v1", criterion.reference(), requirement.reference(), {},
        )
        snapshot = compile_planning_snapshot(
            (requirement, criterion), (), semantic_edges=(external_parent,), target_inputs={},
        )
        entry = next(
            item for item in snapshot.inherited_applicability.entries
            if item.record_ref.id == criterion.id
        )
        self.assertEqual(requirement.reference(), entry.parent_ref)
        self.assertTrue(entry.value)
        self.assertIn(external_parent, snapshot.foundation.strict_links.edges)
        self.assertIn("undeclared_field_link",
                      {item.code for item in snapshot.foundation.strict_links.findings})

    def test_applicability_uses_only_the_exact_external_relation_and_source(self):
        requirement = CanonicalRecord("REQ-EDGE-A", 1, "requirement", 1, {
            "observable_outcome": "The first result appears.", "criterion_ids": [],
        })
        other_requirement = CanonicalRecord("REQ-EDGE-B", 1, "requirement", 1, {
            "observable_outcome": "The second result appears.", "criterion_ids": [],
        })
        criterion = CanonicalRecord("AC-EDGE-A", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Open the first result.",
            "expected_observations": ["The first result appears."],
            "negative_conditions": [], "evidence_needs": [], "scenario_ids": [],
        })
        other_criterion = CanonicalRecord("AC-EDGE-B", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Open the second result.",
            "expected_observations": ["The second result appears."],
            "negative_conditions": [], "evidence_needs": [], "scenario_ids": [],
        })
        edge_cases = (
            ("same schema, other source", GraphEdge(
                "criterion.requirement_ids.v1", other_criterion.reference(),
                other_requirement.reference(), {},
            )),
            ("other schema, same source", GraphEdge(
                "spec-relay-link.supersedes.v1", criterion.reference(), requirement.reference(), {},
            )),
        )
        for label, ignored_edge in edge_cases:
            with self.subTest(edge_case=label):
                snapshot = compile_planning_snapshot(
                    (requirement, other_requirement, criterion, other_criterion), (),
                    semantic_edges=(ignored_edge,), target_inputs={},
                )
                self.assertIn(ignored_edge, snapshot.foundation.strict_links.edges)
                entry = next(
                    item for item in snapshot.inherited_applicability.entries
                    if item.record_ref.id == criterion.id
                )
                self.assertIsNone(entry.parent_ref)
                self.assertTrue(entry.value)
                self.assertIn(
                    f"missing_applicability_parent:{criterion.id}:requirement_ids",
                    snapshot.inherited_applicability.blockers,
                )

        valid_edge = GraphEdge(
            "criterion.requirement_ids.v1", criterion.reference(), requirement.reference(), {},
        )
        positive = compile_planning_snapshot(
            (requirement, other_requirement, criterion, other_criterion), (),
            semantic_edges=(valid_edge,), target_inputs={},
        )
        positive_entry = next(
            item for item in positive.inherited_applicability.entries
            if item.record_ref.id == criterion.id
        )
        self.assertEqual(requirement.reference(), positive_entry.parent_ref)

    def test_applicability_stays_unknown_when_either_linked_value_is_unknown(self):
        unknown_parent = CanonicalRecord("REQ-UNKNOWN-PARENT", 1, "requirement", 1, {
            "observable_outcome": "The parent value is unknown.", "criterion_ids": [],
            "applicability": {"equals": {"platform": "ios"}},
        })
        known_child = CanonicalRecord("AC-KNOWN-CHILD", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Open the parent.",
            "expected_observations": ["The parent appears."],
            "negative_conditions": [], "evidence_needs": [],
            "requirement_ids": [unknown_parent.id], "scenario_ids": [],
        })
        parent_unknown = compile_planning_snapshot(
            (unknown_parent, known_child), (), target_inputs={},
        )
        parent_unknown_entry = next(
            item for item in parent_unknown.inherited_applicability.entries
            if item.record_ref.id == known_child.id
        )
        self.assertIsNone(parent_unknown_entry.value)
        self.assertIn(
            f"unknown_inherited_applicability:{known_child.id}:{unknown_parent.id}",
            parent_unknown.inherited_applicability.blockers,
        )

        known_parent = CanonicalRecord("REQ-KNOWN-PARENT", 1, "requirement", 1, {
            "observable_outcome": "The parent value is known.", "criterion_ids": [],
        })
        unknown_child = CanonicalRecord("AC-UNKNOWN-CHILD", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Open the parent.",
            "expected_observations": ["The parent appears."],
            "negative_conditions": [], "evidence_needs": [],
            "requirement_ids": [known_parent.id], "scenario_ids": [],
            "applicability": {"equals": {"platform": "ios"}},
        })
        child_unknown = compile_planning_snapshot(
            (known_parent, unknown_child), (), target_inputs={},
        )
        child_unknown_entry = next(
            item for item in child_unknown.inherited_applicability.entries
            if item.record_ref.id == unknown_child.id
        )
        self.assertIsNone(child_unknown_entry.value)
        self.assertIn(
            f"unknown_inherited_applicability:{unknown_child.id}:{known_parent.id}",
            child_unknown.inherited_applicability.blockers,
        )

    def test_applicability_blocks_body_and_external_distinct_parents(self):
        requirement_a = CanonicalRecord("REQ-EXT-A", 1, "requirement", 1, {
            "observable_outcome": "The first result appears.", "criterion_ids": [],
        })
        requirement_b = CanonicalRecord("REQ-EXT-B", 1, "requirement", 1, {
            "observable_outcome": "The second result appears.", "criterion_ids": [],
        })
        criterion = CanonicalRecord("AC-EXT-DISTINCT", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Open the result.",
            "expected_observations": ["The first result appears."],
            "negative_conditions": [], "evidence_needs": [], "scenario_ids": [],
            "requirement_ids": ["REQ-EXT-B"],
        })
        external_parent = GraphEdge(
            "criterion.requirement_ids.v1", criterion.reference(), requirement_a.reference(), {},
        )
        distinct_snapshot = compile_planning_snapshot(
            (requirement_a, requirement_b, criterion), (), semantic_edges=(external_parent,),
            target_inputs={},
        )
        distinct_entry = next(
            item for item in distinct_snapshot.inherited_applicability.entries
            if item.record_ref.id == criterion.id
        )
        self.assertIsNone(distinct_entry.value)
        self.assertIn("multiple_applicability_parents:AC-EXT-DISTINCT:requirement_ids",
                      distinct_snapshot.inherited_applicability.blockers)
        self.assertIn("undeclared_field_link",
                      {item.code for item in distinct_snapshot.foundation.strict_links.findings})

    def test_applicability_deduplicates_identical_body_and_external_parent(self):
        requirement = CanonicalRecord("REQ-EXT-SAME", 1, "requirement", 1, {
            "observable_outcome": "The result appears.", "criterion_ids": [],
        })
        criterion = CanonicalRecord("AC-EXT-SAME", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Open the result.",
            "expected_observations": ["The result appears."],
            "negative_conditions": [], "evidence_needs": [], "scenario_ids": [],
            "requirement_ids": [requirement.id],
        })
        identical_edge = GraphEdge(
            "criterion.requirement_ids.v1", criterion.reference(), requirement.reference(), {},
        )
        identical_snapshot = compile_planning_snapshot(
            (requirement, criterion), (), semantic_edges=(identical_edge,), target_inputs={},
        )
        identical_entry = next(
            item for item in identical_snapshot.inherited_applicability.entries
            if item.record_ref.id == criterion.id
        )
        self.assertEqual(requirement.reference(), identical_entry.parent_ref)
        self.assertTrue(identical_entry.value)
        normalized_parent_edges = tuple(
            edge for edge in identical_snapshot.foundation.strict_links.edges
            if edge.relation_schema_id == "criterion.requirement_ids.v1"
            and edge.source.id == criterion.id
        )
        self.assertEqual((identical_edge,), normalized_parent_edges)

    def test_journey_with_multiple_requirement_parents_remains_unknown(self):
        requirements = (
            CanonicalRecord("REQ-A", 1, "requirement", 1, {
                "observable_outcome": "The first outcome is recorded.", "criterion_ids": [],
            }),
            CanonicalRecord("REQ-B", 1, "requirement", 1, {
                "observable_outcome": "The second outcome is recorded.", "criterion_ids": [],
            }),
        )
        journey = CanonicalRecord("UJ-MULTI", 1, "user_journey", 1, {
            "actor": "account holder", "goal": "review two outcomes",
            "preconditions": [], "steps": ["Open the record."],
            "expected_outcomes": ["Both outcomes are visible."], "scenario_ids": [],
            "requirement_ids": ["REQ-B", "REQ-A"],
        })
        snapshot = compile_planning_snapshot((*requirements, journey), (), target_inputs={})
        entry = next(item for item in snapshot.inherited_applicability.entries
                     if item.record_ref.id == journey.id)
        self.assertEqual(requirements[0].reference(), entry.parent_ref)
        self.assertIsNone(entry.value)
        self.assertIn("multiple_applicability_parents:UJ-MULTI:requirement_ids",
                      snapshot.inherited_applicability.blockers)

    def test_compiled_views_come_from_canonical_record_bodies(self):
        record = _concept()
        first = render_markdown((record,))
        changed = CanonicalRecord(record.id, 2, record.kind, record.schema_version, {
            "meaning": "A changed concept.", "examples": ["example"], "distinctions": [],
        })
        second = render_markdown((changed,))
        self.assertIn("A named concept.", first["domain_concept"])
        self.assertNotIn("A changed concept.", first["domain_concept"])
        self.assertIn("A changed concept.", second["domain_concept"])

    def test_markdown_anchors_use_exact_record_identity(self):
        upper_id = CanonicalRecord("REQ-A", 1, "domain_concept", 1, {
            "meaning": "The upper-case record.", "examples": [], "distinctions": [],
        })
        lower_id = CanonicalRecord("req-a", 1, "domain_concept", 1, {
            "meaning": "The lower-case record.", "examples": [], "distinctions": [],
        })
        linked = render_markdown((upper_id, lower_id))["domain_concept"]
        anchors = [line.split("{#", 1)[1].split("}", 1)[0]
                   for line in linked.splitlines() if line.startswith("## ")]
        self.assertEqual(2, len(set(anchors)))
        self.assertIn(upper_id.content_sha256, anchors[0])
        self.assertIn(lower_id.content_sha256, anchors[1])

    def test_markdown_anchor_is_safe_for_unusual_record_ids(self):
        unusual_id = CanonicalRecord("REQ A{#bad}\n", 1, "domain_concept", 1, {
            "meaning": "An unusual ID.", "examples": [], "distinctions": [],
        })
        unusual_markdown = render_markdown((unusual_id,))["domain_concept"]
        anchor = next(line for line in unusual_markdown.splitlines() if line.startswith("## "))
        self.assertRegex(anchor, r"\{#record-[0-9a-f]{64}\}$")

    def test_readiness_keeps_authority_and_environment_gaps_separate(self):
        snapshot = compile_planning_snapshot((_concept(),), (), target_inputs={})
        readiness = readiness_for(snapshot, environment_blockers=("credentials unavailable",))
        self.assertTrue(readiness.dimensions["structural_validity"].ready)
        self.assertFalse(readiness.dimensions["environment_readiness"].ready)
        self.assertFalse(readiness.dimensions["review_coverage"].ready)
        self.assertIn("review_coverage:missing_review_role:security_privacy", readiness.blockers)
        self.assertIn("environment_readiness:credentials unavailable", readiness.blockers)
        self.assertFalse(readiness.ready)

        draft_source = CanonicalRecord("SRC-DRAFT", 1, "source", 1, {
            "authority": {
                "source_type": "approved_spec", "decision_status": "draft",
                "approval_refs": [], "applicability": None,
            },
            "locator": "spec.md#payment", "inclusion_reason": "Defines payment review.",
            "raw_artifact_ref": {"digest": "a" * 64, "media_type": "text/plain", "byte_length": 4},
        })
        authority_gap = readiness_for(compile_planning_snapshot((draft_source,), (), target_inputs={}))
        self.assertFalse(authority_gap.dimensions["source_authority"].ready)
        self.assertTrue(authority_gap.dimensions["structural_validity"].ready)

    def test_inherited_applicability_propagates_false_through_scenario(self):
        requirement = CanonicalRecord("REQ-CHAIN", 1, "requirement", 1, {
            "observable_outcome": "A payment is visible.", "criterion_ids": ["AC-CHAIN"],
            "applicability": {"equals": {"platform": "ios"}},
        })
        criterion = CanonicalRecord("AC-CHAIN", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Open payment.",
            "expected_observations": ["Details appear."], "negative_conditions": [],
            "evidence_needs": [], "requirement_ids": ["REQ-CHAIN"],
            "scenario_ids": ["SC-CHAIN"],
        })
        scenario = CanonicalRecord("SC-CHAIN", 1, "scenario", 1, {
            "steps": ["Open payment."], "assertions": ["Details appear."],
            "criterion_ids": ["AC-CHAIN"],
        })
        snapshot = compile_planning_snapshot((scenario, criterion, requirement), (),
                                             target_inputs={"platform": "web"})
        by_id = {item.record_ref.id: item.value for item in snapshot.inherited_applicability.entries}
        self.assertFalse(by_id["AC-CHAIN"])
        self.assertFalse(by_id["SC-CHAIN"])

    def test_journey_without_a_requirement_parent_is_blocked(self):
        journey = CanonicalRecord("UJ-NO-REQ", 1, "user_journey", 1, {
            "actor": "account holder", "goal": "review a payment",
            "preconditions": [], "steps": ["Open payment."],
            "expected_outcomes": ["The payment appears."], "scenario_ids": ["SC-ORPHAN"],
        })
        scenario = CanonicalRecord("SC-ORPHAN", 1, "scenario", 1, {
            "steps": ["Open payment."], "assertions": ["The payment appears."],
            "criterion_ids": ["AC-ORPHAN"],
        })
        snapshot = compile_planning_snapshot((journey, scenario), (), target_inputs={})
        self.assertTrue(any(item.startswith("missing_applicability_parent:UJ-NO-REQ")
                            for item in snapshot.inherited_applicability.blockers))
        self.assertFalse(snapshot.foundation.content_completeness.complete)

    def test_readiness_includes_unknown_inheritance_and_rejects_claimed_coverage(self):
        requirement = CanonicalRecord("REQ-UNKNOWN", 1, "requirement", 1, {
            "observable_outcome": "A payment is visible.", "criterion_ids": ["AC-UNKNOWN"],
        })
        criterion = CanonicalRecord("AC-UNKNOWN", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": "Open payment.",
            "expected_observations": ["Details appear."], "negative_conditions": [],
            "evidence_needs": [], "requirement_ids": ["REQ-UNKNOWN"], "scenario_ids": [],
            "applicability": {"equals": {"platform": "ios"}},
        })
        snapshot = compile_planning_snapshot((requirement, criterion), (), target_inputs={})
        readiness = readiness_for(snapshot)
        self.assertFalse(readiness.dimensions["structural_validity"].ready)
        self.assertFalse(readiness.ready)
        with self.assertRaisesRegex(ValidationError, "caller booleans"):
            readiness_for(snapshot, review_coverage={role: True for role in REVIEW_ROLES})
        structural_only = readiness_for(compile_planning_snapshot((CanonicalRecord(
            "CONCEPT-MISSING", 1, "domain_concept", 1, {"meaning": "A concept."},
        ),), (), target_inputs={}))
        self.assertFalse(structural_only.dimensions["structural_validity"].ready)
        self.assertTrue(structural_only.dimensions["source_authority"].ready)

    def test_compiles_linked_source_requirement_criterion_scenario_journey_and_task(self):
        source = CanonicalRecord("SRC-PLAN", 1, "source", 1, {
            "authority": {"source_type": "approved_spec", "decision_status": "draft"},
            "locator": "spec.md#payment", "inclusion_reason": "Defines the payment journey.",
            "raw_artifact_ref": {"digest": "a" * 64, "media_type": "text/plain", "byte_length": 4},
        })
        requirement = CanonicalRecord("REQ-PLAN", 1, "requirement", 1, {
            "observable_outcome": "The account holder can review a payment.",
            "criterion_ids": ["AC-PLAN"], "source_refs": ["SRC-PLAN"],
        })
        criterion = CanonicalRecord("AC-PLAN", 1, "acceptance_criterion", 1, {
            "preconditions": ["A payment is pending."], "action": "Open the payment.",
            "expected_observations": ["The payee and amount appear."],
            "negative_conditions": [], "evidence_needs": ["The payment detail view."],
            "requirement_ids": ["REQ-PLAN"], "scenario_ids": ["SC-PLAN"],
            "accountable_task": "TASK-PLAN",
        })
        scenario = CanonicalRecord("SC-PLAN", 1, "scenario", 1, {
            "steps": ["Open the pending payment."],
            "assertions": ["The payee and amount appear."], "criterion_ids": ["AC-PLAN"],
        })
        journey = CanonicalRecord("UJ-PLAN", 1, "user_journey", 1, {
            "actor": "account holder", "goal": "review the pending payment",
            "preconditions": ["A payment is pending."], "steps": ["Open the payment."],
            "expected_outcomes": ["The payee and amount appear."],
            "scenario_ids": ["SC-PLAN"], "requirement_ids": ["REQ-PLAN"],
        })
        task = CanonicalRecord("TASK-PLAN", 1, "task", 1, {
            "accountable_owner": "payments team", "criterion_ids": ["AC-PLAN"],
            "requirement_ids": ["REQ-PLAN"], "context_refs": [], "scope": "Add payment review.",
            "depends_on": [], "checks": [], "tdd_contract": "Cover visible payment details.",
        })
        snapshot = compile_planning_snapshot(
            (source, requirement, criterion, scenario, journey, task), (), target_inputs={},
        )
        self.assertIn("REQ-PLAN", snapshot.manifest.required_ids)
        self.assertIn("SC-PLAN", snapshot.manifest.applicable_scenario_ids)
        self.assertEqual("TASK-PLAN", snapshot.manifest.owners["AC-PLAN"])
        self.assertEqual("REQ-PLAN", next(item for item in snapshot.records if item.id == "UJ-PLAN").body["requirement_ids"][0])
        self.assertTrue(any(item.code for item in snapshot.foundation.generic_validation.authority_findings))
        readiness = readiness_for(snapshot)
        self.assertFalse(readiness.dimensions["source_authority"].ready)
        self.assertTrue(any(item.startswith("source_authority:") for item in readiness.blockers))

    def test_freeze_validation_keeps_the_v1_manifest_separate_from_p0_manifest_v2(self):
        from ub_execute.context_bundle.identity import RecordRef

        snapshot = compile_planning_snapshot((_concept(),), (), target_inputs={})
        target = RecordRef("bundle-1", 1, "bundle", 1, snapshot.review_content_sha256)
        blocked_source = CanonicalRecord("UJ-BLOCKED", 1, "user_journey", 1, {
            "actor": "account holder", "goal": "review a payment",
            "preconditions": [], "steps": ["Open the payment."],
            "expected_outcomes": ["The payment appears."], "scenario_ids": [],
        })
        blocked_snapshot = compile_planning_snapshot((blocked_source,), (), target_inputs={})
        with self.assertRaisesRegex(ValidationError, "blocked planning snapshot"):
            freeze_validation(
                blocked_snapshot,
                target_ref=RecordRef("blocked-bundle", 1, "bundle", 1,
                                     blocked_snapshot.review_content_sha256),
                policy_sha256="a" * 64,
                catalog_sha256=blocked_snapshot.foundation.check_catalog_sha256,
                target_inputs_sha256=blocked_snapshot.foundation.target_snapshot_sha256,
                derivation_policy_sha256=blocked_snapshot.manifest.p0_policy_sha256,
                validator_version="planning-v1",
            )
        with self.assertRaisesRegex(ValidationError, "durable planning state"):
            freeze_validation(
                snapshot, target_ref=target, policy_sha256="a" * 64,
                catalog_sha256=snapshot.foundation.check_catalog_sha256, target_inputs_sha256=snapshot.foundation.target_snapshot_sha256,
                derivation_policy_sha256=snapshot.manifest.p0_policy_sha256, validator_version="planning-v1",
            )
        with self.assertRaisesRegex(ValidationError, "target inputs"):
            freeze_validation(
                snapshot, target_ref=target, planning_state=object(), policy_sha256="a" * 64,
                catalog_sha256=snapshot.foundation.check_catalog_sha256, target_inputs_sha256="c" * 64,
                derivation_policy_sha256=snapshot.manifest.p0_policy_sha256, validator_version="planning-v1",
            )
        self.assertFalse(snapshot.foundation.freeze_ready)

    def test_freeze_rejects_one_policy_mismatch_with_a_valid_authority_control(self):
        from test_bundle_core import CorePublicMutationBoundaryTests
        from ub_execute.context_bundle.identity import RecordRef

        source_fixture = CorePublicMutationBoundaryTests(
            "test_source_approval_queries_bind_each_public_field_and_current_policy",
        )
        fixture, source, _review, context, catalog, _raw_sha, index, policy_sha = (
            source_fixture._trusted_source_approval()
        )
        self.addCleanup(fixture.doCleanups)
        snapshot = compile_planning_snapshot(
            (source,), (), target_inputs={}, authority_index=index,
            classification_contexts={source.id: context}, check_catalog=catalog,
            artifact_store=fixture.store,
        )
        self.assertEqual(policy_sha, snapshot.foundation.authority_policy_sha256)
        target_ref = RecordRef("BUNDLE-POLICY", 1, "bundle", 1, snapshot.review_content_sha256)
        claims = {
            "target_ref": target_ref,
            "catalog_sha256": snapshot.foundation.check_catalog_sha256,
            "target_inputs_sha256": snapshot.foundation.target_snapshot_sha256,
            "derivation_policy_sha256": snapshot.manifest.p0_policy_sha256,
            "validator_version": "planning-v1",
        }
        with self.assertRaisesRegex(ValidationError, "blocked planning snapshot"):
            freeze_validation(snapshot, planning_state=None, policy_sha256=policy_sha, **claims)
        with self.assertRaisesRegex(ValidationError, "match the compiled source-authority policy"):
            freeze_validation(snapshot, planning_state=None, policy_sha256="f" * 64, **claims)

    def test_plan_and_markdown_artifacts_use_verifier_profile_methods(self):
        from contextlib import contextmanager
        import time
        from ub_execute.context_bundle.errors import AuthorityError
        from ub_execute.context_bundle.identity import canonical_json
        from ub_execute.context_bundle.storage import ProfileArtifactAdmissionV1

        class Provider:
            def __init__(self, deny=False):
                self.deny = deny
                self.requests = []

            def verify_receipt(self, _receipt):
                raise AssertionError("Artifact access must use its leased profile interface.")

            def admit_current(self, *_args, **_kwargs):
                raise AssertionError("Artifact access must use its leased profile interface.")

            def admit_historical_read(self, *_args, **_kwargs):
                raise AssertionError("Artifact access must use its leased profile interface.")

            @contextmanager
            def admit_profile_artifact_access(self, request):
                self.requests.append(request)
                if self.deny:
                    raise AuthorityError("The test host denied the profile artifact lease.")
                yield ProfileArtifactAdmissionV1(
                    request, "test-artifact-lease", time.time() + 60, "through_operation",
                )

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "artifacts.sqlite3")
            provider = Provider()
            authority = AuthorityVerifier(provider, store)
            budget = ProfileArtifactBudgetV1(
                "plan-artifact-budget", "a" * 64, 1_000_000, "context_acceptance_v1",
            )
            snapshot = compile_planning_snapshot((_concept(),), (), target_inputs={})
            with self.assertRaisesRegex(ValidationError, "composed verifier"):
                PlanningArtifactPublisher(object(), budget)
            with self.assertRaisesRegex(ValidationError, "typed profile budget"):
                PlanningArtifactPublisher(authority, object())
            publisher = PlanningArtifactPublisher(authority, budget)
            with self.assertRaisesRegex(ValidationError, "operation ID"):
                publisher.publish(snapshot, operation_id=" ")
            with self.assertRaisesRegex(ValidationError, "compiled snapshot"):
                publisher.publish(object(), operation_id="plan-revision-1")
            refs = publisher.publish(snapshot, operation_id="plan-revision-1")
            self.assertEqual({"canonical_plan", *(f"markdown:{kind}" for kind in snapshot.markdown)},
                             set(refs))
            self.assertEqual(1 + len(snapshot.markdown), len(provider.requests))
            self.assertEqual("write", provider.requests[0].action)
            self.assertEqual("application/json", refs["canonical_plan"].media_type)
            self.assertEqual(
                canonical_json(_raw_source_snapshot_payload(snapshot)),
                publisher.read(refs["canonical_plan"], operation_id="read-plan-1"),
            )
            markdown_ref = refs["markdown:domain_concept"]
            self.assertEqual(snapshot.markdown["domain_concept"].encode(),
                             publisher.read(markdown_ref, operation_id="read-view-1"))
            denied_store = BundleStore(Path(directory) / "denied-artifacts.sqlite3")
            denied_provider = Provider(deny=True)
            denied = PlanningArtifactPublisher(
                AuthorityVerifier(denied_provider, denied_store), budget,
            )
            with self.assertRaisesRegex(AuthorityError, "could not hold"):
                denied.publish(snapshot, operation_id="denied-plan")
            from ub_execute.context_bundle.errors import DigestMismatchError
            with self.assertRaises(DigestMismatchError):
                denied_store.read_artifact(refs["canonical_plan"].digest)

    def test_planning_event_retry_is_idempotent_and_stale_update_is_rejected(self):
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.planning import _planning_event_payload, _planning_typed_event

        fixture = AtomicAuthorityTransitionTests("test_atomic_transition_persists_grant_event_and_head_and_exact_retry_reads")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "planning.sqlite3")
            authority = AuthorityVerifier(fixture.host, store)
            planning = PlanningEventStore(authority, "project/bundle-1")
            snapshot = compile_planning_snapshot((_concept(),), (), target_inputs={}, revision=1)
            bundle_ref = RecordRef("BUNDLE-1", 1, "bundle", 1, snapshot.review_content_sha256)
            review_ref = RecordRef("REVIEW-1", 1, "review", 1, "f" * 64)
            graph_sha, policy_sha = snapshot.foundation.strict_graph_sha256, "c" * 64
            context = ClassificationContext((), target_snapshot_sha256({}), "b" * 64, {}, 0, None)
            classification_sha = classification_target_sha256_for(
                bundle_ref, (), graph_sha, policy_sha,
                snapshot.foundation.generic_validation.obligations.digest, context,
            )
            target = AuthorityTarget(
                action="planning_update", workflow_stream="project/bundle-1",
                target_record_ref=bundle_ref, source_record_refs=(),
                independent_intent_review_ref=review_ref,
                classification_target_sha256=classification_sha,
                graph_binding_sha256=graph_sha,
                prior_manifest_sha256=snapshot.foundation.generic_validation.obligations.digest,
                report_set_sha256="d" * 64, policy_sha256=policy_sha,
                scope=("planning:update",), expected_parent_revision=0,
                expected_state_head_sha256=None, delegation_id="delegation-1",
                delegation_version=7, classification_context=context,
            )
            invalid_targets = (
                object(),
                replace(target, workflow_stream="another-stream"),
                replace(target, action="planning_freeze"),
                replace(target, expected_parent_revision=1),
                replace(
                    target,
                    target_record_ref=RecordRef("BUNDLE-OTHER", 1, "bundle", 1, "e" * 64),
                    classification_target_sha256=classification_target_sha256_for(
                        RecordRef("BUNDLE-OTHER", 1, "bundle", 1, "e" * 64), (),
                        graph_sha, policy_sha, target.prior_manifest_sha256, context,
                    ),
                ),
            )
            for index, invalid_target in enumerate(invalid_targets):
                with self.subTest(invalid_target=index), self.assertRaises(ValidationError):
                    planning.append(
                        snapshot, expected_revision=0, idempotency_key=f"invalid-target-{index}",
                        receipt={}, target=invalid_target,
                    )
                self.assertEqual([], store.events("project/bundle-1"))
                self.assertIsNone(store.read_head("project/bundle-1"))
            receipt = fixture._receipt(target, "planning-receipt")
            payload = _planning_typed_event("planning_revision", snapshot, _planning_event_payload(snapshot))
            receipt["operation_sha256"] = authority_operation_sha256(
                target, "planning_revision", payload, (),
            )
            first = planning.append(snapshot, expected_revision=0, idempotency_key="create-1",
                                    receipt=receipt, target=target)
            retry = planning.append(snapshot, expected_revision=0, idempotency_key="create-1",
                                    receipt=receipt, target=target)
            self.assertEqual(first.event.event_sha256, retry.event.event_sha256)
            self.assertTrue(retry.replayed)
            self.assertEqual(1, len(store.events("project/bundle-1")))
            recovered = planning.state()
            self.assertEqual(1, recovered.planning_revision)
            self.assertEqual(snapshot.review_content_sha256, recovered.review_content_sha256)
            self.assertEqual(first.head.event_sha256, recovered.event_head_sha256)
            stale_receipt = fixture._receipt(target, "planning-stale-receipt")
            with self.assertRaisesRegex(ValidationError, "advance the source revision"):
                planning.append(
                    snapshot, expected_revision=0, idempotency_key="stale-update",
                    receipt=stale_receipt, target=target,
                )
            self.assertEqual(first.head, store.read_head("project/bundle-1"))

    def test_planning_event_store_requires_composed_verifier_and_nonblank_stream(self):
        from test_bundle_core_authority import AtomicAuthorityTransitionTests

        fixture = AtomicAuthorityTransitionTests("test_atomic_transition_persists_grant_event_and_head_and_exact_retry_reads")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "planning-store-constructor.sqlite3")
            authority = AuthorityVerifier(fixture.host, store)
            self.assertEqual("workflow:valid", PlanningEventStore(authority, "workflow:valid").stream)
            for verifier, stream in ((object(), "workflow:valid"), (authority, " ")):
                with self.subTest(verifier=type(verifier).__name__, stream=stream), self.assertRaises(ValidationError):
                    PlanningEventStore(verifier, stream)

    def test_authenticated_replay_accepts_zero_and_rejects_negative_or_repeated_plan_revisions(self):
        from test_bundle_core_authority import AtomicAuthorityTransitionTests

        fixture = AtomicAuthorityTransitionTests("test_atomic_transition_persists_grant_event_and_head_and_exact_retry_reads")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        snapshot = compile_planning_snapshot((_concept("ZERO-REVISION"),), (), target_inputs={}, revision=0)
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "planning-revision-replay.sqlite3")
            authority = AuthorityVerifier(fixture.host, store)
            stream = "workflow:revision-replay"
            planning = PlanningEventStore(authority, stream)
            body = _raw_source_snapshot_payload(snapshot)
            initial_target = _raw_authority_target(
                snapshot, stream, action="planning_update", parent_revision=0,
                parent_head=None, report_set_sha256="d" * 64,
            )
            _commit_raw_planning_event(
                fixture, authority, initial_target, event_type="planning_revision",
                revision=0, content_sha=snapshot.review_content_sha256, body=body,
                operation="zero-plan-revision",
            )
            self.assertEqual(0, planning.state().planning_revision)

            head = store.read_head(stream)
            repeated_target = _raw_authority_target(
                snapshot, stream, action="planning_update", parent_revision=head.revision,
                parent_head=head.event_sha256, report_set_sha256="d" * 64,
            )
            _commit_raw_planning_event(
                fixture, authority, repeated_target, event_type="planning_revision",
                revision=0, content_sha=snapshot.review_content_sha256, body=body,
                operation="repeat-plan-revision",
            )
            with self.assertRaisesRegex(ValidationError, "advance monotonically"):
                planning.state()

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "negative-revision-replay.sqlite3")
            authority = AuthorityVerifier(fixture.host, store)
            stream = "workflow:negative-revision-replay"
            planning = PlanningEventStore(authority, stream)
            target = _raw_authority_target(
                snapshot, stream, action="planning_update", parent_revision=0,
                parent_head=None, report_set_sha256="d" * 64,
            )
            _commit_raw_planning_event(
                fixture, authority, target, event_type="planning_revision",
                revision=-1, content_sha=snapshot.review_content_sha256,
                body=_raw_source_snapshot_payload(snapshot), operation="negative-plan-revision",
            )
            with self.assertRaisesRegex(ValidationError, "revision"):
                planning.state()

    def test_authenticated_append_accepts_zero_and_one_on_new_streams(self):
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        from ub_execute.context_bundle.authority import authority_operation_sha256
        from ub_execute.context_bundle.planning import _planning_event_payload, _planning_typed_event

        fixture = AtomicAuthorityTransitionTests("test_atomic_transition_persists_grant_event_and_head_and_exact_retry_reads")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        with tempfile.TemporaryDirectory() as directory:
            for revision in (0, 1):
                with self.subTest(revision=revision):
                    store = BundleStore(Path(directory) / f"append-revision-{revision}.sqlite3")
                    authority = AuthorityVerifier(fixture.host, store)
                    stream = f"workflow:append-revision-{revision}"
                    planning = PlanningEventStore(authority, stream)
                    snapshot = compile_planning_snapshot(
                        (_concept(f"APPEND-{revision}"),), (), target_inputs={}, revision=revision,
                    )
                    target = _raw_authority_target(
                        snapshot, stream, action="planning_update", parent_revision=0,
                        parent_head=None, report_set_sha256="d" * 64,
                    )
                    payload = _planning_typed_event(
                        "planning_revision", snapshot, _planning_event_payload(snapshot),
                    )
                    receipt = fixture._receipt(target, f"append-{revision}-receipt")
                    receipt["operation_sha256"] = authority_operation_sha256(
                        target, "planning_revision", payload, (),
                    )
                    result = planning.append(
                        snapshot, expected_revision=0, idempotency_key=f"append-{revision}",
                        receipt=receipt, target=target,
                    )
                    self.assertEqual(1, result.event.revision)
                    self.assertEqual(revision, planning.state().planning_revision)

    def test_authenticated_replay_rejects_one_field_typed_review_event_errors(self):
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        from ub_execute.context_bundle.authority import VerifiedPrincipal

        fixture = AtomicAuthorityTransitionTests("test_atomic_transition_persists_grant_event_and_head_and_exact_retry_reads")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        principal_by_receipt = {}
        verify_receipt = fixture.host.verify_receipt
        admit_current = fixture.host.admit_current

        def verify(receipt):
            principal = verify_receipt(receipt)
            return VerifiedPrincipal(principal_by_receipt.get(receipt["receipt_id"], principal.principal_id),
                                     principal.issuer)

        def admit(receipt, expected, *, permission, operation_id):
            result = admit_current(receipt, expected, permission=permission, operation_id=operation_id)
            return replace(result, principal_id=principal_by_receipt.get(receipt["receipt_id"], result.principal_id))

        fixture.host.verify_receipt = verify
        fixture.host.admit_current = admit
        snapshot = compile_planning_snapshot((_concept("RAW-REPLAY-RECORD"),), (), target_inputs={}, revision=1)
        evidence = (f"record:RAW-REPLAY-RECORD@1:{snapshot.records[0].content_sha256}",)

        def assignments():
            return tuple(ReviewAssignment(role, f"host:reviewer-{index}", f"assignment-{index}")
                         for index, role in enumerate(REVIEW_ROLES))

        with tempfile.TemporaryDirectory() as directory:
            for case in ("checkpoint revision", "report principal", "disposition principal", "reopening evidence"):
                with self.subTest(case=case):
                    store = BundleStore(Path(directory) / (case.replace(" ", "-") + ".sqlite3"))
                    authority = AuthorityVerifier(fixture.host, store)
                    stream = "workflow:typed-replay-" + case.replace(" ", "-")
                    planning = PlanningEventStore(authority, stream)

                    def commit(event_type, body, operation, principal, report_set="d" * 64):
                        head = store.read_head(stream)
                        target = _raw_authority_target(
                            snapshot, stream, action="planning_update",
                            parent_revision=0 if head is None else head.revision,
                            parent_head=None if head is None else head.event_sha256,
                            report_set_sha256=report_set,
                        )
                        return _commit_raw_planning_event(
                            fixture, authority, target, event_type=event_type, revision=1,
                            content_sha=snapshot.review_content_sha256, body=body,
                            operation=operation, principal_id=principal,
                            principal_by_receipt=principal_by_receipt,
                        )

                    commit("planning_revision", _raw_source_snapshot_payload(snapshot), "plan", "host:planner")
                    checkpoint = ReviewCheckpoint.start(
                        checkpoint_id="checkpoint-raw", kind="planning_freeze", revision=1,
                        review_content_sha256=snapshot.review_content_sha256,
                        candidate_author="host:candidate", assignments=assignments(),
                    )
                    if case == "checkpoint revision":
                        raw_checkpoint = _raw_checkpoint_mapping(checkpoint)
                        raw_checkpoint["revision"] = 2
                        commit("review_checkpoint_started", {"checkpoint": raw_checkpoint},
                               "bad-checkpoint", "host:candidate")
                        with self.assertRaisesRegex(ValidationError, "current exact revision"):
                            planning.state()
                        continue

                    commit("review_checkpoint_started", {"checkpoint": _raw_checkpoint_mapping(checkpoint)},
                           "checkpoint", "host:candidate", checkpoint.report_set_sha256)
                    assignment = checkpoint.assignments[0]
                    finding = PlanningFinding.create(
                        role=assignment.role, reviewer_id=assignment.reviewer_id,
                        summary="The plan needs one retained assertion.", severity="major",
                        evidence=evidence, closure_condition="Add the assertion.",
                    )
                    report = ReviewReport.create(
                        assignment, revision=1, review_content_sha256=snapshot.review_content_sha256,
                        rubric_complete=False, interpretation="The one-field replay case is valid.",
                        evidence=evidence, findings=(finding,),
                    )
                    if case == "report principal":
                        commit("review_report_recorded", {
                            "checkpoint_id": checkpoint.checkpoint_id,
                            "report": _raw_report_mapping(report),
                        }, "bad-report-principal", "host:wrong-reviewer")
                        with self.assertRaisesRegex(ValidationError, "reviewer must match"):
                            planning.state()
                        continue

                    checkpoint_with_report = checkpoint.record(report)
                    commit("review_report_recorded", {
                        "checkpoint_id": checkpoint.checkpoint_id,
                        "report": _raw_report_mapping(report),
                    }, "report", assignment.reviewer_id, checkpoint_with_report.report_set_sha256)
                    disposition = FindingDisposition.create(
                        finding, disposition="repair", actor_id="host:approver",
                        evidence=evidence, authority_ref="delegation-1",
                        input_sha256=snapshot.review_content_sha256, repair_author_id="host:engineer",
                    )
                    if case == "disposition principal":
                        commit("finding_disposition_recorded", {
                            "disposition": _raw_disposition_mapping(disposition),
                        }, "bad-disposition-principal", "host:wrong-approver",
                           checkpoint_with_report.report_set_sha256)
                        with self.assertRaisesRegex(ValidationError, "link a retained finding"):
                            planning.state()
                        continue

                    commit("finding_disposition_recorded", {
                        "disposition": _raw_disposition_mapping(disposition),
                    }, "disposition", "host:approver", checkpoint_with_report.report_set_sha256)
                    reopening_body = {
                        "finding_id": finding.finding_id,
                        "prior_disposition_sha256": disposition.event_sha256,
                        "reason": "Reopen with a repeated proof.",
                        "evidence": list(disposition.evidence),
                        "affected_gate_ids": ["PLAN-GATE-RAW"],
                    }
                    reopening_body["event_sha256"] = context_identity_sha256("review_content", {
                        "finding_id": finding.finding_id,
                        "prior_disposition_sha256": disposition.event_sha256,
                        "reason": reopening_body["reason"],
                        "new_evidence": tuple(reopening_body["evidence"]),
                        "affected_gate_ids": tuple(reopening_body["affected_gate_ids"]),
                    })
                    commit("finding_reopened", {"reopening": reopening_body},
                           "repeated-reopening-evidence", "host:approver",
                           checkpoint_with_report.report_set_sha256)
                    with self.assertRaisesRegex(ValidationError, "current retained disposition"):
                        planning.state()

    def test_p0_composed_replay_rejects_malformed_source_snapshots(self):
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        from ub_execute.context_bundle.authority import authority_operation_sha256

        fixture = AtomicAuthorityTransitionTests("test_atomic_transition_persists_grant_event_and_head_and_exact_retry_reads")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        snapshot = compile_planning_snapshot((_concept(),), (), target_inputs={}, revision=1)
        with tempfile.TemporaryDirectory() as directory:
            bad_cases = []
            good_body = _raw_source_snapshot_payload(snapshot)
            bad_cases.append(("positive source snapshot", good_body, {}, False, None, False))
            missing_records = _raw_source_snapshot_payload(snapshot)
            missing_records.pop("records")
            bad_cases.append(("missing records", missing_records, {}, True,
                              "source records", False))
            wrong_record_sha = _raw_source_snapshot_payload(snapshot)
            wrong_record_sha["records"][0]["content_sha256"] = "f" * 64
            bad_cases.append(("record digest", wrong_record_sha, {}, True,
                              "canonical record identities", False))
            wrong_revision = _raw_source_snapshot_payload(snapshot)
            wrong_revision["revision"] = 2
            bad_cases.append(("revision mismatch", wrong_revision, {}, True,
                              "compiled snapshot", False))
            wrong_content_body = _raw_source_snapshot_payload(snapshot)
            wrong_content_body["review_content_body"] = {"records": []}
            bad_cases.append(("review body digest", wrong_content_body, {}, True,
                              "review SHA", False))
            valid_body = _raw_source_snapshot_payload(snapshot)
            bad_cases.extend((
                ("event schema", valid_body, {"event_schema": "unknown-planning-event"}, True,
                 "typed event schema", False),
                ("payload event type", valid_body, {"event_type": "unsupported"}, True,
                 "typed event schema", False),
                ("boolean revision", valid_body, {"planning_revision": True}, True,
                 "identity or revision", False),
                ("malformed content digest", valid_body, {"review_content_sha256": "bad"}, True,
                 "identity or revision", False),
                ("non-object body", [], {}, True, "identity or revision", False),
                ("wrong event identity", valid_body, {}, True,
                 "identity or revision", True),
            ))
            for index, (case, body, payload_overrides, should_reject,
                        expected_error, corrupt_event_sha) in enumerate(bad_cases):
                with self.subTest(case=case):
                    store = BundleStore(Path(directory) / f"malformed-{index}.sqlite3")
                    authority = AuthorityVerifier(fixture.host, store)
                    stream = f"workflow:malformed-{index}"
                    planning = PlanningEventStore(authority, stream)
                    bundle_ref = RecordRef("BUNDLE-P1", 1, "bundle", 1,
                                           snapshot.review_content_sha256)
                    review_ref = RecordRef("REVIEW-P1", 1, "review", 1, "f" * 64)
                    graph_sha, policy_sha = snapshot.foundation.strict_graph_sha256, "c" * 64
                    context = ClassificationContext((), target_snapshot_sha256({}), "b" * 64,
                                                    {}, 0, None)
                    classification_sha = classification_target_sha256_for(
                        bundle_ref, (), graph_sha, policy_sha,
                        snapshot.foundation.generic_validation.obligations.digest, context,
                    )
                    target = AuthorityTarget(
                        action="planning_update", workflow_stream=stream,
                        target_record_ref=bundle_ref, source_record_refs=(),
                        independent_intent_review_ref=review_ref,
                        classification_target_sha256=classification_sha,
                        graph_binding_sha256=graph_sha,
                        prior_manifest_sha256=snapshot.foundation.generic_validation.obligations.digest,
                        report_set_sha256="d" * 64, policy_sha256=policy_sha,
                        scope=("planning:update",), expected_parent_revision=0,
                        expected_state_head_sha256=None, delegation_id="delegation-1",
                        delegation_version=7, classification_context=context,
                    )
                    payload = {
                        "event_schema": "planning-event-v1", "event_type": "planning_revision",
                        "planning_revision": snapshot.revision,
                        "review_content_sha256": snapshot.review_content_sha256,
                        "body": body,
                    }
                    payload.update(payload_overrides)
                    payload["event_sha256"] = _raw_event_identity(
                        payload["event_type"], payload["planning_revision"],
                        payload["review_content_sha256"], body,
                    )
                    if corrupt_event_sha:
                        payload["event_sha256"] = "0" * 64
                    receipt = fixture._receipt(target, f"malformed-{index}-receipt")
                    receipt["operation_sha256"] = authority_operation_sha256(
                        target, "planning_revision", payload, (),
                    )
                    authority.commit_transition(
                        receipt, target, idempotency_key=f"malformed-{index}",
                        event_type="planning_revision", payload=payload,
                    )
                    if should_reject:
                        with self.assertRaisesRegex(ValidationError, expected_error):
                            planning.state()
                    else:
                        self.assertEqual(1, planning.state().planning_revision)
                        original_transitions = store.authority_transitions
                        for field, bad_value, message in (
                            ("workflow_stream", "another-stream", "exact event predecessor"),
                            ("expected_state_head_sha256", "f" * 64, "exact event predecessor"),
                            ("action", "planning_freeze", "authenticated planning-update"),
                        ):
                            def faulty_transition(field=field, bad_value=bad_value):
                                transitions = original_transitions()
                                transitions[0]["target"][field] = bad_value
                                return transitions

                            store.authority_transitions = faulty_transition
                            with self.subTest(transition_field=field), self.assertRaisesRegex(
                                ValidationError, message,
                            ):
                                planning.state()
                        store.authority_transitions = original_transitions

    def test_authenticated_reviews_resolution_and_freeze_survive_replay(self):
        from dataclasses import replace as replace_value
        from test_bundle_core_authority import AtomicAuthorityTransitionTests
        from ub_execute.context_bundle.authority import VerifiedPrincipal, authority_operation_sha256
        from ub_execute.context_bundle.contracts import CheckCatalog
        from ub_execute.context_bundle.planning import (
            _checkpoint_mapping, _conflict_mapping, _disposition_mapping,
            _planning_event_payload, _planning_typed_event, _report_mapping,
            _reopening_mapping,
        )

        fixture = AtomicAuthorityTransitionTests("test_atomic_transition_persists_grant_event_and_head_and_exact_retry_reads")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        principal_by_receipt = {}
        verify_receipt = fixture.host.verify_receipt
        admit_current = fixture.host.admit_current

        def verify(receipt):
            principal = verify_receipt(receipt)
            return VerifiedPrincipal(principal_by_receipt.get(receipt["receipt_id"], principal.principal_id),
                                     principal.issuer)

        def admit(receipt, expected, *, permission, operation_id):
            result = admit_current(receipt, expected, permission=permission, operation_id=operation_id)
            return replace_value(result, principal_id=principal_by_receipt.get(receipt["receipt_id"], result.principal_id))

        fixture.host.verify_receipt = verify
        fixture.host.admit_current = admit
        # This fixture models a trusted lease provider for public adapter tests.
        # The separate reviewer authentication is exercised by other fixtures.
        leases = {}
        def acquire(receipt, expected, *, operation_id):
            lease = {"operation_id": operation_id, "receipt_id": receipt["receipt_id"],
                     "operation_sha256": receipt["operation_sha256"],
                     "target_sha256": context_identity_sha256("authority_target", {
                         key: value for key, value in expected.items() if key != "operation_sha256"}),
                     "lease_id": "test:" + operation_id, "expires_at": 10**12,
                     "principal_id": principal_by_receipt.get(receipt["receipt_id"], "host:user-42"),
                     "issuer": "test-host"}
            leases[operation_id] = {"status": "held", "lease": lease}
            return lease
        def release(lease, *, status, event_sha256):
            leases[lease["operation_id"]].update(status=status, event_sha256=event_sha256)
        fixture.host.acquire_operation_lease = acquire
        fixture.host.check_operation_lease = lambda lease: leases[lease["operation_id"]]["status"] == "held"
        fixture.host.release_operation_lease = release
        fixture.host.recover_operation_lease = lambda operation_id: leases.get(operation_id, {"status": "not_admitted"})
        historical = fixture.host.admit_historical_read
        def admitted_history(expected, *, operation_id, historical_result):
            admission = historical(expected, operation_id=operation_id, historical_result=historical_result)
            return replace_value(admission, principal_id=historical_result["principal_id"])
        fixture.host.admit_historical_read = admitted_history
        catalog = CheckCatalog(())
        from ub_execute.runtime import Runtime
        runtime = Runtime(fixture.store.path.parent, context_authority_provider=fixture.host,
                          context_planning_validation_inputs={"check_catalog": catalog})
        runtime._context_authority_verifier = fixture.authority
        concept = _concept("CONCEPT@PART")
        current_component = CanonicalRecord("COMP-CURRENT", 1, "component", 1, {
            "responsibility": "current", "inputs": [], "outputs": [],
            "ownership": "team", "interfaces": [],
        })
        prior_component = CanonicalRecord("COMP-OLD", 1, "component", 1, {
            "responsibility": "old", "inputs": [], "outputs": [],
            "ownership": "team", "interfaces": [], "lifecycle": "superseded",
        })
        semantic_edge = GraphEdge(
            "spec-relay-link.supersedes.v1",
            current_component.reference(), prior_component.reference(), {},
        )
        source_records = (concept, current_component, prior_component)
        snapshot = compile_planning_snapshot(
            source_records, (), semantic_edges=(semantic_edge,), target_inputs={}, revision=1,
            check_catalog=catalog, mode="canonical",
        )
        self.assertEqual((semantic_edge,), snapshot.semantic_edges)
        self.assertIn(semantic_edge, snapshot.foundation.strict_links.edges)
        self.assertEqual(
            _raw_edge_mapping(semantic_edge),
            next(item for item in _planning_event_payload(snapshot)["semantic_edges"]
                 if item["relation_schema_id"] == semantic_edge.relation_schema_id),
        )
        without_external_edge = compile_planning_snapshot(
            source_records, (), target_inputs={}, revision=1, check_catalog=catalog, mode="canonical",
        )
        self.assertNotEqual(snapshot.foundation.strict_graph_sha256,
                            without_external_edge.foundation.strict_graph_sha256)
        self.assertNotEqual(snapshot.review_content_sha256,
                            without_external_edge.review_content_sha256)
        store = fixture.store
        planning = PlanningEventStore(fixture.authority, "workflow:p1-review-freeze")
        bundle_ref = RecordRef("BUNDLE-P1", 1, "bundle", 1, snapshot.review_content_sha256)
        review_ref = RecordRef("REVIEW-P1", 1, "review", 1, "f" * 64)
        v1_sha = snapshot.foundation.generic_validation.obligations.digest

        def target_and_receipt(action, expected_revision, expected_head, report_set, operation, scope):
            context = ClassificationContext((), target_snapshot_sha256({}), catalog.content_sha256,
                                            {}, expected_revision, expected_head)
            policy = "c" * 64
            classification_sha = classification_target_sha256_for(
                bundle_ref, (), snapshot.foundation.strict_graph_sha256, policy, v1_sha, context,
            )
            target = AuthorityTarget(
                action=action, workflow_stream=planning.stream, target_record_ref=bundle_ref,
                source_record_refs=(), independent_intent_review_ref=review_ref,
                classification_target_sha256=classification_sha,
                graph_binding_sha256=snapshot.foundation.strict_graph_sha256,
                prior_manifest_sha256=v1_sha, report_set_sha256=report_set,
                policy_sha256=policy, scope=(scope,), expected_parent_revision=expected_revision,
                expected_state_head_sha256=expected_head, delegation_id="delegation-1",
                delegation_version=7, classification_context=context,
            )
            receipt = fixture._receipt(target, operation + "-receipt")
            return target, receipt

        def bind_event_receipt(receipt, target, event_type, body, operation):
            payload = _planning_typed_event(event_type, snapshot, body)
            receipt["operation_sha256"] = authority_operation_sha256(target, event_type, payload, ())
            return payload

        plan_body = _planning_event_payload(snapshot)
        target, receipt = target_and_receipt(
            "planning_update", 0, None, "d" * 64, "plan", "planning:update",
        )
        bind_event_receipt(receipt, target, "planning_revision", plan_body, "plan")
        planning.append(snapshot, expected_revision=0, idempotency_key="plan", receipt=receipt, target=target)
        head = store.read_head(planning.stream)
        retained_plan_event = store.events(planning.stream)[0]
        retained_plan_body = retained_plan_event["payload"]["body"]
        self.assertEqual([_raw_edge_mapping(semantic_edge)], retained_plan_body["semantic_edges"])
        self.assertEqual(snapshot.foundation.strict_graph_sha256,
                         retained_plan_body["review_content_body"]["strict_graph_sha256"])
        self.assertEqual(snapshot.review_content_sha256, retained_plan_body["review_content_sha256"])
        self.assertEqual(snapshot.review_content_sha256, planning.state().review_content_sha256)
        assignments = tuple(ReviewAssignment(role, f"host:reviewer-{i}", f"assignment-{i}")
                            for i, role in enumerate(REVIEW_ROLES, 1))
        checkpoint = ReviewCheckpoint.start(
            checkpoint_id="freeze-checkpoint", kind="planning_freeze", revision=1,
            review_content_sha256=snapshot.review_content_sha256,
            candidate_author="host:planner", assignments=assignments,
        )
        target, receipt = target_and_receipt(
            "planning_update", head.revision, head.event_sha256, checkpoint.report_set_sha256,
            "checkpoint", "planning:update",
        )
        principal_by_receipt[receipt["receipt_id"]] = "host:planner"
        bad_checkpoint = replace(checkpoint, candidate_author="host:other-candidate")
        with self.assertRaisesRegex(ValidationError, "Checkpoint author"):
            planning.start_checkpoint(snapshot, bad_checkpoint, expected_revision=head.revision,
                                      idempotency_key="checkpoint-author-mismatch",
                                      receipt=receipt, target=target)
        self.assertEqual(head, store.read_head(planning.stream))
        incomplete_report = ReviewReport.create(
            assignments[0], revision=1, review_content_sha256=snapshot.review_content_sha256,
            rubric_complete=False, interpretation="A valid partial report cannot start a checkpoint.",
        )
        malformed_checkpoints = (
            ("revision", replace(checkpoint, revision=2)),
            ("content SHA", replace(checkpoint, review_content_sha256="e" * 64)),
            ("kind", replace(checkpoint, kind="task_candidate")),
            ("existing reports", checkpoint.record(incomplete_report)),
        )
        for label, invalid_checkpoint in malformed_checkpoints:
            invalid_target, invalid_receipt = target_and_receipt(
                "planning_update", head.revision, head.event_sha256,
                invalid_checkpoint.report_set_sha256,
                f"invalid-checkpoint-{label}", "planning:update",
            )
            principal_by_receipt[invalid_receipt["receipt_id"]] = "host:planner"
            with self.subTest(checkpoint_field=label), self.assertRaisesRegex(
                ValidationError, "pinned revision",
            ):
                planning.start_checkpoint(
                    snapshot, invalid_checkpoint, expected_revision=head.revision,
                    idempotency_key=f"invalid-checkpoint-{label}",
                    receipt=invalid_receipt, target=invalid_target,
                )
            self.assertEqual(head, store.read_head(planning.stream))
        body = {"checkpoint": _checkpoint_mapping(checkpoint)}
        bind_event_receipt(receipt, target, "review_checkpoint_started", body, "checkpoint")
        planning.start_checkpoint(snapshot, checkpoint, expected_revision=head.revision,
                                  idempotency_key="checkpoint", receipt=receipt, target=target)
        # Producer-failure fixture: retain real SQLite history and alter one P0 adapter field.
        original_transitions = store.authority_transitions

        def wrong_checkpoint_principal():
            transitions = original_transitions()
            item = next(row for row in transitions if row["idempotency_key"] == "checkpoint")
            item["principal_id"] = "host:wrong-planner"
            return transitions

        store.authority_transitions = wrong_checkpoint_principal
        with self.assertRaisesRegex(ValidationError, "current exact revision"):
            planning.state()
        store.authority_transitions = original_transitions
        record_ref = next(item.reference() for item in snapshot.records if item.id == "CONCEPT@PART")
        record_evidence = (f"record:{record_ref.id}@{record_ref.revision}:{record_ref.content_sha256}",)
        finding = PlanningFinding.create(
            role=REVIEW_ROLES[0], reviewer_id=assignments[0].reviewer_id,
            summary="The plan needs a visible payment assertion.", severity="major",
            affected_record_ids=("CONCEPT@PART",), evidence=record_evidence,
            closure_condition="Add a visible payment assertion.",
        )
        second_finding = PlanningFinding.create(
            role=REVIEW_ROLES[1], reviewer_id=assignments[1].reviewer_id,
            summary="The dependency note needs one owner.", severity="minor",
            affected_record_ids=("CONCEPT@PART",), evidence=record_evidence,
            closure_condition="Name a dependency owner.",
        )
        for index, assignment in enumerate(assignments):
            report = ReviewReport.create(
                assignment, revision=1, review_content_sha256=snapshot.review_content_sha256,
                rubric_complete=True, interpretation=f"Reviewed the {assignment.role} rubric.",
                evidence=record_evidence,
                findings=(finding,) if index == 0 else ((second_finding,) if index == 1 else ()),
                rubric_results={key: True for key in _ROLE_CHECKS[assignment.role]},
                inspected_artifact_sha256s=(record_ref.content_sha256,),
            )
            state = planning.state()
            head = store.read_head(planning.stream)
            recorded_before_negative_cases = False
            if index == 0:
                valid_target, valid_receipt = target_and_receipt(
                    "planning_update", head.revision, head.event_sha256,
                    state.checkpoint.record(report).report_set_sha256,
                    "report-0", "planning:update",
                )
                principal_by_receipt[valid_receipt["receipt_id"]] = assignment.reviewer_id
                valid_body = {"checkpoint_id": checkpoint.checkpoint_id,
                              "report": _report_mapping(report)}
                bind_event_receipt(valid_receipt, valid_target, "review_report_recorded",
                                   valid_body, "report-0")
                try:
                    planning.record_report(
                        snapshot, report, expected_revision=head.revision,
                        idempotency_key="report-0", receipt=valid_receipt, target=valid_target,
                    )
                except ValidationError as exc:
                    self.fail(f"valid retained evidence for record ID {record_ref.id!r} was rejected: {exc}")
                recorded_before_negative_cases = True
                state = planning.state()
                head = store.read_head(planning.stream)
                malformed_references = (
                    ("record:ABSENT@1:" + "e" * 64,),
                    (f"record:{record_ref.id}@{record_ref.revision}:" + "e" * 64,),
                )
                for invalid_index, evidence in enumerate(malformed_references):
                    invalid_record_report = ReviewReport.create(
                        assignment, revision=1, review_content_sha256=snapshot.review_content_sha256,
                        rubric_complete=True, interpretation="The source reference must resolve exactly.",
                        evidence=evidence,
                        rubric_results={key: True for key in _ROLE_CHECKS[assignment.role]},
                        inspected_artifact_sha256s=(record_ref.content_sha256,),
                    )
                    invalid_record_target, invalid_record_receipt = target_and_receipt(
                        "planning_update", head.revision, head.event_sha256,
                    state.checkpoint.report_set_sha256,
                        f"report-invalid-record-{invalid_index}", "planning:update",
                    )
                    principal_by_receipt[invalid_record_receipt["receipt_id"]] = assignment.reviewer_id
                    invalid_record_body = {
                        "checkpoint_id": checkpoint.checkpoint_id,
                        "report": _report_mapping(invalid_record_report),
                    }
                    bind_event_receipt(
                        invalid_record_receipt, invalid_record_target, "review_report_recorded",
                        invalid_record_body, f"report-invalid-record-{invalid_index}",
                    )
                    with self.assertRaisesRegex(ValidationError, "exact current source record"):
                        planning.record_report(
                            snapshot, invalid_record_report, expected_revision=head.revision,
                            idempotency_key=f"report-invalid-record-{invalid_index}",
                            receipt=invalid_record_receipt, target=invalid_record_target,
                        )
                    self.assertEqual(head, store.read_head(planning.stream))

                uninspected_report = ReviewReport.create(
                    assignment, revision=1, review_content_sha256=snapshot.review_content_sha256,
                    rubric_complete=True, interpretation="The evidence must be inspected.",
                    evidence=record_evidence,
                    rubric_results={key: True for key in _ROLE_CHECKS[assignment.role]},
                    inspected_artifact_sha256s=("e" * 64,),
                )
                uninspected_target, uninspected_receipt = target_and_receipt(
                    "planning_update", head.revision, head.event_sha256,
                    state.checkpoint.report_set_sha256,
                    "report-uninspected-evidence", "planning:update",
                )
                principal_by_receipt[uninspected_receipt["receipt_id"]] = assignment.reviewer_id
                uninspected_body = {
                    "checkpoint_id": checkpoint.checkpoint_id,
                    "report": _report_mapping(uninspected_report),
                }
                bind_event_receipt(uninspected_receipt, uninspected_target,
                                   "review_report_recorded", uninspected_body,
                                   "report-uninspected-evidence")
                with self.assertRaisesRegex(ValidationError, "inspected artifact identities"):
                    planning.record_report(
                        snapshot, uninspected_report, expected_revision=head.revision,
                        idempotency_key="report-uninspected-evidence",
                        receipt=uninspected_receipt, target=uninspected_target,
                    )
                self.assertEqual(head, store.read_head(planning.stream))

                absent_digest = "0" * 64
                invalid_report = ReviewReport.create(
                    assignment, revision=1, review_content_sha256=snapshot.review_content_sha256,
                    rubric_complete=True, interpretation="The artifact is not retained.",
                    evidence=("artifact:" + absent_digest,),
                    rubric_results={key: True for key in _ROLE_CHECKS[assignment.role]},
                    inspected_artifact_sha256s=(absent_digest,),
                )
                invalid_target, invalid_receipt = target_and_receipt(
                    "planning_update", head.revision, head.event_sha256,
                    state.checkpoint.report_set_sha256,
                    "report-missing-evidence", "planning:update",
                )
                principal_by_receipt[invalid_receipt["receipt_id"]] = assignment.reviewer_id
                invalid_body = {"checkpoint_id": checkpoint.checkpoint_id,
                                "report": _report_mapping(invalid_report)}
                bind_event_receipt(invalid_receipt, invalid_target, "review_report_recorded",
                                   invalid_body, "report-missing-evidence")
                with self.assertRaisesRegex(ValidationError, "retained bytes"):
                    planning.record_report(
                        snapshot, invalid_report, expected_revision=head.revision,
                        idempotency_key="report-missing-evidence", receipt=invalid_receipt,
                        target=invalid_target,
                    )
                self.assertEqual(head, store.read_head(planning.stream))

                wrong_target, wrong_receipt = target_and_receipt(
                    "planning_update", head.revision, head.event_sha256,
                state.checkpoint.report_set_sha256,
                    "report-wrong-principal", "planning:update",
                )
                principal_by_receipt[wrong_receipt["receipt_id"]] = "host:wrong-reviewer"
                report_body = {"checkpoint_id": checkpoint.checkpoint_id,
                               "report": _report_mapping(report)}
                bind_event_receipt(wrong_receipt, wrong_target, "review_report_recorded",
                                   report_body, "report-wrong-principal")
                with self.assertRaisesRegex(ValidationError, "admitted reviewer"):
                    planning.record_report(
                        snapshot, report, expected_revision=head.revision,
                        idempotency_key="report-wrong-principal", receipt=wrong_receipt,
                        target=wrong_target,
                    )
                self.assertEqual(head, store.read_head(planning.stream))
            if not recorded_before_negative_cases:
                target, receipt = target_and_receipt(
                    "planning_update", head.revision, head.event_sha256,
                    state.checkpoint.record(report).report_set_sha256,
                    f"report-{index}", "planning:update",
                )
                principal_by_receipt[receipt["receipt_id"]] = assignment.reviewer_id
                report_body = {"checkpoint_id": checkpoint.checkpoint_id,
                               "report": _report_mapping(report)}
                bind_event_receipt(receipt, target, "review_report_recorded", report_body,
                                   f"report-{index}")
                try:
                    planning.record_report(snapshot, report, expected_revision=head.revision,
                                           idempotency_key=f"report-{index}", receipt=receipt,
                                           target=target)
                except ValidationError as exc:
                    self.fail(f"valid retained evidence for record ID {record_ref.id!r} was rejected: {exc}")
            if index == 0:
                incomplete_state = planning.state()
                self.assertFalse(incomplete_state.checkpoint.complete)
                with self.assertRaisesRegex(ValidationError, "five complete reviews"):
                    freeze_validation(
                        snapshot, target_ref=bundle_ref, planning_state=incomplete_state,
                        policy_sha256="c" * 64, catalog_sha256=catalog.content_sha256,
                        target_inputs_sha256=snapshot.foundation.target_snapshot_sha256,
                        derivation_policy_sha256=snapshot.manifest.p0_policy_sha256,
                        validator_version="planning-v1",
                    )

        # Producer-failure fixture: only the report's authenticated P0 principal is wrong.
        original_transitions = store.authority_transitions

        def wrong_report_principal():
            transitions = original_transitions()
            item = next(row for row in transitions if row["idempotency_key"] == "report-0")
            item["principal_id"] = "host:wrong-reviewer"
            return transitions

        store.authority_transitions = wrong_report_principal
        with self.assertRaisesRegex(ValidationError, "authenticated event provenance"):
            planning.state()
        store.authority_transitions = original_transitions

        # Producer-failure fixture: alter only the checkpoint attachment and re-encode the event.
        original_events = store.events
        changed_report_event_sha = None

        def wrong_report_checkpoint(stream, after_revision=0):
            nonlocal changed_report_event_sha
            events = original_events(stream, after_revision)
            report_event = next(row for row in events if row["idempotency_key"] == "report-0")
            payload = dict(report_event["payload"])
            body = dict(payload["body"])
            body["checkpoint_id"] = "another-checkpoint"
            payload["body"] = body
            changed_report_event_sha = _raw_event_identity(
                payload["event_type"], payload["planning_revision"],
                payload["review_content_sha256"], body,
            )
            payload["event_sha256"] = changed_report_event_sha
            report_event["payload"] = payload
            report_event["event_sha256"] = changed_report_event_sha
            return events

        def wrong_report_checkpoint_transition():
            transitions = original_transitions()
            item = next(row for row in transitions if row["idempotency_key"] == "report-0")
            item["event_sha256"] = changed_report_event_sha
            return transitions

        store.events = wrong_report_checkpoint
        store.authority_transitions = wrong_report_checkpoint_transition
        with self.assertRaisesRegex(ValidationError, "current durable checkpoint"):
            planning.state()
        store.events = original_events
        store.authority_transitions = original_transitions

        state = planning.state()
        self.assertTrue(state.checkpoint.complete)
        self.assertEqual(2, len(state.findings))
        unresolved_readiness = readiness_for(snapshot, planning_state=state)
        self.assertFalse(unresolved_readiness.dimensions["review_coverage"].ready)
        self.assertTrue(unresolved_readiness.dimensions["structural_validity"].ready)
        self.assertTrue(unresolved_readiness.dimensions["source_authority"].ready)
        self.assertIn("review_coverage:unresolved_material_finding:" + finding.finding_id,
                      unresolved_readiness.blockers)
        with self.assertRaisesRegex(ValidationError, "material findings"):
            freeze_validation(
                snapshot, target_ref=bundle_ref, planning_state=state,
                policy_sha256="c" * 64, catalog_sha256=catalog.content_sha256,
                target_inputs_sha256=snapshot.foundation.target_snapshot_sha256,
                derivation_policy_sha256=snapshot.manifest.p0_policy_sha256,
                validator_version="planning-v1",
            )
        conflict = ReviewConflict.create(
            findings=(finding, second_finding), proposition="Does the dependency have a named owner?",
            conflict_type="interpretation", evidence=record_evidence,
        )
        head = store.read_head(planning.stream)
        conflict_target, conflict_receipt = target_and_receipt(
            "planning_update", head.revision, head.event_sha256, state.report_set_sha256,
            "conflict", "planning:update",
        )
        conflict_body = {"conflict": _conflict_mapping(conflict)}
        bind_event_receipt(conflict_receipt, conflict_target, "review_conflict_recorded",
                           conflict_body, "conflict")
        conflict_request = {"target": conflict_target.to_claim(), "operation_id": "conflict",
                            "receipt": conflict_receipt, "conflict": _conflict_mapping(conflict)}
        self.assertFalse(runtime.context_planning_conflict(conflict_request)["replayed"])
        self.assertTrue(runtime.context_planning_conflict(conflict_request)["replayed"])
        with self.assertRaisesRegex(ValidationError, "exact typed fields"):
            runtime.context_planning_conflict({**conflict_request, "conflict": {
                **conflict_request["conflict"], "extra": True,
            }})
        conflict_state = planning.state()
        self.assertEqual((conflict,), conflict_state.conflicts)

        unknown_finding = PlanningFinding.create(
            role=REVIEW_ROLES[2], reviewer_id=assignments[2].reviewer_id,
            summary="An unreported finding.", severity="minor", evidence=record_evidence,
            closure_condition="Record this finding in its review.",
        )
        absent_conflict = ReviewConflict.create(
            findings=(finding, unknown_finding), proposition="Does a missing finding belong here?",
            conflict_type="fact", evidence=record_evidence,
        )
        before_head = store.read_head(planning.stream)
        with self.assertRaisesRegex(ValidationError, "current durable findings"):
            planning.record_conflict(snapshot, absent_conflict,
                                     expected_revision=before_head.revision,
                                     idempotency_key="unknown-conflict", receipt=conflict_receipt,
                                     target=conflict_target)
        self.assertEqual(before_head, store.read_head(planning.stream))
        absent_artifact = ReviewConflict.create(
            findings=(finding, second_finding), proposition="Does this artifact exist?",
            conflict_type="fact", evidence=("artifact:" + "0" * 64,),
        )
        with self.assertRaisesRegex(ValidationError, "retained bytes"):
            planning.record_conflict(snapshot, absent_artifact,
                                     expected_revision=before_head.revision,
                                     idempotency_key="absent-artifact-conflict",
                                     receipt=conflict_receipt, target=conflict_target)
        self.assertEqual(before_head, store.read_head(planning.stream))

        unknown_disposition = FindingDisposition.create(
            unknown_finding, disposition="repair", actor_id="host:adjudicator",
            evidence=record_evidence, authority_ref="delegation-1",
            input_sha256=snapshot.review_content_sha256, repair_author_id="host:engineer",
        )
        unknown_target, unknown_receipt = target_and_receipt(
            "planning_update", before_head.revision, before_head.event_sha256,
            conflict_state.report_set_sha256, "unknown-finding", "planning:update",
        )
        principal_by_receipt[unknown_receipt["receipt_id"]] = "host:adjudicator"
        unknown_disposition_body = {"disposition": _disposition_mapping(unknown_disposition)}
        bind_event_receipt(unknown_receipt, unknown_target, "finding_disposition_recorded",
                           unknown_disposition_body, "unknown-finding")
        with self.assertRaisesRegex(ValidationError, "exact retained finding"):
            planning.record_disposition(
                snapshot, unknown_finding, unknown_disposition,
                expected_revision=before_head.revision, idempotency_key="unknown-finding",
                receipt=unknown_receipt, target=unknown_target,
            )
        self.assertEqual(before_head, store.read_head(planning.stream))

        mismatched_actor = FindingDisposition.create(
            finding, disposition="repair", actor_id="host:wrong-actor",
            evidence=record_evidence, authority_ref="delegation-1",
            input_sha256=snapshot.review_content_sha256, repair_author_id="host:engineer",
        )
        actor_target, actor_receipt = target_and_receipt(
            "planning_update", before_head.revision, before_head.event_sha256,
            conflict_state.report_set_sha256, "actor-mismatch", "planning:update",
        )
        principal_by_receipt[actor_receipt["receipt_id"]] = "host:adjudicator"
        actor_body = {"disposition": _disposition_mapping(mismatched_actor)}
        bind_event_receipt(actor_receipt, actor_target, "finding_disposition_recorded",
                           actor_body, "actor-mismatch")
        with self.assertRaisesRegex(ValidationError, "authenticated admission"):
            runtime.context_planning_disposition({
                "target": actor_target.to_claim(), "operation_id": "actor-mismatch",
                "receipt": actor_receipt, "disposition": _disposition_mapping(mismatched_actor),
            })
        self.assertEqual(before_head, store.read_head(planning.stream))

        candidate_author_repair = FindingDisposition.create(
            finding, disposition="repair", actor_id="host:planner", evidence=record_evidence,
            authority_ref="delegation-1", input_sha256=snapshot.review_content_sha256,
            repair_author_id="host:engineer",
        )
        with self.assertRaisesRegex(ValidationError, "candidate author"):
            FindingDisposition.create(
                finding, disposition="repair", actor_id="host:planner", evidence=record_evidence,
                authority_ref="delegation-1", input_sha256=snapshot.review_content_sha256,
                repair_author_id="host:engineer", checkpoint=state.checkpoint,
            )
        head = store.read_head(planning.stream)
        target, receipt = target_and_receipt(
            "planning_update", head.revision, head.event_sha256, conflict_state.report_set_sha256,
            "candidate-author-repair", "planning:update",
        )
        principal_by_receipt[receipt["receipt_id"]] = "host:planner"
        body = {"disposition": _disposition_mapping(candidate_author_repair)}
        bind_event_receipt(receipt, target, "finding_disposition_recorded", body,
                           "candidate-author-repair")
        with self.assertRaisesRegex(ValidationError, "candidate author"):
            planning.record_disposition(
                snapshot, finding, candidate_author_repair, expected_revision=head.revision,
                idempotency_key="candidate-author-repair", receipt=receipt, target=target,
            )
        self.assertEqual(head, store.read_head(planning.stream))
        disposition = FindingDisposition.create(
            finding, disposition="repair", actor_id="host:adjudicator",
            evidence=record_evidence, authority_ref="delegation-1",
            input_sha256=snapshot.review_content_sha256, repair_author_id="host:engineer",
        )
        head = store.read_head(planning.stream)
        target, receipt = target_and_receipt(
            "planning_update", head.revision, head.event_sha256, state.report_set_sha256,
            "resolve", "planning:update",
        )
        principal_by_receipt[receipt["receipt_id"]] = "host:adjudicator"
        disposition_body = {"disposition": _disposition_mapping(disposition)}
        bind_event_receipt(receipt, target, "finding_disposition_recorded", disposition_body, "resolve")
        disposition_request = {"target": target.to_claim(), "operation_id": "resolve", "receipt": receipt,
                               "disposition": _disposition_mapping(disposition)}
        self.assertFalse(runtime.context_planning_disposition(disposition_request)["replayed"])
        self.assertTrue(runtime.context_planning_disposition(disposition_request)["replayed"])
        state = planning.state()
        self.assertFalse(state.unresolved_material_findings)
        self.assertTrue(readiness_for(snapshot, planning_state=state).ready)

        reopened_evidence_sha = store.put_artifact(b"post-repair regression evidence", "text/plain")
        reopening = FindingReopening.create(
            next(item for item in state.findings if item.finding_id == finding.finding_id),
            disposition, reason="A later run failed the repaired assertion.",
            evidence=("artifact:" + reopened_evidence_sha,), affected_gate_ids=("PLAN-GATE-046",),
        )
        head = store.read_head(planning.stream)
        target, receipt = target_and_receipt(
            "planning_update", head.revision, head.event_sha256, state.report_set_sha256,
            "reopen", "planning:update",
        )
        principal_by_receipt[receipt["receipt_id"]] = "host:reviewer-reopener"
        reopening_body = {"reopening": _reopening_mapping(reopening)}
        bind_event_receipt(receipt, target, "finding_reopened", reopening_body, "reopen")
        reopening_request = {"target": target.to_claim(), "operation_id": "reopen", "receipt": receipt,
                             "reopening": _reopening_mapping(reopening)}
        self.assertFalse(runtime.context_planning_reopening(reopening_request)["replayed"])
        self.assertTrue(runtime.context_planning_reopening(reopening_request)["replayed"])
        reopened_state = planning.state()
        reopened_finding = next(item for item in reopened_state.findings if item.finding_id == finding.finding_id)
        self.assertEqual("reopened", reopened_finding.state)
        self.assertEqual(disposition.event_sha256, reopened_finding.prior_disposition_sha256)
        self.assertEqual(reopening.event_sha256, reopened_finding.reopening_sha256)
        self.assertIn("review_coverage:unresolved_material_finding:" + finding.finding_id,
                      readiness_for(snapshot, planning_state=reopened_state).blockers)
        head = store.read_head(planning.stream)
        with self.assertRaisesRegex(ValidationError, "current retained finding disposition"):
            planning.record_reopening(snapshot, reopening, expected_revision=head.revision,
                                      idempotency_key="reopen-stale", receipt=receipt, target=target)
        self.assertEqual(head, store.read_head(planning.stream))

        disposition = FindingDisposition.create(
            finding, disposition="repair", actor_id="host:adjudicator-final",
            evidence=record_evidence, authority_ref="delegation-1",
            input_sha256=snapshot.review_content_sha256, repair_author_id="host:engineer-final",
        )
        head = store.read_head(planning.stream)
        target, receipt = target_and_receipt(
            "planning_update", head.revision, head.event_sha256, reopened_state.report_set_sha256,
            "resolve-final", "planning:update",
        )
        principal_by_receipt[receipt["receipt_id"]] = "host:adjudicator-final"
        disposition_body = {"disposition": _disposition_mapping(disposition)}
        bind_event_receipt(receipt, target, "finding_disposition_recorded", disposition_body, "resolve-final")
        planning.record_disposition(snapshot, finding, disposition, expected_revision=head.revision,
                                    idempotency_key="resolve-final", receipt=receipt, target=target)
        state = planning.state()
        with self.assertRaisesRegex(ValidationError, "verified durable replay"):
            replace(state, frozen=True)
        head = store.read_head(planning.stream)
        target, receipt = target_and_receipt(
            "planning_freeze", head.revision, head.event_sha256, state.report_set_sha256,
            "freeze", "planning:freeze",
        )
        wrong_context = replace(target.classification_context,
                                target_snapshot_sha256=target_snapshot_sha256({"platform": "wrong"}))
        wrong_target = replace(
            target, classification_context=wrong_context,
            classification_target_sha256=classification_target_sha256_for(
                bundle_ref, (), target.graph_binding_sha256, target.policy_sha256,
                target.prior_manifest_sha256, wrong_context,
            ),
        )
        with self.assertRaisesRegex(ValidationError, "target inputs"):
            prepare_freeze_approval(
                snapshot, authority_verifier=fixture.authority, target=wrong_target,
                operation_id="wrong-target", planning_state=state,
                policy_sha256=wrong_target.policy_sha256,
                catalog_sha256=catalog.content_sha256,
                target_inputs_sha256=wrong_context.target_snapshot_sha256,
                derivation_policy_sha256=snapshot.manifest.p0_policy_sha256,
                validator_version="planning-v1",
            )
        policy_sha = target.policy_sha256
        validated, prepared, freeze_payload = prepare_freeze_approval(
            snapshot, authority_verifier=fixture.authority, target=target,
            operation_id="freeze", planning_state=state, policy_sha256=policy_sha,
            catalog_sha256=catalog.content_sha256, target_inputs_sha256=snapshot.foundation.target_snapshot_sha256,
            derivation_policy_sha256=snapshot.manifest.p0_policy_sha256,
            validator_version="planning-v1",
        )
        self.assertEqual([_raw_edge_mapping(semantic_edge)], freeze_payload["semantic_edges"])
        self.assertEqual(snapshot.foundation.strict_graph_sha256, freeze_payload["strict_graph_sha256"])
        freeze_review_content = {
            key: value for key, value in freeze_payload.items() if key != "approval_content_sha256"
        }
        self.assertEqual(snapshot.review_content_sha256, review_content_sha256(freeze_review_content))
        with self.assertRaisesRegex(ValidationError, "freeze target"):
            commit_planning_freeze(
                authority_verifier=fixture.authority, target=replace(target, action="planning_update"),
                receipt=receipt, operation_id="freeze", validated=validated,
                prepared_approval=prepared, payload=freeze_payload,
            )
        wrong_payload = dict(freeze_payload)
        wrong_payload["records"] = [dict(item) for item in freeze_payload["records"]]
        wrong_payload["records"][0]["body"] = dict(wrong_payload["records"][0]["body"])
        wrong_payload["records"][0]["body"]["meaning"] = "changed after validation"
        with self.assertRaisesRegex(ValidationError, "reviewed content identity"):
            commit_planning_freeze(
                authority_verifier=fixture.authority, target=target, receipt=receipt,
                operation_id="freeze", validated=validated, prepared_approval=prepared,
                payload=wrong_payload,
            )
        with self.assertRaisesRegex(ValidationError, "operation ID"):
            commit_planning_freeze(
                authority_verifier=fixture.authority, target=target, receipt=receipt,
                operation_id=" ", validated=validated, prepared_approval=prepared,
                payload=freeze_payload,
            )
        self.assertEqual(head, store.read_head(planning.stream))
        receipt["operation_sha256"] = authority_operation_sha256(
            target, "planning_freeze", freeze_payload, (),
        )
        committed = commit_planning_freeze(
            authority_verifier=fixture.authority, target=target, receipt=receipt,
            operation_id="freeze", validated=validated, prepared_approval=prepared,
            payload=freeze_payload,
        )
        self.assertIn("approval_content_sha256", freeze_payload)
        frozen_state = planning.state()
        self.assertTrue(frozen_state.frozen)
        self.assertEqual(committed.event.event_sha256, frozen_state.event_head_sha256)
        predecessor = planning.state_before_freeze()
        self.assertEqual(state.event_head_sha256, predecessor.event_head_sha256)
        self.assertEqual(state.event_set_sha256, predecessor.event_set_sha256)
        self.assertFalse(predecessor.frozen)
        # Rebuild from the authenticated persisted event, including frozen JSON arrays.
        from ub_execute.context_bundle.planning import reconstruct_planning_snapshot
        from ub_execute.runtime import Runtime
        persisted = planning.source_snapshot_payload()
        with self.assertRaisesRegex(ValidationError, "compiler inputs"):
            reconstruct_planning_snapshot(persisted)
        rebuilt = reconstruct_planning_snapshot(persisted, check_catalog=catalog)
        self.assertEqual(snapshot.review_content_sha256, rebuilt.review_content_sha256)
        runtime = Runtime(fixture.store.path.parent, context_authority_provider=fixture.host,
                          context_planning_validation_inputs={"check_catalog": catalog})
        runtime._context_authority_verifier = fixture.authority
        self.assertEqual(snapshot.review_content_sha256,
                         runtime.context_planning_snapshot(planning.stream)["review_content_sha256"])
        import io
        import json
        from ub_execute.mcp import serve
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "context_planning_snapshot", "arguments": {"stream": planning.stream},
            }},
        ]
        output = io.StringIO()
        serve(runtime, io.StringIO("\n".join(json.dumps(item) for item in requests) + "\n"), output)
        reply = json.loads(output.getvalue().splitlines()[-1])["result"]
        self.assertFalse(reply["isError"])
        self.assertEqual(snapshot.review_content_sha256,
                         reply["structuredContent"]["review_content_sha256"])

        # Producer-failure fixtures exercise P1 replay after a real P0-authorized freeze.
        # The modified adapter views are not evidence of persisted malformed history.
        actual_events = store.events
        actual_transitions = store.authority_transitions
        retained_events = actual_events(planning.stream)
        actual_freeze = next(row for row in retained_events if row["event_type"] == "planning_freeze")
        freeze_transition = next(
            row for row in actual_transitions()
            if row["event_sha256"] == actual_freeze["event_sha256"]
        )

        def no_plan_event_view(stream, after_revision=0):
            if stream != planning.stream or after_revision:
                return []
            event = dict(actual_freeze)
            event.update({"revision": 1, "parent_sha256": None})
            return [event]

        def no_plan_transition_view():
            rows = []
            for row in actual_transitions():
                if row["event_sha256"] == actual_freeze["event_sha256"]:
                    row = dict(row)
                    target_view = dict(row["target"])
                    target_view.update({"expected_parent_revision": 0,
                                        "expected_state_head_sha256": None})
                    row["target"] = target_view
                    rows.append(row)
            return rows

        store.events = no_plan_event_view
        store.authority_transitions = no_plan_transition_view
        with self.assertRaisesRegex(ValidationError, "current unfrozen plan"):
            planning.state()

        source_event = next(row for row in retained_events if row["event_type"] == "planning_revision")
        checkpoint_event = next(row for row in retained_events
                                if row["event_type"] == "review_checkpoint_started")
        truncated_freeze = dict(actual_freeze)
        truncated_freeze.update({"revision": 3,
                                  "parent_sha256": checkpoint_event["event_sha256"]})
        empty_checkpoint_target = dict(freeze_transition["target"])
        empty_checkpoint_target.update({
            "expected_parent_revision": 2,
            "expected_state_head_sha256": checkpoint_event["event_sha256"],
            "report_set_sha256": checkpoint.report_set_sha256,
        })

        def incomplete_freeze_event_view(stream, after_revision=0):
            if stream != planning.stream or after_revision:
                return []
            first = dict(source_event)
            second = dict(checkpoint_event)
            third = dict(truncated_freeze)
            return [first, second, third]

        def incomplete_freeze_transition_view():
            selected = {source_event["event_sha256"], checkpoint_event["event_sha256"],
                        actual_freeze["event_sha256"]}
            rows = []
            for row in actual_transitions():
                if row["event_sha256"] not in selected:
                    continue
                row = dict(row)
                if row["event_sha256"] == actual_freeze["event_sha256"]:
                    row["target"] = empty_checkpoint_target
                rows.append(row)
            return rows

        store.events = incomplete_freeze_event_view
        store.authority_transitions = incomplete_freeze_transition_view
        with self.assertRaisesRegex(ValidationError, "five complete reviews"):
            planning.state()
        store.events = actual_events
        store.authority_transitions = actual_transitions

        original_transitions = store.authority_transitions

        def wrong_freeze_action():
            transitions = original_transitions()
            item = next(row for row in transitions if row["idempotency_key"] == "freeze")
            item["target"]["action"] = "planning_update"
            return transitions

        store.authority_transitions = wrong_freeze_action
        with self.assertRaisesRegex(ValidationError, "planning-freeze authority"):
            planning.state()
        store.authority_transitions = original_transitions
        # Producer-failure fixture: P0 returns real history with one normative payload field altered.
        original_events = store.events

        def changed_frozen_content(stream, after_revision=0):
            events = original_events(stream, after_revision)
            freeze_event = next(row for row in events if row["event_type"] == "planning_freeze")
            payload = dict(freeze_event["payload"])
            records = [dict(item) for item in payload["records"]]
            concept_record = next(item for item in records if item["id"] == "CONCEPT@PART")
            concept_record["body"] = dict(concept_record["body"])
            concept_record["body"]["meaning"] = "Changed after the reviewed freeze."
            payload["records"] = records
            freeze_event["payload"] = payload
            return events

        store.events = changed_frozen_content
        with self.assertRaisesRegex(ValidationError, "reviewed plan identity"):
            planning.state()
        store.events = original_events
        frozen_head = store.read_head(planning.stream)
        next_snapshot = compile_planning_snapshot(
            snapshot.records, snapshot.legacy_edges, target_inputs=snapshot.target_inputs,
            revision=2, semantic_edges=snapshot.semantic_edges, check_catalog=catalog,
        )
        next_ref = RecordRef("BUNDLE-P1", 2, "bundle", 1, next_snapshot.review_content_sha256)
        context = ClassificationContext(
            (), target_snapshot_sha256({}), catalog.content_sha256,
            {}, frozen_head.revision, frozen_head.event_sha256,
        )
        policy = "c" * 64
        classification_sha = classification_target_sha256_for(
            next_ref, (), next_snapshot.foundation.strict_graph_sha256, policy,
            next_snapshot.foundation.generic_validation.obligations.digest, context,
        )
        after_freeze_target = AuthorityTarget(
            action="planning_update", workflow_stream=planning.stream,
            target_record_ref=next_ref, source_record_refs=(),
            independent_intent_review_ref=review_ref,
            classification_target_sha256=classification_sha,
            graph_binding_sha256=next_snapshot.foundation.strict_graph_sha256,
            prior_manifest_sha256=next_snapshot.foundation.generic_validation.obligations.digest,
            report_set_sha256=frozen_state.report_set_sha256,
            policy_sha256=policy, scope=("planning:update",),
            expected_parent_revision=frozen_head.revision,
            expected_state_head_sha256=frozen_head.event_sha256,
            delegation_id="delegation-1", delegation_version=7,
            classification_context=context,
        )
        after_freeze_receipt = fixture._receipt(after_freeze_target, "after-freeze-receipt")
        next_plan_payload = _planning_typed_event(
            "planning_revision", next_snapshot, _planning_event_payload(next_snapshot),
        )
        after_freeze_receipt["operation_sha256"] = authority_operation_sha256(
            after_freeze_target, "planning_revision", next_plan_payload, (),
        )
        with self.assertRaisesRegex(ValidationError, "No planning update can follow"):
            planning.append(
                next_snapshot, expected_revision=frozen_head.revision,
                idempotency_key="after-freeze", receipt=after_freeze_receipt,
                target=after_freeze_target,
            )
        self.assertEqual(frozen_head, store.read_head(planning.stream))


class PlanningReviewTests(unittest.TestCase):
    def _checkpoint(self):
        assignments = tuple(ReviewAssignment(role, f"reviewer-{index}", f"assignment-{index}")
                            for index, role in enumerate(REVIEW_ROLES, start=1))
        return ReviewCheckpoint.start(
            checkpoint_id="planning-1", kind="planning_freeze", revision=3,
            review_content_sha256="a" * 64, candidate_author="author",
            assignments=assignments,
        )

    def test_planning_checkpoint_keeps_three_planning_rubrics_distinct(self):
        checkpoint = self._checkpoint()
        for assignment in checkpoint.assignments:
            report = ReviewReport.create(
                assignment, revision=3, review_content_sha256="a" * 64,
                rubric_complete=True, interpretation=f"Reviewed {assignment.role}.",
                evidence=("record:REQ-1@1:" + "b" * 64,),
                rubric_results={key: True for key in _ROLE_CHECKS[assignment.role]},
                inspected_artifact_sha256s=("b" * 64,),
            )
            checkpoint = checkpoint.record(report)
        self.assertTrue(checkpoint.complete)
        self.assertEqual(5, len(checkpoint.reports))
        self.assertEqual(set(PLANNING_REVIEW_ROLES),
                         {item.role for item in checkpoint.reports if item.role in PLANNING_REVIEW_ROLES})

    def test_checkpoint_rejects_author_conflict_and_stale_report(self):
        with self.assertRaises(ValidationError):
            assignments = tuple(ReviewAssignment(role, "author" if i == 0 else f"r{i}", f"a{i}")
                                for i, role in enumerate(REVIEW_ROLES))
            ReviewCheckpoint.start(checkpoint_id="cp", kind="task_candidate", revision=1,
                                   review_content_sha256="b" * 64,
                                   candidate_author="author", assignments=assignments)
        checkpoint = self._checkpoint()
        assignment = checkpoint.assignments[0]
        with self.assertRaisesRegex(ValidationError, "inspected evidence"):
            ReviewReport.create(
                assignment, revision=3, review_content_sha256="a" * 64,
                rubric_complete=True, interpretation="No inspected evidence.",
                rubric_results={key: True for key in _ROLE_CHECKS[assignment.role]},
            )
        partial = ReviewReport.create(
            assignment, revision=3, review_content_sha256="a" * 64,
            rubric_complete=False, interpretation="The authority check remains open.",
            evidence=("record:REQ-1@1:" + "b" * 64,),
            omissions=("source authority",),
        )
        self.assertFalse(checkpoint.record(partial).coverage[assignment.role])
        stale = ReviewReport.create(
            assignment, revision=2, review_content_sha256="a" * 64,
            rubric_complete=False, interpretation="Stale report.",
        )
        with self.assertRaisesRegex(ValidationError, "pinned checkpoint input"):
            checkpoint.record(stale)

    def test_review_identity_and_checkpoint_boundaries_have_zero_controls(self):
        checkpoint = self._checkpoint()
        assignment = checkpoint.assignments[0]
        valid_zero_revision = ReviewReport.create(
            assignment, revision=0, review_content_sha256="a" * 64,
            rubric_complete=False, interpretation="A valid report can pin revision zero.",
        )
        self.assertEqual(0, valid_zero_revision.reviewed_revision)
        report_cases = (
            {"revision": -1},
            {"revision": True},
            {"review_content_sha256": "bad"},
            {"rubric_complete": 1},
            {"interpretation": " "},
        )
        for fields in report_cases:
            values = {
                "revision": 0, "review_content_sha256": "a" * 64,
                "rubric_complete": False, "interpretation": "A valid report.",
            }
            values.update(fields)
            with self.subTest(report_fields=fields), self.assertRaises(ValidationError):
                ReviewReport.create(assignment, **values)

        valid = ReviewCheckpoint.start(
            checkpoint_id="checkpoint-zero", kind="planning_freeze", revision=0,
            review_content_sha256="a" * 64, candidate_author="author",
            assignments=tuple(ReviewAssignment(role, f"reviewer-{i}", f"assignment-{i}")
                              for i, role in enumerate(REVIEW_ROLES)),
        )
        self.assertEqual(0, valid.revision)
        invalid_headers = (
            {"kind": "unsupported"},
            {"checkpoint_id": " "},
            {"revision": -1},
            {"revision": True},
            {"review_content_sha256": "bad"},
            {"candidate_author": " "},
        )
        for fields in invalid_headers:
            values = {
                "checkpoint_id": "checkpoint-valid", "kind": "planning_freeze",
                "revision": 0, "review_content_sha256": "a" * 64,
                "candidate_author": "author", "assignments": valid.assignments,
            }
            values.update(fields)
            with self.subTest(checkpoint_fields=fields), self.assertRaises(ValidationError):
                ReviewCheckpoint.start(**values)

    def test_review_public_record_identity_and_lifecycle_boundary_matrix(self):
        for fields in (
            {"role": "unsupported"},
            {"reviewer_id": " "},
            {"assignment_id": " "},
        ):
            values = {"role": REVIEW_ROLES[0], "reviewer_id": "reviewer", "assignment_id": "a-1"}
            values.update(fields)
            with self.subTest(assignment_fields=fields), self.assertRaises(ValidationError):
                ReviewAssignment(**values)
        assignment = ReviewAssignment(REVIEW_ROLES[0], "reviewer", "a-1")
        self.assertEqual("reviewer", assignment.reviewer_id)

        valid_finding = PlanningFinding.create(
            role=REVIEW_ROLES[0], reviewer_id="reviewer", summary="One finding.",
            severity="major", evidence=("test:case-1",), closure_condition="Add a check.",
        )
        for fields in (
            {"role": "unsupported"},
            {"severity": "critical"},
            {"reviewer_id": " "},
            {"summary": " "},
            {"closure_condition": " "},
            {"evidence": ("test:case-1", "test:case-1")},
            {"affected_record_ids": (" ",)},
            {"criterion_ids": ("AC-1", "AC-1")},
        ):
            values = {
                "role": REVIEW_ROLES[0], "reviewer_id": "reviewer", "summary": "One finding.",
                "severity": "major", "evidence": ("test:case-1",),
                "closure_condition": "Add a check.",
            }
            values.update(fields)
            with self.subTest(finding_fields=fields), self.assertRaises(ValidationError):
                PlanningFinding.create(**values)
        with self.assertRaisesRegex(ValidationError, "retained transitions"):
            replace(valid_finding, state="resolved")
        with self.assertRaisesRegex(ValidationError, "identity does not match"):
            replace(valid_finding, severity="minor")

        disposition = FindingDisposition.create(
            valid_finding, disposition="repair", actor_id="approver", evidence=("commit:1",),
            authority_ref="delegation:planning", input_sha256="d" * 64,
            repair_author_id="engineer",
        )
        resolved = apply_disposition(valid_finding, disposition)
        self.assertEqual("resolved", resolved.state)
        malformed_lifecycle = (
            {"prior_disposition_sha256": "bad"},
            {"reopening_sha256": "f" * 64},
            {"duplicate_of": "F-other"},
            {"prior_evidence": ("test:prior",)},
        )
        for fields in malformed_lifecycle:
            values = {"finding": valid_finding, "state": "open"}
            values.update(fields)
            with self.subTest(lifecycle_fields=fields), self.assertRaises(ValidationError):
                FindingLifecycleState(**values)
        for fields in (
            {"duplicate_of": "F-other"},
            {"reopening_sha256": "f" * 64},
        ):
            values = {
                "finding": valid_finding, "state": "resolved",
                "prior_disposition_sha256": disposition.event_sha256,
                "prior_evidence": disposition.evidence,
            }
            values.update(fields)
            with self.subTest(resolved_lifecycle=fields), self.assertRaises(ValidationError):
                FindingLifecycleState(**values)
        with self.assertRaisesRegex(ValidationError, "current open finding"):
            apply_disposition(resolved, disposition)

    def test_review_identity_operands_and_scalar_sequence_boundaries(self):
        finding = PlanningFinding.create(
            role="tests_acceptance", reviewer_id="reviewer",
            summary="One criterion needs a visible assertion.", severity="major",
            evidence=("record:REQ-1@1:" + "b" * 64,),
            closure_condition="Add the visible assertion.",
        )
        self.assertEqual(("record:REQ-1@1:" + "b" * 64,), finding.evidence)
        with self.assertRaisesRegex(ValidationError, "list of text values"):
            PlanningFinding.create(
                role="tests_acceptance", reviewer_id="reviewer",
                summary="One criterion needs a visible assertion.", severity="major",
                evidence="record:REQ-1@1:" + "b" * 64,
                closure_condition="Add the visible assertion.",
            )
        for changed in (
            {"finding_id": "F-" + "0" * 20},
            {"content_sha256": "0" * 64},
        ):
            with self.subTest(finding_identity_change=changed), self.assertRaisesRegex(
                ValidationError, "identity does not match",
            ):
                replace(finding, **changed)

        conflict = ReviewConflict.create(
            findings=(finding, PlanningFinding.create(
                role="security_privacy", reviewer_id="security-reviewer",
                summary="One boundary needs a test.", severity="minor",
                evidence=("record:REQ-2@1:" + "c" * 64,),
                closure_condition="Test the boundary.",
            )),
            proposition="Do the assertions cover both findings?",
            conflict_type="interpretation", evidence=("record:REQ-1@1:" + "b" * 64,),
        )
        self.assertEqual(tuple(sorted(conflict.finding_ids)), conflict.finding_ids)
        for changed in (
            {"conflict_id": "C-" + "0" * 20},
            {"content_sha256": "0" * 64},
        ):
            with self.subTest(conflict_identity_change=changed), self.assertRaisesRegex(
                ValidationError, "identity does not match",
            ):
                replace(conflict, **changed)

        with self.assertRaisesRegex(ValidationError, "retained finding"):
            FindingLifecycleState(
                finding, state="unsupported", prior_disposition_sha256="d" * 64,
            )
        self.assertEqual("open", FindingLifecycleState(finding).state)

        disposition = FindingDisposition.create(
            finding, disposition="repair", actor_id="approver",
            evidence=("record:REQ-1@1:" + "b" * 64,),
            authority_ref="delegation:planning", input_sha256="e" * 64,
            repair_author_id="engineer",
        )
        resolved = apply_disposition(finding, disposition)
        reopening = FindingReopening.create(
            resolved, disposition, reason="A new run failed.",
            evidence=("record:REQ-3@1:" + "f" * 64,), affected_gate_ids=("PLAN-GATE-101",),
        )
        for changed in ({"evidence": ()}, {"affected_gate_ids": ()}):
            with self.subTest(reopening_fields=changed), self.assertRaisesRegex(
                ValidationError, "new evidence and an affected gate",
            ):
                replace(reopening, **changed)

    def test_public_review_values_reject_malformed_report_and_checkpoint_matrices(self):
        checkpoint = self._checkpoint()
        assignment = checkpoint.assignments[2]
        evidence = ("record:REQ-1@1:" + "b" * 64,)
        required = {key: True for key in _ROLE_CHECKS[assignment.role]}
        valid = ReviewReport.create(
            assignment, revision=3, review_content_sha256="a" * 64,
            rubric_complete=True, interpretation="The acceptance checks pass.",
            evidence=evidence, rubric_results=required,
            inspected_artifact_sha256s=("b" * 64,),
        )
        self.assertEqual(assignment.assignment_id, valid.assignment_id)
        self.assertEqual("a" * 64, valid.review_content_sha256)
        invalid_inputs = (
            {"revision": -1},
            {"revision": True},
            {"rubric_complete": 1},
            {"rubric_results": {"unknown": True}},
            {"rubric_results": {**required, next(iter(required)): 1}},
            {"rubric_results": {next(iter(required)): False}},
            {"evidence": (evidence[0], evidence[0])},
            {"inspected_artifact_sha256s": ("A" * 64,)},
            {"evidence": ()},
        )
        for override in invalid_inputs:
            with self.subTest(override=override), self.assertRaises(ValidationError):
                args = {
                    "revision": 3, "rubric_complete": True,
                    "evidence": evidence, "rubric_results": required,
                    "inspected_artifact_sha256s": ("b" * 64,),
                }
                args.update(override)
                ReviewReport.create(
                    assignment, review_content_sha256="a" * 64,
                    interpretation="The acceptance checks pass.", **args,
                )
        with self.assertRaisesRegex(ValidationError, "identity does not match"):
            replace(valid, interpretation="Changed after review.")
        wrong_role = PlanningFinding.create(
            role="scope_intent_comprehension", reviewer_id=assignment.reviewer_id,
            summary="A scope issue exists.", severity="minor",
            evidence=evidence, closure_condition="Clarify the scope.",
        )
        with self.assertRaisesRegex(ValidationError, "assigned role and reviewer"):
            ReviewReport.create(assignment, revision=3, review_content_sha256="a" * 64,
                                rubric_complete=False, interpretation="Wrong role.",
                                findings=(wrong_role,))
        wrong_reviewer = PlanningFinding.create(
            role=assignment.role, reviewer_id="different-reviewer",
            summary="A scope issue exists.", severity="minor",
            evidence=evidence, closure_condition="Clarify the scope.",
        )
        with self.assertRaisesRegex(ValidationError, "assigned role and reviewer"):
            ReviewReport.create(assignment, revision=3, review_content_sha256="a" * 64,
                                rubric_complete=False, interpretation="Wrong reviewer.",
                                findings=(wrong_reviewer,))

        baseline = checkpoint.assignments
        duplicate_assignment_id = (*baseline[:-1], replace(
            baseline[-1], assignment_id=baseline[0].assignment_id,
        ))
        duplicate_reviewer = (*baseline[:-1], replace(
            baseline[-1], reviewer_id=baseline[0].reviewer_id,
        ))
        duplicate_role = (*baseline[:-1], replace(
            baseline[-1], role=baseline[0].role,
        ))
        author_conflict = (*baseline[:-1], replace(
            baseline[-1], reviewer_id="author",
        ))
        for label, bad_assignments in (
            ("assignment ID", duplicate_assignment_id),
            ("reviewer", duplicate_reviewer),
            ("role", duplicate_role),
            ("candidate author", author_conflict),
        ):
            with self.subTest(label=label), self.assertRaises(ValidationError):
                ReviewCheckpoint.start(
                    checkpoint_id="bad", kind="planning_freeze", revision=3,
                    review_content_sha256="a" * 64, candidate_author="author",
                    assignments=bad_assignments,
                )

    def test_review_coverage_uses_validated_report_and_checkpoint_contracts(self):
        checkpoint = self._checkpoint()
        for assignment in checkpoint.assignments:
            rubric = {key: True for key in _ROLE_CHECKS[assignment.role]}
            report = ReviewReport.create(
                assignment, revision=3, review_content_sha256="a" * 64,
                rubric_complete=True, interpretation=f"Reviewed {assignment.role}.",
                evidence=(f"record:{assignment.role}@1:" + "b" * 64,),
                rubric_results=rubric, inspected_artifact_sha256s=("b" * 64,),
            )
            checkpoint = checkpoint.record(report)
        self.assertEqual(set(REVIEW_ROLES),
                         {role for role, covered in checkpoint.coverage.items() if covered})
        self.assertTrue(checkpoint.complete)

        assignment = checkpoint.assignments[0]
        incomplete_rubric = ReviewReport.create(
            assignment, revision=3, review_content_sha256="a" * 64,
            rubric_complete=False, interpretation="One required check remains open.",
            evidence=("record:REQ-1@1:" + "b" * 64,),
            rubric_results={next(iter(_ROLE_CHECKS[assignment.role])): True},
            inspected_artifact_sha256s=("b" * 64,),
        )
        partial = self._checkpoint().record(incomplete_rubric)
        self.assertFalse(partial.coverage[assignment.role])
        with self.assertRaisesRegex(ValidationError, "every role check"):
            ReviewReport.create(
                assignment, revision=3, review_content_sha256="a" * 64,
                rubric_complete=True, interpretation="A required check is absent.",
                evidence=("record:REQ-1@1:" + "b" * 64,),
                rubric_results={next(iter(_ROLE_CHECKS[assignment.role])): True},
                inspected_artifact_sha256s=("b" * 64,),
            )
        with self.assertRaisesRegex(ValidationError, "inspected evidence"):
            ReviewReport.create(
                assignment, revision=3, review_content_sha256="a" * 64,
                rubric_complete=True, interpretation="An artifact was not inspected.",
                evidence=("record:REQ-1@1:" + "b" * 64,),
                rubric_results={key: True for key in _ROLE_CHECKS[assignment.role]},
            )
        omitted = ReviewReport.create(
            assignment, revision=3, review_content_sha256="a" * 64,
            rubric_complete=True, interpretation="The review records an omission.",
            evidence=("record:REQ-1@1:" + "b" * 64,), omissions=("source record",),
            rubric_results={key: True for key in _ROLE_CHECKS[assignment.role]},
            inspected_artifact_sha256s=("b" * 64,),
        )
        self.assertFalse(self._checkpoint().record(omitted).coverage[assignment.role])
        with self.assertRaisesRegex(ValidationError, "every role check"):
            ReviewReport.create(
                assignment, revision=3, review_content_sha256="a" * 64,
                rubric_complete=True, interpretation="Evidence is absent.",
                rubric_results={key: True for key in _ROLE_CHECKS[assignment.role]},
                inspected_artifact_sha256s=("b" * 64,),
            )
        stale = ReviewReport.create(
            assignment, revision=2, review_content_sha256="a" * 64,
            rubric_complete=False, interpretation="Stale but valid identity.",
        )
        with self.assertRaisesRegex(ValidationError, "pinned checkpoint input"):
            checkpoint.record(stale)

    def test_finding_resolution_and_reopening_need_new_evidence(self):
        finding = PlanningFinding.create(
            role="tests_acceptance", reviewer_id="reviewer-c",
            summary="The journey lacks an assertion.", severity="major",
            affected_record_ids=("UJ-1",), criterion_ids=("AC-1",),
            evidence=("scenario:SC-1",), closure_condition="Add a visible outcome assertion.",
        )
        disposition = FindingDisposition.create(
            finding, disposition="repair", actor_id="planner", evidence=("commit:123",),
            authority_ref="delegation:planning-repair", input_sha256="c" * 64,
            repair_author_id="engineer",
        )
        with self.assertRaisesRegex(ValidationError, "resolved finding"):
            FindingReopening.create(finding, disposition, reason="A later concern.",
                                    evidence=("test:failed-after-change",), affected_gate_ids=("freeze",))
        resolved = apply_disposition(finding, disposition)
        with self.assertRaisesRegex(ValidationError, "new evidence"):
            FindingReopening.create(resolved, disposition, reason="A later concern.",
                                    evidence=(), affected_gate_ids=("freeze",))
        reopened = FindingReopening.create(
            resolved, disposition, reason="A regression breaks the assertion.",
            evidence=("test:failed-after-change",), affected_gate_ids=("freeze",),
        )
        self.assertEqual(finding.finding_id, reopened.finding_id)
        self.assertNotEqual(disposition.event_sha256, reopened.event_sha256)
        with self.assertRaisesRegex(ValidationError, "full prior and current event identities"):
            replace(reopened, event_sha256="bad")

        another_finding = PlanningFinding.create(
            role="security_privacy", reviewer_id="reviewer-security",
            summary="A trust boundary needs one test.", severity="major",
            evidence=("record:SEC-1@1:" + "d" * 64,),
            closure_condition="Test the trust boundary.",
        )
        another_disposition = FindingDisposition.create(
            another_finding, disposition="repair", actor_id="planner-2",
            evidence=("commit:security-fix",), authority_ref="delegation:repair",
            input_sha256="e" * 64, repair_author_id="engineer-2",
        )
        another_resolved = apply_disposition(another_finding, another_disposition)
        with self.assertRaises(ValidationError):
            FindingReopening.create(
                another_resolved, disposition, reason="Evidence changed.",
                evidence=("test:new-evidence",), affected_gate_ids=("freeze",),
            )

    def test_disposition_conflict_and_reopening_public_boundary_matrix(self):
        checkpoint = self._checkpoint()
        finding = PlanningFinding.create(
            role="tests_acceptance", reviewer_id="reviewer-3",
            summary="The journey lacks one assertion.", severity="major",
            evidence=("record:REQ-1@1:" + "b" * 64,),
            closure_condition="Add the visible assertion.",
        )
        other = PlanningFinding.create(
            role="security_privacy", reviewer_id="reviewer-4",
            summary="The threat note lacks one boundary.", severity="minor",
            evidence=("record:REQ-1@1:" + "c" * 64,),
            closure_condition="Add the trust boundary.",
        )
        base = {
            "actor_id": "independent-engineer", "evidence": ("commit:repair-1",),
            "authority_ref": "delegation:planning", "input_sha256": "d" * 64,
            "repair_author_id": "implementation-author",
        }
        for override in (
            {"disposition": "unknown"},
            {"evidence": ()},
            {"evidence": ("commit:repair-1", "commit:repair-1")},
            {"input_sha256": "bad"},
            {"actor_id": ""},
            {"authority_ref": ""},
            {"repair_author_id": None},
            {"repair_author_id": "independent-engineer"},
            {"duplicate_of": other},
        ):
            values = {"disposition": "repair", **base}
            values.update(override)
            with self.subTest(disposition=values), self.assertRaises(ValidationError):
                FindingDisposition.create(finding, **values)
        with self.assertRaisesRegex(ValidationError, "candidate author"):
            FindingDisposition.create(
                finding, disposition="repair", actor_id="author", evidence=("commit:1",),
                authority_ref="delegation:planning", input_sha256="d" * 64,
                repair_author_id="engineer", checkpoint=checkpoint,
            )
        repair = FindingDisposition.create(finding, **{"disposition": "repair", **base})
        with self.assertRaisesRegex(ValidationError, "identity does not match"):
            replace(repair, actor_id="tampered")
        resolved = apply_disposition(finding, repair)
        self.assertEqual("resolved", resolved.state)
        deferred = FindingDisposition.create(
            finding, disposition="defer", actor_id="reviewer-2", evidence=("note:defer",),
            authority_ref="delegation:planning", input_sha256="d" * 64,
        )
        self.assertEqual("open", apply_disposition(finding, deferred).state)
        duplicate = FindingDisposition.create(
            finding, disposition="duplicate", actor_id="reviewer-2", evidence=("note:dupe",),
            authority_ref="delegation:planning", input_sha256="d" * 64,
            duplicate_of=other,
        )
        superseded = apply_disposition(finding, duplicate)
        self.assertEqual("superseded", superseded.state)
        self.assertEqual(other.finding_id, superseded.duplicate_of)
        with self.assertRaises(ValidationError):
            FindingDisposition.create(
                finding, disposition="duplicate", actor_id="reviewer-2", evidence=("note:dupe",),
                authority_ref="delegation:planning", input_sha256="d" * 64,
                duplicate_of=finding,
            )

        for adjudicator in ("author", "reviewer-1", finding.reviewer_id):
            with self.subTest(adjudicator=adjudicator), self.assertRaises(ValidationError):
                FindingDisposition.create(
                    finding, disposition="contest", actor_id="decision-maker",
                    evidence=("note:decision",), authority_ref="delegation:planning",
                    input_sha256="d" * 64, adjudicator_id=adjudicator, checkpoint=checkpoint,
                )
        with self.assertRaisesRegex(ValidationError, "independent adjudicator"):
            FindingDisposition.create(
                finding, disposition="contest", actor_id="decision-maker",
                evidence=("note:decision",), authority_ref="delegation:planning",
                input_sha256="d" * 64, checkpoint=checkpoint,
            )
        independent_contest = FindingDisposition.create(
            finding, disposition="contest", actor_id="external-adjudicator",
            evidence=("note:decision",), authority_ref="delegation:planning",
            input_sha256="d" * 64, adjudicator_id="external-adjudicator",
            checkpoint=checkpoint,
        )
        self.assertEqual(independent_contest.actor_id, independent_contest.adjudicator_id)
        with self.assertRaisesRegex(ValidationError, "distinct original finding"):
            FindingDisposition.create(
                finding, disposition="duplicate", actor_id="reviewer-2",
                evidence=("note:dupe",), authority_ref="delegation:planning",
                input_sha256="d" * 64,
            )
        with self.assertRaises(ValidationError):
            FindingDisposition.create(
                finding, disposition="contest", actor_id="decision-maker",
                evidence=("note:decision",), authority_ref="delegation:planning",
                input_sha256="d" * 64, adjudicator_id="external-reviewer",
            )

        conflict = ReviewConflict.create(
            findings=(finding, other), proposition="Does the boundary cover both cases?",
            conflict_type="interpretation", evidence=("record:REQ-1@1:" + "b" * 64,),
        )
        for kwargs in (
            {"findings": (finding,)},
            {"findings": (finding, finding)},
            {"proposition": " "},
            {"conflict_type": "unknown"},
            {"evidence": ()},
        ):
            values = {
                "findings": (finding, other), "proposition": "Does the boundary cover both cases?",
                "conflict_type": "interpretation", "evidence": ("record:REQ-1@1:" + "b" * 64,),
            }
            values.update(kwargs)
            with self.subTest(conflict=values), self.assertRaises(ValidationError):
                ReviewConflict.create(**values)
        self.assertEqual(tuple(sorted((finding.finding_id, other.finding_id))), conflict.finding_ids)

        reopened = FindingReopening.create(
            resolved, repair, reason="A new run failed.", evidence=("test:new-run",),
            affected_gate_ids=("PLAN-GATE-046",),
        )
        with self.assertRaisesRegex(ValidationError, "resolved disposition"):
            FindingReopening.create(
                resolved, deferred, reason="Wrong action.", evidence=("test:new-run",),
                affected_gate_ids=("PLAN-GATE-046",),
            )
        with self.assertRaisesRegex(ValidationError, "new evidence"):
            FindingReopening.create(
                resolved, repair, reason="No new evidence.", evidence=repair.evidence,
                affected_gate_ids=("PLAN-GATE-046",),
            )
        with self.assertRaisesRegex(ValidationError, "affected gate"):
            FindingReopening.create(
                resolved, repair, reason="No gate.", evidence=("test:new-run",),
                affected_gate_ids=(),
            )
        with self.assertRaisesRegex(ValidationError, "identity does not match"):
            replace(reopened, reason="Changed after review.")

    def test_finding_lifecycle_cannot_be_changed_by_replacing_public_state(self):
        finding = PlanningFinding.create(
            role="tests_acceptance", reviewer_id="reviewer-a", summary="A check is missing.",
            severity="major", evidence=("record:REQ-1@1:" + "b" * 64,),
            closure_condition="Add the check.",
        )
        with self.assertRaisesRegex(ValidationError, "retained transitions"):
            replace(finding, state="resolved")
        valid_disposition = FindingDisposition.create(
            finding, disposition="repair", actor_id="reviewer-b", evidence=("commit:1",),
            authority_ref="delegation:repair", input_sha256="c" * 64,
            repair_author_id="engineer-a",
        )
        resolved = apply_disposition(finding, valid_disposition)
        self.assertEqual(valid_disposition.event_sha256, resolved.prior_disposition_sha256)
        with self.assertRaisesRegex(ValidationError, "disposition identity"):
            FindingLifecycleState(finding, state="resolved")
        with self.assertRaisesRegex(ValidationError, "reopening identity"):
            FindingLifecycleState(finding, state="reopened",
                                  prior_disposition_sha256=valid_disposition.event_sha256)
        with self.assertRaisesRegex(ValidationError, "Superseded finding link"):
            FindingLifecycleState(finding, state="superseded",
                                  prior_disposition_sha256=valid_disposition.event_sha256)
        with self.assertRaisesRegex(ValidationError, "open finding"):
            FindingLifecycleState(finding, prior_evidence=("commit:1",))
        reopened = FindingLifecycleState(
            finding, state="reopened", prior_disposition_sha256=valid_disposition.event_sha256,
            reopening_sha256="e" * 64, prior_evidence=valid_disposition.evidence,
        )
        self.assertEqual("reopened", reopened.state)

    def test_finding_identity_rejects_tampered_content(self):
        finding = PlanningFinding.create(
            role="scope_intent_comprehension", reviewer_id="reviewer-a",
            summary="The scope omits the account flow.", severity="major",
            affected_record_ids=("REQ-1",), evidence=("source:section-3",),
            closure_condition="Add the approved account flow.",
        )
        with self.assertRaisesRegex(ValidationError, "identity does not match"):
            replace(finding, summary="Changed after review.")

    def test_conflict_identity_rejects_changed_proposition(self):
        first = PlanningFinding.create(
            role="scope_intent_comprehension", reviewer_id="reviewer-a",
            summary="A user action is in scope.", severity="major",
            evidence=("source:approved-brief",), closure_condition="Reconcile the source wording.",
        )
        second = PlanningFinding.create(
            role="implementation_integration", reviewer_id="reviewer-b",
            summary="The user action is out of scope.", severity="major",
            evidence=("design:current-plan",), closure_condition="Resolve the scope conflict.",
        )
        conflict = ReviewConflict.create(
            findings=(first, second), proposition="Is the action in scope?",
            conflict_type="interpretation", evidence=("source:approved-brief", "design:current-plan"),
        )
        with self.assertRaisesRegex(ValidationError, "identity does not match"):
            replace(conflict, proposition="A different question?")

    def test_candidate_author_cannot_adjudicate_a_conflict(self):
        checkpoint = self._checkpoint()
        finding = PlanningFinding.create(
            role="scope_intent_comprehension", reviewer_id="reviewer-1",
            summary="The source scope is ambiguous.", severity="major",
            evidence=("source:brief",), closure_condition="Resolve the source meaning.",
        )
        with self.assertRaisesRegex(ValidationError, "independent adjudicator"):
            FindingDisposition.create(
                finding, disposition="contest", actor_id="planner",
                evidence=("source:section-2",), authority_ref="delegation:review",
                input_sha256="b" * 64, adjudicator_id="author", checkpoint=checkpoint,
            )


if __name__ == "__main__":
    unittest.main()
