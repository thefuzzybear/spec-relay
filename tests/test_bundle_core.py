import tempfile
import unittest
from pathlib import Path

from ub_execute.context_bundle.contracts import validate_bundle
from ub_execute.context_bundle.errors import ConcurrentWriteError, DigestMismatchError, ValidationError
from ub_execute.context_bundle.identity import (
    canonical_json,
    frozen_bundle_sha256,
    review_content_sha256,
    sha256_bytes,
    sha256_json,
)
from ub_execute.context_bundle.storage import BundleStore


def _records():
    return [
        {"id": "SRC-1", "kind": "source", "revision": 1, "authority": {"decision_status": "approved"}},
        {"id": "REQ-1", "kind": "requirement", "revision": 1, "criterion_ids": ["AC-1"], "source_refs": ["SRC-1"]},
        {"id": "AC-1", "kind": "acceptance_criterion", "revision": 1, "requirement_ids": ["REQ-1"], "scenario_ids": ["SC-1"], "accountable_task": "TASK-1"},
        {"id": "SC-1", "kind": "scenario", "revision": 1, "criterion_ids": ["AC-1"], "applicability": {"equals": {"platform": "web"}}},
        {"id": "TASK-1", "kind": "task", "revision": 1, "requirement_ids": ["REQ-1"], "criterion_ids": ["AC-1"]},
    ]


class BundleIdentityTests(unittest.TestCase):
    def test_canonical_json_and_invalid_inputs(self):
        self.assertEqual('{"a":1,"é":"ok"}'.encode(), canonical_json({"é": "ok", "a": 1}))
        with self.assertRaises(ValidationError):
            canonical_json({"not_finite": float("nan")})
        with self.assertRaises(ValidationError):
            review_content_sha256(["not", "an", "object"])

    def test_review_digest_excludes_attachments_by_closed_policy(self):
        payload = {"requirements": ["REQ-1"], "policy": {"id": "P1"}, "review_reports": ["old"]}
        digest = review_content_sha256(payload)
        payload["review_reports"] = ["new"]
        self.assertEqual(digest, review_content_sha256(payload))
        payload["requirements"] = ["REQ-2"]
        self.assertNotEqual(digest, review_content_sha256(payload))
        with self.assertRaises(TypeError):
            review_content_sha256(payload, excluded_paths=["requirements"])

    def test_frozen_digest_binds_report_approval_policy_and_metadata(self):
        args = ("a" * 64, "b" * 64, "c" * 64, "d" * 64)
        base = frozen_bundle_sha256(*args, metadata={"revision": 1})
        self.assertNotEqual(base, frozen_bundle_sha256(*args[:3], "e" * 64, metadata={"revision": 1}))
        self.assertEqual(64, len(base))
        with self.assertRaises(ValidationError):
            frozen_bundle_sha256("bad", *args[1:])
        with self.assertRaises(ValidationError):
            frozen_bundle_sha256(*args, metadata=["not", "an", "object"])


class BundleGraphTests(unittest.TestCase):
    def test_valid_graph_publishes_inherited_manifest(self):
        result = validate_bundle(_records(), target_inputs={"platform": "web"})
        self.assertTrue(result.valid, result.findings)
        self.assertEqual({"REQ-1", "AC-1", "SC-1"}, set(result.obligations.required_ids))
        self.assertIn("SC-1", result.obligations.applicable_scenario_ids)

    def test_unknown_refs_and_wrong_revision_digest_fail(self):
        records = _records()
        records[1]["source_refs"] = [{"id": "SRC-MISSING", "revision": 9, "digest": "0" * 64}]
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertFalse(result.valid)
        self.assertTrue(any("reference" in finding.code for finding in result.findings))

    def test_changed_record_cannot_reuse_its_old_declared_digest(self):
        records = _records()
        source = records[0]
        original_digest = "1" * 64
        source["content_digest"] = original_digest
        source["locator"] = "spec.md:changed-after-review"
        records[1]["source_refs"] = [{"id": "SRC-1", "revision": 1, "digest": original_digest}]
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertFalse(result.valid)
        self.assertTrue(any(finding.code == "record_digest_mismatch" for finding in result.findings))

    def test_informative_or_superseded_labels_cannot_hide_required_coverage(self):
        records = _records()
        records[1]["lifecycle"] = "superseded"
        records[2]["obligation"] = "informative"
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertFalse(result.valid)
        self.assertIn("REQ-1", result.obligations.required_ids)
        self.assertTrue(any("informative" in finding.message.lower() for finding in result.findings))

    def test_approved_informative_child_cannot_override_parent_obligation(self):
        records = _records()
        records[2]["obligation"] = "informative"
        records[2]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("AC-1", result.obligations.required_ids)
        self.assertTrue(any(finding.code == "inherited_obligation" for finding in result.findings))

    def test_wrong_target_scenario_coverage_fails(self):
        records = _records()
        records[3]["applicability"] = {"equals": {"platform": "ios"}}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertFalse(result.valid)
        self.assertTrue(any("scenario" in finding.message for finding in result.findings))

    def test_dependency_cycle_fails(self):
        records = _records()
        records[-1]["depends_on"] = ["TASK-2"]
        records.append({"id": "TASK-2", "kind": "task", "revision": 1, "depends_on": ["TASK-1"]})
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertFalse(result.valid)
        self.assertTrue(any("cycle" in finding.message for finding in result.findings))

    def test_malformed_record_kind_returns_a_finding(self):
        records = _records()
        records[0]["kind"] = ["source"]
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertFalse(result.valid)
        self.assertTrue(any(finding.code == "record_kind" for finding in result.findings))

    def test_accountable_task_must_link_back_to_criterion_and_requirement(self):
        records = _records()
        records[-1]["criterion_ids"] = []
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertFalse(result.valid)
        self.assertTrue(any(finding.code == "task_criterion_link" for finding in result.findings))

    def test_pinned_mapping_references_preserve_obligation_and_authority_links(self):
        string_graph = _records()
        pinned_graph = _records()
        source = pinned_graph[0]
        source_digest = sha256_json(source)
        pinned_graph[1]["source_refs"] = [{"id": "SRC-1", "revision": 1, "digest": source_digest}]
        pinned_graph[1]["criterion_ids"] = [{"id": "AC-1", "revision": 1}]
        pinned_graph[2]["requirement_ids"] = [{"id": "REQ-1", "revision": 1}]
        pinned_graph[2]["scenario_ids"] = [{"id": "SC-1", "revision": 1}]
        pinned_graph[2]["accountable_task"] = "TASK-1"
        pinned_graph[3]["criterion_ids"] = [{"id": "AC-1", "revision": 1}]
        pinned_graph[4]["requirement_ids"] = [{"id": "REQ-1", "revision": 1}]
        pinned_graph[4]["criterion_ids"] = [{"id": "AC-1", "revision": 1}]
        plain = validate_bundle(string_graph, target_inputs={"platform": "web"})
        pinned = validate_bundle(pinned_graph, target_inputs={"platform": "web"})
        self.assertEqual(set(plain.obligations.required_ids), set(pinned.obligations.required_ids))
        self.assertEqual(plain.obligations.evidence_mappings, pinned.obligations.evidence_mappings)
        self.assertTrue(pinned.valid, pinned.findings)

    def test_coverage_must_be_well_formed_and_cannot_reference_unknown_criteria(self):
        records = _records()
        malformed = validate_bundle(records, target_inputs={"platform": "web"}, declared_coverage={"AC-1": True})
        extra = validate_bundle(records, target_inputs={"platform": "web"}, declared_coverage={"UNKNOWN": ["check-1"]})
        self.assertFalse(malformed.valid)
        self.assertTrue(any(f.code == "coverage_shape" for f in malformed.findings))
        self.assertFalse(extra.valid)
        self.assertTrue(any(f.code == "coverage_unknown_criterion" for f in extra.findings))

    def test_required_user_journey_requires_and_records_scenario_coverage(self):
        records = _records()
        records.append({"id": "UJ-1", "kind": "user_journey", "scenario_ids": ["SC-1"]})
        with_coverage = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("UJ-1", with_coverage.obligations.required_ids)
        self.assertIn("SC-1", with_coverage.obligations.evidence_mappings["UJ-1"])
        records[-1]["scenario_ids"] = []
        missing = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertTrue(any(f.code == "missing_scenario_coverage" and f.record_id == "UJ-1" for f in missing.findings))

    def test_requiredness_and_applicability_reject_malformed_or_unknown_values(self):
        records = _records()
        records[1]["obligation"] = "optional"
        invalid_obligation = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("REQ-1", invalid_obligation.obligations.required_ids)
        self.assertTrue(any(f.code == "obligation_value" for f in invalid_obligation.findings))
        unknown_applicability = validate_bundle(_records(), target_inputs={})
        self.assertTrue(any(f.code == "unknown_applicability" for f in unknown_applicability.findings))
        approved_optional = _records()
        approved_optional[1]["obligation"] = "informative"
        approved_optional[1]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        optional = validate_bundle(approved_optional, target_inputs={"platform": "web"})
        self.assertNotIn("REQ-1", optional.obligations.required_ids)

    def test_parent_requirement_link_also_inherits_requiredness_and_requires_reciprocity(self):
        records = _records()
        records[1]["criterion_ids"] = ["AC-2"]
        records[2]["obligation"] = "informative"
        records[2]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("AC-1", result.obligations.required_ids)
        self.assertTrue(any(f.code in {"inherited_obligation", "requirement_criterion_link"} for f in result.findings))

    def test_unhashable_source_authority_status_returns_finding(self):
        records = _records()
        records[0]["authority"]["decision_status"] = []
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertFalse(result.valid)
        self.assertTrue(any(f.code == "source_authority_status" for f in result.findings))

    def test_shape_duplicate_revision_wrong_kind_and_reference_pin_fail(self):
        records = _records()
        records[0]["revision"] = 0
        records[1]["source_refs"] = [{"id": "SRC-1", "revision": 2, "digest": "0" * 64}]
        records.append({"id": "TASK-1", "kind": "task"})
        result = validate_bundle(records, target_inputs={"platform": "web"})
        codes = {finding.code for finding in result.findings}
        self.assertTrue({"record_revision", "duplicate_id", "stale_reference", "wrong_reference_digest"} <= codes)
        wrong_kind = _records()
        wrong_kind[1]["source_refs"] = ["AC-1"]
        self.assertTrue(any(f.code == "wrong_reference_kind" for f in validate_bundle(wrong_kind, target_inputs={"platform": "web"}).findings))


class BundleStoreTests(unittest.TestCase):
    def test_artifacts_are_content_addressed_and_head_writes_use_cas(self):
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "bundle.sqlite3")
            digest = store.put_artifact(b"approved payload")
            self.assertEqual(sha256_bytes(b"approved payload"), digest)
            self.assertEqual(b"approved payload", store.read_artifact(digest))
            self.assertEqual(1, store.append_event("planning", 0, "created", {"sha": digest}))
            with self.assertRaises(ConcurrentWriteError):
                store.append_event("planning", 0, "stale", {})

    def test_artifact_read_rejects_stored_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "bundle.sqlite3")
            with self.assertRaises(DigestMismatchError):
                store.read_artifact("0" * 64)

    def test_event_sha_binds_stream_type_revision_payload_and_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.sqlite3"
            store = BundleStore(path)
            first_revision = store.append_event("planning", 0, "recorded", {"value": 1})
            first_head = store.read_head("planning")
            self.assertEqual(1, first_revision)
            second_revision = store.append_event("planning", 1, "approved", {"value": 1})
            store.append_event("review", 0, "recorded", {"value": 1})
            second_head = store.read_head("planning")
            self.assertEqual(2, second_revision)
            self.assertNotEqual(first_head.digest, second_head.digest)
            events = BundleStore(path).events("planning")
            self.assertEqual(first_head.digest, events[0]["event_sha256"])
            self.assertEqual(first_head.digest, events[1]["parent_sha256"])
            self.assertEqual(second_head.digest, events[1]["event_sha256"])
            self.assertNotEqual(second_head.digest, BundleStore(path).read_head("review").digest)

    def test_event_idempotency_binds_exact_operation_and_survives_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.sqlite3"
            first = BundleStore(path)
            revision = first.append_event("planning", 0, "created", {"value": 1}, idempotency_key="event-1")
            second = BundleStore(path)
            self.assertEqual(revision, second.append_event("planning", 0, "created", {"value": 1}, idempotency_key="event-1"))
            self.assertEqual(1, len(second.events("planning")))
            with self.assertRaises(ConcurrentWriteError):
                second.append_event("planning", 0, "changed", {"value": 1}, idempotency_key="event-1")
            with self.assertRaises(ConcurrentWriteError):
                second.append_event("planning", 0, "created", {"value": 2}, idempotency_key="event-1")

    def test_event_idempotency_binds_stream_and_parent_and_events_can_be_sliced(self):
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "bundle.sqlite3")
            store.append_event("planning", 0, "created", {"value": 1}, idempotency_key="same-key")
            with self.assertRaises(ConcurrentWriteError):
                store.append_event("review", 0, "created", {"value": 1}, idempotency_key="same-key")
            store.append_event("planning", 1, "approved", {"value": 2})
            self.assertEqual([2], [event["revision"] for event in store.events("planning", after_revision=1)])
            with self.assertRaises(ConcurrentWriteError):
                store.append_event("planning", 1, "created", {"value": 1}, idempotency_key="same-key")

    def test_empty_idempotency_key_is_rejected_but_omission_is_allowed(self):
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "bundle.sqlite3")
            with self.assertRaises(ValidationError):
                store.append_event("planning", 0, "created", {}, idempotency_key="")
            self.assertEqual(1, store.append_event("planning", 0, "created", {}))

    def test_artifact_and_event_argument_validation_and_authority_ledger_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "bundle.sqlite3")
            with self.assertRaises(ValidationError):
                store.put_artifact({}, media_type=" ")
            with self.assertRaises(ValidationError):
                store.append_event("planning", -1, "created", {})
            with self.assertRaises(ValidationError):
                store.append_event("planning", 0, " ", {})
            with self.assertRaises(ValidationError):
                store.append_event(" ", 0, "created", {})
            self.assertIsNone(store.authority_grant("missing"))
            store.resolve_authority_grant("key", "receipt", "principal", "digest")
            self.assertEqual("receipt", store.authority_grant("key")["receipt_id"])


if __name__ == "__main__":
    unittest.main()
