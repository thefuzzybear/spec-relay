import hashlib
import base64
import importlib.util
import json
import os
import subprocess
import sys
import struct
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.dont_write_bytecode = True


def _load_pinned_context_overlay():
    """Validate the coordinator-provided wheel overlay before package imports."""
    overlay = Path(os.environ["UB_P0_CONTEXT_DEPS"]).resolve(strict=True)
    receipt_path = Path(os.environ["UB_P0_CONTEXT_DEPS_RECEIPT"]).resolve(strict=True)
    if hashlib.sha256(receipt_path.read_bytes()).hexdigest() != "fe2602db5857257e3a4dd1315d011eb17c177108f122d4d001cf29eee9e6e465":
        raise RuntimeError("The pinned JCS overlay receipt changed.")
    receipt = json.loads(receipt_path.read_text())
    if Path(receipt.get("overlay", "")).resolve(strict=True) != overlay or receipt.get("wheel_sha256") != "520d690b448ecf0703691c76e1a34a24ddcd4fc5bc41d589cb7c58ec651bcd48":
        raise RuntimeError("The JCS overlay does not match its approved receipt.")
    actual = {}
    for path in overlay.rglob("*"):
        if path.is_file():
            relative = path.relative_to(overlay).as_posix()
            if "__pycache__" in path.parts or path.suffix == ".pth" or path.name == "sitecustomize.py":
                raise RuntimeError("The JCS overlay contains a cache or executable path configuration.")
            actual[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != receipt.get("files"):
        raise RuntimeError("The JCS overlay inventory differs from its receipt.")
    if importlib.util.find_spec("rfc8785") is not None:
        raise RuntimeError("An unapproved rfc8785 module is already importable.")
    sys.path.insert(0, str(overlay))


_load_pinned_context_overlay()

from ub_execute.context_bundle.contracts import validate_bundle as _validate_bundle
from ub_execute.context_bundle.errors import ConcurrentWriteError, DigestMismatchError, ValidationError
from ub_execute.context_bundle.identity import (
    canonical_json,
    frozen_bundle_sha256,
    review_content_sha256,
    sha256_bytes,
    sha256_json,
)
from ub_execute.context_bundle.storage import BundleStore


def validate_bundle(records, *, target_inputs=None, declared_coverage=None, **kwargs):
    """Treat raw, legacy-shaped fixtures as explicit non-ready draft input."""
    return _validate_bundle(records, mode="draft", target_inputs=target_inputs,
                            declared_coverage=declared_coverage, **kwargs)


class _TestGitCapturePolicy:
    def identity(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity
        return CapturePolicyIdentity("test-git-policy", "v1", "b" * 64)

    def admit_paths(self, requested):
        return True

    def admit_packet(self, packet):
        return True

    def admit_file(self, path, content):
        return True


class _TestWorkspaceCaptureAdapter:
    """Small in-memory adapter with the same explicit policy seam as Git."""

    from ub_execute.context_bundle.capture import CapturePolicyIdentity as _PolicyIdentity

    TEST_POLICY = _PolicyIdentity("test-host-policy", "v1", "a" * 64)

    def capture_policy_identity(self):
        return self.TEST_POLICY

    def snapshot_for_policy(self, expected_identity):
        from ub_execute.context_bundle.capture import CapturePolicyDenied

        if self.capture_policy_identity() != expected_identity:
            raise CapturePolicyDenied("The test adapter policy changed.")
        return self.snapshot()


def _test_classification_context(record, sources, *, target_sha="1" * 64, catalog_sha="2" * 64,
                                 changes=None, parent=0, head=None):
    from ub_execute.context_bundle.identity import ClassificationContext, RawSourceIdentity
    refs = tuple(sources)
    if record.kind == "source":
        refs = tuple((*refs, record))
    raw = tuple(RawSourceIdentity(ref, ref.content_sha256, "text/plain", 1) for ref in refs)
    return ClassificationContext(raw, target_sha, catalog_sha, changes or {}, parent, head)


def _records():
    return [
        {"id": "SRC-1", "kind": "source", "revision": 1, "authority": {"decision_status": "approved"}},
        {"id": "REQ-1", "kind": "requirement", "revision": 1, "criterion_ids": ["AC-1"], "source_refs": ["SRC-1"]},
        {"id": "AC-1", "kind": "acceptance_criterion", "revision": 1, "requirement_ids": ["REQ-1"], "scenario_ids": ["SC-1"], "accountable_task": "TASK-1"},
        {"id": "SC-1", "kind": "scenario", "revision": 1, "criterion_ids": ["AC-1"], "applicability": {"equals": {"platform": "web"}}},
        {"id": "TASK-1", "kind": "task", "revision": 1, "requirement_ids": ["REQ-1"], "criterion_ids": ["AC-1"]},
    ]


class BundleIdentityTests(unittest.TestCase):
    def test_in_memory_capture_fixture_declares_policy_without_empty_packet_admission(self):
        class PacketSensitiveAdapter(_TestWorkspaceCaptureAdapter):
            def admit_packet(self, packet):
                if packet == b"":
                    raise AssertionError("policy identity must not be inferred from an empty packet")
                return self.TEST_POLICY

        adapter = PacketSensitiveAdapter()
        self.assertEqual(adapter.TEST_POLICY, adapter.capture_policy_identity())

    def test_draft_source_labels_never_resolve_authority(self):
        for status in ("approved", "accepted"):
            with self.subTest(status=status):
                result = validate_bundle([
                    {
                        "id": "SRC-DRAFT-AUTH",
                        "kind": "source",
                        "revision": 1,
                        "authority": {"decision_status": status},
                    }
                ])
                self.assertFalse(result.valid, result.findings)
                self.assertEqual(
                    [("source_authority_unverified", "SRC-DRAFT-AUTH")],
                    [
                        (finding.code, finding.record_id)
                        for finding in getattr(result, "unresolved_authority", ())
                    ],
                )
                self.assertIs(getattr(result, "authority_resolved", None), False)
                self.assertFalse(result.canonicalizable)
                self.assertEqual((), result.structural_findings)
                self.assertEqual((), result.coverage_findings)
                self.assertEqual(result.unresolved_authority, result.authority_findings)
                self.assertEqual(result.authority_findings, result.findings)
                self.assertIn("record-body labels", getattr(result, "unresolved_authority", ())[0].message)
                self.assertFalse(result.freeze_ready)

    def test_validation_views_partition_findings_and_unknown_codes_fail_closed(self):
        from dataclasses import replace
        from collections import Counter
        from ub_execute.context_bundle.contracts import Finding

        records = _records()
        records[1]["source_refs"] = ["SRC-MISSING"]
        result = validate_bundle(
            records, target_inputs={"platform": "web"}, declared_coverage={"AC-1": True},
        )
        categories = (
            ("structural", result.structural_findings),
            ("authority", result.authority_findings),
            ("coverage", result.coverage_findings),
        )
        flattened = tuple(item for _, findings in categories for item in findings)
        self.assertEqual(Counter(result.findings), Counter(flattened))
        self.assertTrue(all(findings for _, findings in categories))
        category_codes = {item.code: category for category, findings in categories for item in findings}
        for category, findings in categories:
            self.assertEqual(
                findings,
                tuple(item for item in result.findings if category_codes.get(item.code) == category),
            )
        self.assertFalse(result.valid)
        self.assertFalse(result.authority_resolved)
        self.assertFalse(result.freeze_ready)

        with self.assertRaisesRegex(ValidationError, "Unclassified validation finding"):
            replace(result, findings=(Finding("unknown_code", "unclassified"),), unresolved_authority=())
        with self.assertRaisesRegex(ValidationError, "Unresolved authority entries must be authority findings"):
            replace(result, findings=(), unresolved_authority=(Finding("dangling_reference", "not authority"),))

    def test_draft_validation_is_not_canonicalizable_and_canonical_coverage_is_separate(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        draft = validate_bundle(_records(), target_inputs={"platform": "web"})
        self.assertFalse(draft.canonicalizable)
        self.assertTrue(draft.authority_findings)

        journey = CanonicalRecord("UJ-COVERAGE", 1, "user_journey", 1, {"scenario_ids": []})
        canonical = validate_graph_bundle((journey,), (), mode="canonical")
        self.assertTrue(canonical.canonicalizable)
        self.assertTrue(any(item.code == "missing_scenario_coverage" for item in canonical.coverage_findings))
        self.assertFalse(canonical.valid)
        self.assertFalse(canonical.freeze_ready)

    def test_canonical_json_and_invalid_inputs(self):
        self.assertEqual('{"a":1,"é":"ok"}'.encode(), canonical_json({"é": "ok", "a": 1}))
        with self.assertRaises(ValidationError):
            canonical_json({"not_finite": float("nan")})
        with self.assertRaises(ValidationError):
            review_content_sha256(["not", "an", "object"])

    def test_v3_product_numbers_roundtrip_and_shared_rfc_vectors(self):
        import rfc8785
        from ub_execute.context_bundle.identity import (
            CanonicalRecord, IDENTITY_VERSION, PRODUCT_VALUE_DOMAIN, parse_json_strict,
        )
        from ub_execute.context_bundle.storage import BundleStore

        self.assertEqual(3, IDENTITY_VERSION)
        self.assertEqual("spec-relay-safe-number-v3", PRODUCT_VALUE_DOMAIN)
        fixture_path = Path(__file__).parent / "fixtures/context_bundle/serialization_jcs_v1.json"
        self.assertEqual("02b36516f47559bb72bcf9485311a709d7d87fc87f52fd1c91dee7b0ebdc1434",
                         hashlib.sha256(fixture_path.read_bytes()).hexdigest())
        fixture = json.loads(fixture_path.read_text())
        for vector in fixture["rfc_vectors"]:
            if "ieee754_hex" in vector:
                value = struct.unpack(">d", bytes.fromhex(vector["ieee754_hex"]))[0]
            else:
                value = vector["input"]
            if vector.get("expected_rejection"):
                with self.assertRaises((ValueError, TypeError)):
                    rfc8785.dumps(value)
            else:
                encoded = rfc8785.dumps(value)
                self.assertEqual(vector["canonical_utf8"].encode(), encoded, vector["name"])
                self.assertEqual(vector["sha256"], hashlib.sha256(encoded).hexdigest(), vector["name"])
        node = os.environ["UB_P0_REFERENCE_NODE"]
        harness = Path(__file__).parent / "fixtures/context_bundle/verify_jcs_v1.mjs"
        self.assertEqual("49507a9e6b54e7081ce95603b704fe3dc85748a9be6f22a0ab44c80a6a90c490",
                         hashlib.sha256(harness.read_bytes()).hexdigest())
        verified = subprocess.run([node, str(harness), str(fixture_path)], capture_output=True, check=True, text=True)
        self.assertTrue(json.loads(verified.stdout)["passed"])
        for vector in fixture["product_vectors"]:
            with self.subTest(vector=vector["name"]):
                if "input" in vector:
                    value = vector["input"]
                    encoded = canonical_json(value)
                    self.assertEqual(encoded, canonical_json(parse_json_strict(encoded)))
                    continue
                if "ieee754_hex" in vector:
                    value = struct.unpack(">d", bytes.fromhex(vector["ieee754_hex"]))[0]
                    if vector["writer"] == "reject":
                        with self.assertRaises(ValidationError):
                            canonical_json(value)
                        with self.assertRaises(ValidationError):
                            parse_json_strict(vector["jcs_token"])
                    else:
                        encoded = canonical_json(value)
                        self.assertEqual(vector["jcs_token"].encode(), encoded)
                        self.assertEqual(encoded, canonical_json(parse_json_strict(encoded)))
                elif "json_token" in vector:
                    with self.assertRaises(ValidationError):
                        parse_json_strict(vector["json_token"])
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "numeric-records.sqlite3")
            accepted = (-(2**53 - 1), 2**53 - 1, 1e21, 1.0, -0.0)
            for index, number in enumerate(accepted):
                record = CanonicalRecord(f"NUM-{index}", 1, "requirement", 1, {"value": number})
                envelope = {
                    "id": record.id, "revision": record.revision, "kind": record.kind,
                    "schema_version": record.schema_version, "body": record.body,
                }
                original_bytes = canonical_json(envelope)
                digest = store.put_artifact(original_bytes, "application/json")
                reloaded_bytes = store.read_artifact(digest)
                reloaded = parse_json_strict(reloaded_bytes)
                reconstructed = CanonicalRecord(
                    reloaded["id"], reloaded["revision"], reloaded["kind"],
                    reloaded["schema_version"], reloaded["body"],
                )
                self.assertEqual(original_bytes, reloaded_bytes)
                self.assertEqual(record.content_sha256, reconstructed.content_sha256)

    def test_public_jcs_product_rejects_float_tokens_that_cannot_strictly_roundtrip(self):
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import canonical_json

        for value in (1e20, float(2**53)):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                canonical_json({"n": value})

    def test_jcs_rejects_non_string_keys_at_nested_record_and_metadata_boundaries(self):
        from ub_execute.context_bundle.identity import CanonicalRecord

        invalid_values = ({1: "int"}, {True: "bool"}, {None: "null"}, {"nested": [{2: "int"}]})
        for value in invalid_values:
            with self.subTest(value=value), self.assertRaises(ValidationError):
                CanonicalRecord("REC-1", 1, "requirement", 1, value)
            with self.subTest(metadata=value), self.assertRaises(ValidationError):
                frozen_bundle_sha256("a" * 64, "b" * 64, "c" * 64, "d" * 64, metadata=value)

    def test_context_identity_purposes_are_closed_and_profile_is_v3(self):
        from ub_execute.context_bundle.identity import (
            IDENTITY_VERSION, PRODUCT_VALUE_DOMAIN, SERIALIZATION_PROFILE,
            context_identity_sha256, verify_context_identity_envelope,
        )

        first = context_identity_sha256("classification_target", {"x": 1})
        self.assertNotEqual(first, context_identity_sha256("classification_target", {"x": 2}))
        with self.assertRaises(ValidationError):
            context_identity_sha256("caller_selected_exclusion", {"x": 1})
        envelope = {
            "identity_version": IDENTITY_VERSION, "serialization_profile": SERIALIZATION_PROFILE,
            "product_value_domain": PRODUCT_VALUE_DOMAIN, "purpose": "classification_target", "payload": {"x": 1},
        }
        self.assertEqual(first, verify_context_identity_envelope(envelope, "classification_target"))
        with self.assertRaises(ValidationError):
            verify_context_identity_envelope({**envelope, "identity_version": 2}, "classification_target")
        with self.assertRaises(ValidationError):
            verify_context_identity_envelope({**envelope, "product_value_domain": "other"}, "classification_target")

    def test_canonical_record_and_graph_edge_constructor_matrix(self):
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge, graph_binding_sha256

        for values in (
            ("", 1, "source", 1, {}),
            ("SRC-1", True, "source", 1, {}),
            ("SRC-1", 1, " ", 1, {}),
            ("SRC-1", 1, "source", True, {}),
            ("SRC-1", 1, "source", 1, []),
        ):
            with self.subTest(record=values), self.assertRaises(ValidationError):
                CanonicalRecord(*values)
        source = CanonicalRecord("SRC-1", 1, "source", 1, {})
        target = CanonicalRecord("REQ-1", 1, "requirement", 1, {})
        for values in (
            (" ", source.reference(), target.reference(), {}),
            ("relation.v1", {}, target.reference(), {}),
            ("relation.v1", source.reference(), target.reference(), []),
        ):
            with self.subTest(edge=values), self.assertRaises(ValidationError):
                GraphEdge(*values)
        with self.assertRaises(ValidationError):
            graph_binding_sha256("not-records", ())
        for invalid_records, invalid_edges in (("", ()), ((), ""), (b"", ())):
            with self.subTest(records=invalid_records, edges=invalid_edges), self.assertRaises(ValidationError):
                graph_binding_sha256(invalid_records, invalid_edges)
        with self.assertRaises(ValidationError):
            graph_binding_sha256((source, source), ())
        with self.assertRaises(ValidationError):
            graph_binding_sha256((source,), "not-edges")

    def test_review_digest_rejects_every_closed_envelope_attachment(self):
        payload = {"requirements": ["REQ-1"], "policy": {"id": "P1"}}
        digest = review_content_sha256(payload)
        changed = {**payload, "requirements": ["REQ-2"]}
        self.assertNotEqual(digest, review_content_sha256(changed))
        for field in ("envelope", "freeze_approval", "frozen_bundle_sha256", "report_set", "report_set_sha256", "review_content_sha256", "review_reports"):
            with self.subTest(field=field), self.assertRaises(ValidationError):
                review_content_sha256({**payload, field: {"attached": True}})
        self.assertNotEqual(digest, review_content_sha256({**payload, "excluded_paths": ["requirements"]}))

    def test_named_serialization_profile_is_the_canonical_json_contract(self):
        from ub_execute.context_bundle.identity import SERIALIZATION_PROFILE

        self.assertEqual("spec-relay-jcs-v1", SERIALIZATION_PROFILE)
        self.assertEqual(b'{"a":1,"z":2}', canonical_json({"z": 2, "a": 1}))

    def test_jcs_size_depth_safe_integer_and_non_json_boundaries(self):
        from ub_execute.context_bundle.identity import MAX_JSON_DEPTH, MAX_JSON_BYTES, MAX_SAFE_INTEGER, parse_json_strict

        self.assertEqual(MAX_SAFE_INTEGER, int(canonical_json(MAX_SAFE_INTEGER)))
        self.assertEqual(-MAX_SAFE_INTEGER, int(canonical_json(-MAX_SAFE_INTEGER)))
        for value in (MAX_SAFE_INTEGER + 1, -(MAX_SAFE_INTEGER + 1), {"x": {1, 2}}, object()):
            with self.subTest(value=repr(value)), self.assertRaises(ValidationError):
                canonical_json(value)
        accepted = None
        for _ in range(MAX_JSON_DEPTH):
            accepted = [accepted]
        canonical_json(accepted)
        with self.assertRaises(ValidationError):
            canonical_json([accepted])
        exact_text = "x" * (MAX_JSON_BYTES - 2)
        exact_bytes = canonical_json(exact_text)
        self.assertEqual(MAX_JSON_BYTES, len(exact_bytes))
        self.assertEqual(exact_text, parse_json_strict(exact_bytes))
        with self.assertRaises(ValidationError):
            canonical_json("x" * (MAX_JSON_BYTES - 1))
        with self.assertRaises(ValidationError):
            parse_json_strict(b'"' + b"x" * (MAX_JSON_BYTES - 1) + b'"')
        with self.assertRaises(ValidationError):
            canonical_json("x" * MAX_JSON_BYTES)

    def test_record_and_reference_exact_boundary_contract(self):
        from ub_execute.context_bundle.identity import CanonicalRecord, RecordRef

        valid = CanonicalRecord("REC-1", 1, "requirement", 1, {"title": "valid"})
        self.assertEqual(valid.reference(), RecordRef.from_value(valid.reference().to_mapping()))
        for revision in (0, -1, True, 1.0, "1"):
            with self.subTest(revision=revision), self.assertRaises(ValidationError):
                CanonicalRecord("REC-1", revision, "requirement", 1, {})
        for schema_version in (0, -1, True, 1.0, "1"):
            with self.subTest(schema_version=schema_version), self.assertRaises(ValidationError):
                CanonicalRecord("REC-1", 1, "requirement", schema_version, {})
        for record_id, kind in (("", "requirement"), ("REC-1", " ")):
            with self.subTest(record_id=record_id, kind=kind), self.assertRaises(ValidationError):
                CanonicalRecord(record_id, 1, kind, 1, {})
        for digest in ("", "A" * 64, "g" * 64, "a" * 63, "a" * 65):
            with self.subTest(digest=digest), self.assertRaises(ValidationError):
                RecordRef("REC-1", 1, "requirement", 1, digest)
        for revision in (0, True, 1.0, "1"):
            with self.subTest(reference_revision=revision), self.assertRaises(ValidationError):
                RecordRef("REC-1", revision, "requirement", 1, valid.content_sha256)

    def test_capture_json_rules_allow_declared_snapshot_budget_without_changing_identity_default(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter
        from ub_execute.context_bundle.identity import MAX_JSON_BYTES, MAX_CAPTURE_JSON_BYTES, canonical_json

        self.assertEqual(10 * 1024 * 1024, MAX_CAPTURE_JSON_BYTES)
        self.assertEqual(1_048_576, MAX_JSON_BYTES)
        with self.assertRaises(ValidationError):
            canonical_json("x" * (MAX_JSON_BYTES + 10))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            content_limit = GitWorkingTreeCaptureAdapter.MAX_FILE_CONTENT_BYTES
            (root / "large.bin").write_bytes(b"x" * content_limit)
            adapter = GitWorkingTreeCaptureAdapter(root, ("large.bin",), lambda: {"principal_id": "host:test", "issuer": "fixture"})
            snapshot = adapter.snapshot()
            self.assertGreater(len(snapshot), MAX_JSON_BYTES)
            self.assertLessEqual(len(snapshot), GitWorkingTreeCaptureAdapter.MAX_SNAPSHOT_BYTES)
            manifest = json.loads(snapshot)
            self.assertEqual(content_limit, len(base64.b64decode(manifest["files"][0]["content_base64"])))
            self.assertIsNone(adapter.patch_bytes(snapshot, snapshot))
            self.assertEqual("git-working-tree-snapshot-v2", manifest["snapshot_version"])
            self.assertEqual(MAX_CAPTURE_JSON_BYTES, manifest["snapshot_rules"]["max_snapshot_bytes"])
            self.assertEqual(content_limit, manifest["snapshot_rules"]["max_file_content_bytes"])
            (root / "second.bin").write_bytes(b"y" * (content_limit // 2))
            (root / "large.bin").write_bytes(b"x" * (content_limit // 2))
            aggregate_adapter = GitWorkingTreeCaptureAdapter(
                root, ("large.bin", "second.bin"), lambda: {"principal_id": "host:test", "issuer": "fixture"},
            )
            aggregate = aggregate_adapter.snapshot()
            self.assertGreater(len(aggregate), MAX_JSON_BYTES)
            (root / "second.bin").write_bytes(b"y" * (content_limit // 2 + 1))
            with self.assertRaises(ValidationError):
                aggregate_adapter.snapshot()

            (root / "large.bin").write_bytes(b"x" * (content_limit + 1))
            with self.assertRaises(ValidationError):
                adapter.snapshot()

    def test_git_inventory_cardinality_sorting_and_lease_lifecycle(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            base = GitWorkingTreeCaptureAdapter(root, ("z.txt", "a.txt", "m.txt"), lambda: {"principal_id": "host:test", "issuer": "fixture"})
            self.assertEqual(["a.txt", "m.txt", "z.txt"], json.loads(base.snapshot())["selected_paths"])
            self.assertEqual(512, len(GitWorkingTreeCaptureAdapter(root, ("x" * 512,), lambda: {}).paths[0]))
            full_inventory = tuple(f"missing/{index:03}" for index in range(512))
            full = GitWorkingTreeCaptureAdapter(root, full_inventory, lambda: {})
            self.assertEqual(512, len(json.loads(full.snapshot())["selected_paths"]))
            for invalid in (None, 0, "x", b"x", (), tuple(f"f-{index:03}" for index in range(513)), ("",), (None,)):
                with self.subTest(inventory=repr(invalid)), self.assertRaises(ValidationError):
                    GitWorkingTreeCaptureAdapter(root, invalid, lambda: {})
            two_component_512 = "a" * 250 + "/" + "b" * 261
            two_component_513 = "a" * 250 + "/" + "b" * 262
            GitWorkingTreeCaptureAdapter(root, (two_component_512,), lambda: {})
            with self.assertRaises(ValidationError):
                GitWorkingTreeCaptureAdapter(root, (two_component_513,), lambda: {})
            with self.assertRaises(ValidationError):
                GitWorkingTreeCaptureAdapter(root, ("a.txt",), None)
            with tempfile.TemporaryDirectory() as non_git:
                with self.assertRaises(ValidationError):
                    GitWorkingTreeCaptureAdapter(non_git, ("file",), lambda: {})

            first = GitWorkingTreeCaptureAdapter(root, ("a.txt",), lambda: {})
            second = GitWorkingTreeCaptureAdapter(root, ("a.txt",), lambda: {})
            for operation in ("", "   "):
                with self.subTest(operation=operation), self.assertRaises(ConcurrentWriteError):
                    first.acquire_edit_lease(operation)
            token = first.acquire_edit_lease("owned-edit")
            self.assertTrue(first.edit_lease_valid(token))
            self.assertFalse(first.edit_lease_valid("unknown"))
            with self.assertRaises(ConcurrentWriteError):
                second.acquire_edit_lease("rival-edit")
            self.assertTrue(first.release_edit_lease(token))
            self.assertFalse(first.release_edit_lease(token))
            self.assertFalse(first.edit_lease_valid(token))
            self.assertFalse(second.release_edit_lease("unknown"))

    def test_git_snapshot_patch_preserves_binary_and_executable_changes(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            nested = root / "nested"
            nested.mkdir()
            binary = nested / "payload.bin"
            binary.write_bytes(b"before\x00\xff")
            mode = root / "run.sh"
            mode.write_bytes(b"#!/bin/sh\necho before\n")
            before_adapter = GitWorkingTreeCaptureAdapter(root, ("nested/payload.bin", "run.sh", "gone.txt"), lambda: {})
            before = before_adapter.snapshot()
            binary.write_bytes(b"after\x00\xfe")
            mode.chmod(0o755)
            (root / "gone.txt").write_bytes(b"created")
            after = before_adapter.snapshot()
            patch = before_adapter.patch_bytes(before, after)
            self.assertIsNotNone(patch)
            self.assertIn(b"diff --git a/nested/payload.bin b/nested/payload.bin", patch)
            self.assertIn(b"diff --git a/run.sh b/run.sh", patch)
            self.assertIn(b"100644", patch)
            self.assertIn(b"100755", patch)
            self.assertIn(b"GIT binary patch", patch)
            self.assertIn(b"diff --git a/gone.txt b/gone.txt", patch)
            self.assertIsNone(before_adapter.patch_bytes(before, before))

    def test_git_capture_fails_closed_without_nofollow_support_and_rejects_directories(self):
        from unittest.mock import patch
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "folder").mkdir()
            (Path(outside) / "sentinel.txt").write_bytes(b"outside")
            adapter = GitWorkingTreeCaptureAdapter(root, ("folder",), lambda: {})
            with self.assertRaises(ValidationError):
                adapter.snapshot()
            parent_link = root / "linked-parent"
            parent_link.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValidationError):
                GitWorkingTreeCaptureAdapter(root, ("linked-parent/sentinel.txt",), lambda: {}).snapshot()
            regular_file_adapter = GitWorkingTreeCaptureAdapter(root, ("missing.txt",), lambda: {})
            with patch("os.O_NOFOLLOW", None):
                with self.assertRaises(ValidationError):
                    regular_file_adapter.snapshot()

    def test_frozen_digest_binds_report_approval_policy_and_metadata(self):
        args = ("a" * 64, "b" * 64, "c" * 64, "d" * 64)
        default_metadata = frozen_bundle_sha256(*args)
        self.assertEqual(default_metadata, frozen_bundle_sha256(*args, metadata=None))
        base = frozen_bundle_sha256(*args, metadata={"revision": 1})
        self.assertNotEqual(base, frozen_bundle_sha256(*args[:3], "e" * 64, metadata={"revision": 1}))
        self.assertEqual(64, len(base))
        with self.assertRaises(ValidationError):
            frozen_bundle_sha256("bad", *args[1:])
        with self.assertRaises(ValidationError):
            frozen_bundle_sha256(*args, metadata=["not", "an", "object"])

    def test_classification_target_preimage_binds_graph_policy_sources_and_prior_manifest(self):
        from ub_execute.context_bundle.identity import RecordRef, classification_target_sha256_for

        target = RecordRef("AC-1", 1, "acceptance_criterion", 1, "a" * 64)
        sources = (
            RecordRef("SRC-2", 1, "source", 1, "c" * 64),
            RecordRef("SRC-1", 1, "source", 1, "b" * 64),
        )
        context = _test_classification_context(target, sources)
        base = classification_target_sha256_for(target, sources, "d" * 64, "e" * 64, "f" * 64, context)
        self.assertEqual(base, classification_target_sha256_for(target, tuple(reversed(sources)), "d" * 64, "e" * 64, "f" * 64, context))
        for graph, policy, prior in (("0" * 64, "e" * 64, "f" * 64), ("d" * 64, "0" * 64, "f" * 64), ("d" * 64, "e" * 64, "0" * 64)):
            self.assertNotEqual(base, classification_target_sha256_for(target, sources, graph, policy, prior, context))
        with self.assertRaises(ValidationError):
            classification_target_sha256_for(target, (sources[0], sources[0]), "d" * 64, "e" * 64, "f" * 64)
        no_prior = classification_target_sha256_for(target, sources, "d" * 64, "e" * 64, None, context)
        self.assertNotEqual(no_prior, base)
        changed_target = RecordRef("AC-1", 2, "acceptance_criterion", 1, "a" * 64)
        changed_source = (RecordRef("SRC-2", 1, "source", 1, "0" * 64), sources[1])
        self.assertNotEqual(base, classification_target_sha256_for(changed_target, sources, "d" * 64, "e" * 64, "f" * 64, context))
        changed_context = _test_classification_context(target, changed_source)
        self.assertNotEqual(base, classification_target_sha256_for(target, changed_source, "d" * 64, "e" * 64, "f" * 64, changed_context))
        for changed in (
            _test_classification_context(target, sources, target_sha="8" * 64),
            _test_classification_context(target, sources, catalog_sha="9" * 64),
            _test_classification_context(target, sources, changes={"source": "updated"}),
            _test_classification_context(target, sources, parent=1),
            _test_classification_context(target, sources, head="0" * 64),
        ):
            self.assertNotEqual(base, classification_target_sha256_for(target, sources, "d" * 64, "e" * 64, "f" * 64, changed))

    def test_classification_target_invalid_contract_matrix(self):
        from ub_execute.context_bundle.identity import RecordRef, classification_target_sha256_for

        target = RecordRef("AC-1", 1, "acceptance_criterion", 1, "a" * 64)
        source = RecordRef("SRC-1", 1, "source", 1, "b" * 64)
        for args in (
            ({}, (source,), "c" * 64, "d" * 64, None),
            (target, "not-a-sequence", "c" * 64, "d" * 64, None),
            (target, "", "c" * 64, "d" * 64, None),
            (target, ("untyped",), "c" * 64, "d" * 64, None),
            (target, (source,), "bad", "d" * 64, None),
            (target, (source,), "c" * 64, "bad", None),
            (target, (source,), "c" * 64, "d" * 64, "bad"),
        ):
            with self.subTest(args=args), self.assertRaises(ValidationError):
                classification_target_sha256_for(*args)

    def test_typed_capture_and_check_contract_shape_matrix(self):
        from ub_execute.context_bundle.capture import CaptureRequest
        from ub_execute.context_bundle.contracts import (
            ClassificationProof, CheckDefinition, CheckRef, ObservedCheck, PlannedCoverage,
        )

        actor = {"principal_id": "operator", "issuer": "host"}
        from ub_execute.context_bundle.capture import CapturePolicyIdentity
        valid_request = CaptureRequest(
            "edit-1", actor, "a" * 64, None,
            CapturePolicyIdentity("test-policy", "v1", "b" * 64),
        )
        with self.assertRaises(TypeError):
            valid_request.actor["principal_id"] = "changed"
        for values in (
            {"key": " ", "actor": actor, "packet_sha256": "a" * 64, "parent_sha256": None},
            {"key": "edit", "actor": {"principal_id": "p"}, "packet_sha256": "a" * 64, "parent_sha256": None},
            {"key": "edit", "actor": actor, "packet_sha256": "bad", "parent_sha256": None},
            {"key": "edit", "actor": actor, "packet_sha256": "a" * 64, "parent_sha256": "bad"},
        ):
            with self.subTest(values=values), self.assertRaises(ValidationError):
                CaptureRequest(**values)

        good_proof = ClassificationProof("REQ-1", 1, "a" * 64, "b" * 64, "c" * 64,
                                         "receipt", "stream", "d" * 64)
        for field, value in (("record_id", " "), ("record_revision", True),
                             ("record_sha256", "bad"), ("receipt_id", "")):
            with self.subTest(field=field), self.assertRaises(ValidationError):
                from dataclasses import replace
                replace(good_proof, **{field: value})

        good_check = CheckDefinition.create(
            id="CHECK-1", revision=1, check_type="unit", owner="TASK-1",
            requirement_ids=("REQ-1",), criterion_ids=("AC-1",),
            profile="context_acceptance_v1", applicability={},
        )
        for fields in (
            {"id": " "}, {"revision": True}, {"check_type": ""},
            {"owner": ""}, {"profile": ""}, {"content_sha256": "0" * 64},
        ):
            with self.subTest(fields=fields), self.assertRaises(ValidationError):
                from dataclasses import replace
                replace(good_check, **fields)
        for values in (
            ("", 1, "a" * 64), ("CHECK-1", True, "a" * 64),
            ("CHECK-1", 1, "bad"),
        ):
            with self.subTest(values=values), self.assertRaises(ValidationError):
                CheckRef(*values)
        for values in (
            ("", 1, "a" * 64, "passed", "b" * 64),
            ("CHECK-1", True, "a" * 64, "passed", "b" * 64),
            ("CHECK-1", 1, "bad", "passed", "b" * 64),
            ("CHECK-1", 1, "a" * 64, "unknown", "b" * 64),
        ):
            with self.subTest(values=values), self.assertRaises(ValidationError):
                ObservedCheck(*values)
        for values in (("", ()), ("AC-1", "bad"), ("AC-1", (good_check.reference(), good_check.reference()))):
            with self.subTest(values=values), self.assertRaises(ValidationError):
                PlannedCoverage(*values)

    def test_source_span_and_derivative_validation_matrix(self):
        from ub_execute.context_bundle.contracts import (
            SourceArtifact, normalized_source_derivative,
        )

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "bundle.sqlite3")
            source = SourceArtifact.from_bytes(b"abc", locator="spec.md", artifact_store=store, spans=((0, 3),))
            for spans in ("bad", ((0,),), ((True, 2),), ((-1, 2),), ((2, 1),), ((0, 4),)):
                with self.subTest(spans=spans), self.assertRaises(ValidationError):
                    SourceArtifact.from_bytes(b"abc", locator="spec.md", artifact_store=store, spans=spans)
            for transform_id, version in (("", "1"), ("normalize", " ")):
                with self.subTest(transform_id=transform_id, version=version), self.assertRaises(ValidationError):
                    normalized_source_derivative(source, b"abc", transform_id=transform_id,
                                                transform_version=version, artifact_store=store)

    def test_obligation_manifest_rejects_invalid_fields_before_digest_reuse(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import ObligationManifest

        manifest = validate_bundle(_records(), target_inputs={"platform": "web"}).obligations
        cases = (
            {"required_ids": ("REQ-1", "REQ-1")},
            {"owners": {"REQ-1": " "}},
            {"evidence_mappings": {" ": ("check",)}},
            {"applicability": {"SC-1": "yes"}},
            {"policy_version": ""},
            {"graph_binding_sha256": "bad"},
            {"digest": "bad"},
        )
        self.assertIsInstance(manifest, ObligationManifest)
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                replace(manifest, **changes)


class BundleGraphTests(unittest.TestCase):
    def test_raw_records_are_draft_only_and_validation_does_not_certify_freeze(self):
        with self.assertRaises(TypeError):
            _validate_bundle(_records())
        draft = validate_bundle(_records(), target_inputs={"platform": "web"})
        self.assertEqual("draft", draft.mode)
        self.assertFalse(draft.valid, draft.findings)
        self.assertEqual((), draft.structural_findings)
        self.assertEqual((), draft.coverage_findings)
        self.assertEqual({"source_authority_unverified"}, {item.code for item in draft.authority_findings})
        self.assertFalse(draft.freeze_ready)

    def test_valid_graph_publishes_inherited_manifest(self):
        result = validate_bundle(_records(), target_inputs={"platform": "web"})
        self.assertFalse(result.valid, result.findings)
        self.assertEqual((), result.structural_findings)
        self.assertEqual((), result.coverage_findings)
        self.assertEqual({"source_authority_unverified"}, {item.code for item in result.authority_findings})
        self.assertEqual({"REQ-1", "AC-1", "SC-1"}, set(result.obligations.required_ids))
        self.assertIn("SC-1", result.obligations.applicable_scenario_ids)
        self.assertEqual({"AC-1": "TASK-1"}, dict(result.obligations.owners))
        self.assertEqual({"AC-1": ("SC-1",)}, dict(result.obligations.evidence_mappings))
        self.assertEqual({"SC-1": True}, dict(result.obligations.applicability))
        self.assertEqual("obligation-manifest-v1", result.obligations.policy_version)
        self.assertEqual(64, len(result.obligations.digest))

    def test_unknown_refs_and_wrong_revision_digest_fail(self):
        records = _records()
        records[1]["source_refs"] = [{"id": "SRC-MISSING", "revision": 9, "digest": "0" * 64}]
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertTrue(any(f.code == "dangling_reference" and f.record_id == "REQ-1" for f in result.findings))
        self.assertTrue(any(f.code == "missing_source_authority" and f.record_id == "REQ-1" for f in result.findings))

    def test_changed_record_cannot_reuse_its_old_declared_digest(self):
        records = _records()
        source = records[0]
        original_digest = "1" * 64
        source["content_digest"] = original_digest
        source["locator"] = "spec.md:changed-after-review"
        records[1]["source_refs"] = [{"id": "SRC-1", "revision": 1, "digest": original_digest}]
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertTrue(any(finding.code == "record_digest_mismatch" for finding in result.findings))

    def test_informative_or_superseded_labels_cannot_hide_required_coverage(self):
        records = _records()
        records[1]["lifecycle"] = "superseded"
        records[2]["obligation"] = "informative"
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertEqual({"REQ-1", "AC-1", "SC-1"}, set(result.obligations.required_ids))
        self.assertTrue(any(f.code == "inherited_obligation" and f.record_id == "AC-1" for f in result.findings))

    def test_approved_informative_child_cannot_override_parent_obligation(self):
        records = _records()
        records[2]["obligation"] = "informative"
        records[2]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertEqual({"REQ-1", "AC-1", "SC-1"}, set(result.obligations.required_ids))
        self.assertTrue(any(f.code == "inherited_obligation" and f.record_id == "AC-1" for f in result.findings))

    def test_informative_criterion_and_scenario_inherit_requirement(self):
        records = _records()
        for record in (records[2], records[3]):
            record["obligation"] = "informative"
            record["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertEqual({"REQ-1", "AC-1", "SC-1"}, set(result.obligations.required_ids))
        self.assertTrue(any(f.code == "inherited_obligation" and f.record_id == "AC-1" for f in result.findings))
        self.assertTrue(any(f.code == "inherited_obligation" and f.record_id == "SC-1" for f in result.findings))

    def test_wrong_target_scenario_coverage_fails(self):
        records = _records()
        records[3]["applicability"] = {"equals": {"platform": "ios"}}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertNotIn("SC-1", result.obligations.applicable_scenario_ids)
        self.assertTrue(any(f.code == "inapplicable_scenario_coverage" and f.record_id == "AC-1" for f in result.findings))

    def test_dependency_cycle_fails(self):
        records = _records()
        records[-1]["depends_on"] = ["TASK-2"]
        records.append({"id": "TASK-2", "kind": "task", "revision": 1, "depends_on": ["TASK-1"]})
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertTrue(any(f.code == "task_cycle" and f.record_id == "TASK-1" for f in result.findings))

    def test_malformed_record_kind_returns_a_finding(self):
        records = _records()
        records[0]["kind"] = ["source"]
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertTrue(any(finding.code == "record_kind" for finding in result.findings))

    def test_non_text_kind_is_not_treated_as_a_normative_source_obligation(self):
        result = validate_bundle([{"id": "OBJ-1", "kind": [], "revision": 1}])
        self.assertTrue(any(f.code == "record_kind" and f.record_id == "OBJ-1" for f in result.findings))
        self.assertFalse(any(f.code == "missing_source_authority" and f.record_id == "OBJ-1" for f in result.findings))

    def test_accountable_task_must_link_back_to_criterion_and_requirement(self):
        records = _records()
        records[-1]["criterion_ids"] = []
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertTrue(any(finding.code == "task_criterion_link" for finding in result.findings))

    def test_invalid_accountable_task_values_produce_exact_owner_findings(self):
        for owner in (None, [], 7, "UNKNOWN", "SC-1"):
            records = _records()
            records[2]["accountable_task"] = owner
            result = validate_bundle(records, target_inputs={"platform": "web"})
            self.assertTrue(any(f.code == "missing_owner" and f.record_id == "AC-1" for f in result.findings), (owner, result.findings))

    def test_pinned_mapping_references_preserve_obligation_and_authority_links(self):
        string_graph = _records()
        pinned_graph = _records()
        source = pinned_graph[0]
        from ub_execute.context_bundle.identity import context_identity_sha256
        source_digest = context_identity_sha256("draft_record", source)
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
        self.assertFalse(pinned.valid, pinned.findings)
        self.assertEqual((), pinned.structural_findings)
        self.assertEqual((), pinned.coverage_findings)
        self.assertEqual({"source_authority_unverified"}, {item.code for item in pinned.authority_findings})

    def test_coverage_must_be_well_formed_and_cannot_reference_unknown_criteria(self):
        records = _records()
        malformed = validate_bundle(records, target_inputs={"platform": "web"}, declared_coverage={"AC-1": True})
        extra = validate_bundle(records, target_inputs={"platform": "web"}, declared_coverage={"UNKNOWN": ["check-1"]})
        self.assertTrue(any(f.code == "coverage_shape" for f in malformed.findings))
        self.assertTrue(any(f.code == "coverage_unknown_criterion" for f in extra.findings))

    def test_required_user_journey_requires_and_records_scenario_coverage(self):
        records = _records()
        records.append({"id": "UJ-1", "kind": "user_journey", "revision": 1, "scenario_ids": ["SC-1"]})
        with_coverage = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("UJ-1", with_coverage.obligations.required_ids)
        self.assertIn("SC-1", with_coverage.obligations.evidence_mappings["UJ-1"])
        self.assertFalse(with_coverage.valid, with_coverage.findings)
        self.assertEqual((), with_coverage.coverage_findings)
        self.assertEqual({"source_authority_unverified"}, {item.code for item in with_coverage.authority_findings})
        observed = validate_bundle(records, target_inputs={"platform": "web"}, declared_coverage={"UJ-1": ["browser-check-1"]})
        self.assertTrue(any(f.code == "unverified_coverage" for f in observed.findings))
        self.assertEqual(("SC-1",), observed.obligations.evidence_mappings["UJ-1"])
        records[-1]["scenario_ids"] = []
        missing = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertTrue(any(f.code == "missing_scenario_coverage" and f.record_id == "UJ-1" for f in missing.findings))

    def test_requiredness_and_applicability_reject_malformed_or_unknown_values(self):
        records = _records()
        records[1]["obligation"] = "optional"
        invalid_obligation = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("REQ-1", invalid_obligation.obligations.required_ids)
        self.assertTrue(any(f.code == "obligation_value" for f in invalid_obligation.findings))
        with self.assertRaisesRegex(ValidationError, "sequence of objects"):
            validate_bundle(42)
        unknown_applicability = validate_bundle(_records(), target_inputs={})
        self.assertTrue(any(f.code == "unknown_applicability" for f in unknown_applicability.findings))
        approved_optional = _records()
        approved_optional[1]["obligation"] = "informative"
        approved_optional[1]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        optional = validate_bundle(approved_optional, target_inputs={"platform": "web"})
        self.assertIn("REQ-1", optional.obligations.required_ids)
        self.assertTrue(any(f.code == "informative_authority" and f.record_id == "REQ-1" for f in optional.findings))

    def test_informative_needs_both_approved_authority_and_independent_review(self):
        for authority in ({}, {"decision_status": "accepted", "independent_intent_review": True},
                          {"decision_status": "approved", "independent_intent_review": False}, None):
            records = _records()
            records[1]["obligation"] = "informative"
            records[1]["authority"] = authority
            result = validate_bundle(records, target_inputs={"platform": "web"})
            self.assertIn("REQ-1", result.obligations.required_ids)
            self.assertTrue(any(f.code == "informative_authority" and f.record_id == "REQ-1" for f in result.findings))

    def test_required_informative_scenario_and_record_shape_invariants(self):
        records = _records()
        records[3]["obligation"] = "informative"
        records[3]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("SC-1", result.obligations.required_ids)
        self.assertTrue(any(f.code == "inherited_obligation" and f.record_id == "SC-1" for f in result.findings))

        with self.assertRaisesRegex(ValidationError, "sequence of objects"):
            validate_bundle("not-records")
        with self.assertRaisesRegex(ValidationError, "sequence of objects"):
            validate_bundle(b"not-records")
        for record in ({"id": " ", "kind": "task"}, {"id": 1, "kind": "task"}):
            invalid = validate_bundle([record])
            self.assertTrue(any(f.code == "record_id" for f in invalid.findings))

        no_revision = [{"id": "TASK-1", "kind": "task"}]
        invalid_revision = validate_bundle(no_revision)
        self.assertTrue(any(f.code == "record_revision" and f.record_id == "TASK-1" for f in invalid_revision.findings))

    def test_non_mapping_record_and_invalid_reference_shape_are_findings(self):
        records = _records()
        records.append(None)
        records[1]["source_refs"] = 7
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertTrue(any(f.code == "record_shape" for f in result.findings))
        self.assertTrue(any(f.code == "reference_shape" and f.record_id == "REQ-1" for f in result.findings))
        malformed_bytes = _records()
        malformed_bytes[1]["source_refs"] = b"SRC-1"
        with self.assertRaisesRegex(ValidationError, "JSON-compatible"):
            validate_bundle(malformed_bytes, target_inputs={"platform": "web"})

    def test_scenario_applicability_records_true_false_and_unknown(self):
        no_predicate = _records()
        del no_predicate[3]["applicability"]
        result = validate_bundle(no_predicate)
        self.assertEqual(("SC-1",), result.obligations.applicable_scenario_ids)
        empty_predicate = _records()
        empty_predicate[3]["applicability"] = {}
        self.assertEqual(("SC-1",), validate_bundle(empty_predicate).obligations.applicable_scenario_ids)
        malformed = _records()
        malformed[3]["applicability"] = {"equals": []}
        invalid = validate_bundle(malformed)
        self.assertTrue(any(f.code == "unknown_applicability" and f.record_id == "SC-1" for f in invalid.findings))
        nonmapping = _records()
        nonmapping[3]["applicability"] = ["platform", "web"]
        self.assertTrue(any(f.code == "unknown_applicability" and f.record_id == "SC-1" for f in validate_bundle(nonmapping).findings))
        mismatch = _records()
        outcome = validate_bundle(mismatch, target_inputs={"platform": "ios"})
        self.assertNotIn("SC-1", outcome.obligations.applicable_scenario_ids)
        self.assertTrue(any(f.code == "inapplicable_scenario_coverage" and f.record_id == "AC-1" for f in outcome.findings))
        observed = validate_bundle(mismatch, target_inputs={"platform": "ios"}, declared_coverage={"AC-1": ["observable-check"]})
        self.assertTrue(any(f.code == "inapplicable_scenario_coverage" and f.record_id == "AC-1" for f in observed.findings))
        self.assertNotIn("observable-check", observed.obligations.evidence_mappings["AC-1"])

    def test_criterion_without_scenario_requires_valid_observable_check(self):
        records = _records()
        records[2]["scenario_ids"] = []
        missing = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertTrue(any(f.code == "missing_scenario_coverage" and f.record_id == "AC-1" for f in missing.findings))
        observed = validate_bundle(records, target_inputs={"platform": "web"}, declared_coverage={"AC-1": ["assertion-1"]})
        self.assertTrue(any(f.code == "missing_scenario_coverage" and f.record_id == "AC-1" for f in observed.findings))
        self.assertNotIn("assertion-1", observed.obligations.evidence_mappings["AC-1"])
        malformed = validate_bundle(records, target_inputs={"platform": "web"}, declared_coverage={"AC-1": ["assertion-1", None]})
        self.assertTrue(any(f.code == "coverage_shape" and f.record_id == "AC-1" for f in malformed.findings))
        self.assertEqual((), malformed.obligations.evidence_mappings["AC-1"])

    def test_coverage_entry_matrix_reports_precise_shape_and_target_findings(self):
        records = _records()
        cases = (
            ({"AC-1": []}, "coverage_shape", "AC-1"),
            ({"AC-1": "check-1"}, "coverage_shape", "AC-1"),
            ({"AC-1": [" "]}, "coverage_shape", "AC-1"),
            ({"MISSING": ["check-1"]}, "coverage_unknown_criterion", "MISSING"),
            ({"TASK-1": ["check-1"]}, "coverage_unknown_criterion", "TASK-1"),
            ({1: ["check-1"]}, "coverage_unknown_criterion", None),
        )
        for coverage, code, record_id in cases:
            result = validate_bundle(records, target_inputs={"platform": "web"}, declared_coverage=coverage)
            self.assertTrue(any(f.code == code and f.record_id == record_id for f in result.findings), (coverage, result.findings))

        valid = validate_bundle(records, target_inputs={"platform": "web"}, declared_coverage={"AC-1": ["observable-check"]})
        self.assertTrue(any(f.code == "unverified_coverage" and f.record_id == "AC-1" for f in valid.findings))
        self.assertEqual(("SC-1",), valid.obligations.evidence_mappings["AC-1"])
        outer_shape = validate_bundle(records, target_inputs={"platform": "web"}, declared_coverage=True)
        self.assertTrue(any(f.code == "coverage_shape" and f.record_id is None for f in outer_shape.findings))

        malformed_target = _records()
        malformed_target[2]["kind"] = ["acceptance_criterion"]
        invalid_target = validate_bundle(malformed_target, target_inputs={"platform": "web"}, declared_coverage={"AC-1": ["check-1"]})
        self.assertTrue(any(f.code == "coverage_unknown_criterion" and f.record_id == "AC-1" for f in invalid_target.findings))

    def test_profile_contract_namespaces_new_operations_and_capture_boundary(self):
        from ub_execute.context_bundle.contracts import (
            CONTEXT_BUNDLE_CONTRACT,
            require_context_operation,
        )

        contract = CONTEXT_BUNDLE_CONTRACT
        self.assertEqual("spec_relay_context_bundle", contract.bundle_kind)
        self.assertEqual(1, contract.contract_version)
        self.assertEqual("context_acceptance_v1", contract.execution_profile)
        self.assertEqual("context-v1", contract.state_namespace)
        self.assertEqual("run", contract.legacy_record_kind)
        self.assertEqual("read_only", contract.legacy_access)
        self.assertEqual("spec-relay-jcs-v1", contract.serialization_profile)
        self.assertEqual("checkpointed_edits_v1", contract.capture_profile)
        self.assertEqual("durable_logical_edit", contract.capture_unit)
        self.assertEqual(("before", "after"), contract.capture_snapshots)
        self.assertTrue(contract.supplied_packet_artifact_required)
        self.assertTrue(contract.host_adapter_required_for_complete_trace)
        self.assertEqual("gap_requires_reconciliation", contract.out_of_band_policy)
        self.assertFalse(contract.complete_trace_claimed_without_host_adapter)
        self.assertEqual(("claim", "check", "review", "integrate", "complete"), contract.operation_ids)

        operation = require_context_operation("context-v1", "context_acceptance_v1", "claim")
        self.assertEqual("claim", operation.operation_id)
        for namespace, profile, operation_id in (
            ("legacy", "context_acceptance_v1", "claim"),
            ("context-v1", "legacy_v1", "claim"),
            ("context-v1", "context_acceptance_v1", "run_complete"),
        ):
            with self.subTest(namespace=namespace, profile=profile, operation_id=operation_id), self.assertRaises(ValidationError):
                require_context_operation(namespace, profile, operation_id)

    def test_parent_requirement_link_also_inherits_requiredness_and_requires_reciprocity(self):
        records = _records()
        records[1]["criterion_ids"] = ["AC-2"]
        records[2]["obligation"] = "informative"
        records[2]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("AC-1", result.obligations.required_ids)
        self.assertTrue(any(f.code in {"inherited_obligation", "requirement_criterion_link"} for f in result.findings))

    def test_each_requiredness_link_direction_preserves_manifest_state(self):
        records = _records()
        records[2]["obligation"] = "informative"
        records[2]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertEqual({"REQ-1", "AC-1", "SC-1"}, set(result.obligations.required_ids))
        self.assertTrue(any(f.code == "inherited_obligation" and f.record_id == "AC-1" for f in result.findings))

        records = _records()
        records[1]["obligation"] = "informative"
        records[1]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        records[2]["obligation"] = "informative"
        records[2]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertEqual({"REQ-1", "AC-1", "SC-1"}, set(result.obligations.required_ids))
        self.assertTrue(any(f.code == "informative_authority" for f in result.findings))

        reverse_only = _records()
        reverse_only[1]["criterion_ids"] = []
        reverse_only[2]["obligation"] = "informative"
        reverse_only[2]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        result = validate_bundle(reverse_only, target_inputs={"platform": "web"})
        self.assertIn("AC-1", result.obligations.required_ids)
        self.assertTrue(any(f.code == "requirement_criterion_link" and f.record_id == "AC-1" for f in result.findings))

    def test_inapplicable_required_journey_is_blocked_until_observed(self):
        records = _records()
        records.append({"id": "UJ-1", "kind": "user_journey", "revision": 1, "scenario_ids": ["SC-1"]})
        unavailable = validate_bundle(records, target_inputs={"platform": "ios"})
        self.assertEqual({"REQ-1", "AC-1", "SC-1", "UJ-1"}, set(unavailable.obligations.required_ids))
        self.assertTrue(any(f.code == "inapplicable_scenario_coverage" and f.record_id == "UJ-1" for f in unavailable.findings))
        observed = validate_bundle(records, target_inputs={"platform": "ios"}, declared_coverage={"UJ-1": ["manual-observation"]})
        self.assertTrue(any(f.code == "inapplicable_scenario_coverage" and f.record_id == "UJ-1" for f in observed.findings))
        self.assertEqual(("SC-1",), observed.obligations.evidence_mappings["UJ-1"])

    def test_journey_requires_scenario_coverage_and_checks_cannot_waive_it(self):
        records = _records()
        records.append({"id": "UJ-1", "kind": "user_journey", "revision": 1, "scenario_ids": []})
        test_only = validate_bundle(records, target_inputs={"platform": "web"}, declared_coverage={"UJ-1": ["unit-check"]})
        self.assertTrue(any(f.code == "missing_scenario_coverage" and f.record_id == "UJ-1" for f in test_only.findings))
        self.assertNotIn("unit-check", test_only.obligations.evidence_mappings["UJ-1"])

        records[-1]["scenario_ids"] = ["SC-1"]
        records[3]["obligation"] = "informative"
        records[3]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        for target in ({"platform": "ios"}, {}):
            blocked = validate_bundle(records, target_inputs=target, declared_coverage={"UJ-1": ["unit-check"]})
            self.assertTrue(any(f.code == "inapplicable_scenario_coverage" and f.record_id == "UJ-1" for f in blocked.findings))
            self.assertIn("SC-1", blocked.obligations.required_ids)

    def test_unlinked_informative_scenario_does_not_inherit_from_another_criterion(self):
        records = _records()
        records.append({
            "id": "SC-2", "kind": "scenario", "revision": 1,
            "obligation": "informative",
            "authority": {"decision_status": "approved", "independent_intent_review": True},
        })
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("SC-2", result.obligations.required_ids)
        self.assertTrue(any(f.code == "informative_authority" and f.record_id == "SC-2" for f in result.findings))

    def test_invalid_parent_classification_fails_closed_for_informative_children(self):
        records = _records()
        records[1]["obligation"] = "unresolved"
        records[2]["obligation"] = "informative"
        records[2]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("AC-1", result.obligations.required_ids)
        self.assertTrue(any(f.code == "obligation_value" and f.record_id == "REQ-1" for f in result.findings))
        self.assertTrue(any(f.code == "inherited_obligation" and f.record_id == "AC-1" for f in result.findings))

    def test_unhashable_source_authority_status_returns_finding(self):
        records = _records()
        records[0]["authority"]["decision_status"] = []
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertTrue(any(f.code == "source_authority_status" for f in result.findings))

    def test_source_status_and_normative_source_links_have_distinct_findings(self):
        records = _records()
        records[0]["authority"]["decision_status"] = "pending"
        records[1]["source_refs"] = []
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertTrue(any(f.code == "source_authority_status" and f.record_id == "SRC-1" for f in result.findings))
        self.assertTrue(any(f.code == "missing_source_authority" and f.record_id == "REQ-1" for f in result.findings))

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

        malformed_mapping = _records()
        malformed_mapping[1]["source_refs"] = [[]]
        self.assertTrue(any(f.code == "dangling_reference" for f in validate_bundle(malformed_mapping, target_inputs={"platform": "web"}).findings))

        omitted_revision = _records()
        del omitted_revision[0]["revision"]
        omitted_revision[1]["source_refs"] = [{"id": "SRC-1", "revision": 1}]
        result = validate_bundle(omitted_revision, target_inputs={"platform": "web"})
        self.assertTrue(any(f.code == "record_revision" and f.record_id == "SRC-1" for f in result.findings))
        for revision in (-1, True):
            malformed_revision = _records()
            malformed_revision[0]["revision"] = revision
            invalid_revision = validate_bundle(malformed_revision, target_inputs={"platform": "web"})
            self.assertTrue(any(f.code == "record_revision" and f.record_id == "SRC-1" for f in invalid_revision.findings))


class BundleStoreTests(unittest.TestCase):
    def test_typed_artifact_read_binds_media_length_and_raw_sha(self):
        from ub_execute.context_bundle.contracts import ArtifactReference

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "bundle.sqlite3")
            digest = store.put_artifact(b"bytes", "text/plain")
            reference = store.artifact_reference(digest)
            self.assertEqual(b"bytes", store.read_artifact_reference(reference))
            for bad in (
                ArtifactReference(digest, "application/octet-stream", 5),
                ArtifactReference(digest, "text/plain", 4),
                ArtifactReference("0" * 64, "text/plain", 5),
            ):
                with self.subTest(reference=bad), self.assertRaises(DigestMismatchError):
                    store.read_artifact_reference(bad)
            with self.assertRaises(DigestMismatchError):
                store.put_artifact(b"bytes", "application/octet-stream")

    def test_bounded_event_pages_pin_cursor_verify_chain_and_count_full_envelope(self):
        from ub_execute.context_bundle.storage import EventCursor

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "bundle.sqlite3")
            for revision in range(3):
                store.append_event("history", revision, "changed", {"revision": revision})
            genesis = EventCursor("history", 0, None)
            first = store.read_event_page(genesis, limit=2)
            self.assertEqual([1, 2], [event.revision for event in first.events])
            self.assertTrue(first.has_more)
            second = store.read_event_page(first.next_cursor, limit=2)
            self.assertEqual([3], [event.revision for event in second.events])
            self.assertFalse(second.has_more)
            self.assertEqual(store.events("history"), [event for event in store.events("history")])
            with self.assertRaises(ConcurrentWriteError):
                store.read_event_page(EventCursor("history", 1, "0" * 64))
            page_bytes = canonical_json({
                "stream": first.next_cursor.stream,
                "from": {"revision": genesis.revision, "event_sha256": genesis.event_sha256},
                "next": {"revision": first.next_cursor.revision, "event_sha256": first.next_cursor.event_sha256},
                "has_more": first.has_more,
                "events": [
                    {"revision": event.revision, "event_type": event.event_type, "payload": event.payload,
                     "idempotency_key": event.idempotency_key, "created_at": event.created_at,
                     "event_sha256": event.event_sha256, "parent_sha256": event.parent_sha256}
                    for event in first.events
                ],
            })
            self.assertEqual(first, store.read_event_page(genesis, limit=2, max_bytes=len(page_bytes)))
            with self.assertRaises(ValidationError):
                store.read_event_page(genesis, limit=2, max_bytes=len(page_bytes) - 1)
            with self.assertRaises(ValidationError):
                store.read_event_page(genesis, limit=33)
            for revision in range(32):
                store.append_event("max-rows", revision, "changed", {"revision": revision})
            full_page = store.read_event_page(EventCursor("max-rows", 0, None), limit=32)
            self.assertEqual(32, len(full_page.events))
            self.assertFalse(full_page.has_more)

        from ub_execute.context_bundle.errors import DigestMismatchError
        for mutation in ("event_digest", "parent_link"):
            with tempfile.TemporaryDirectory() as directory:
                store = BundleStore(Path(directory) / (mutation + ".sqlite3"))
                store.append_event("history", 0, "created", {"value": 1})
                store.append_event("history", 1, "changed", {"value": 2})
                db = sqlite3.connect(store.path)
                try:
                    db.execute("DROP TRIGGER bundle_events_no_update")
                    if mutation == "event_digest":
                        db.execute("UPDATE bundle_events SET event_sha256=? WHERE stream='history' AND revision=1", ("0" * 64,))
                    else:
                        db.execute("UPDATE bundle_events SET parent_sha256=? WHERE stream='history' AND revision=2", ("f" * 64,))
                    db.commit()
                finally:
                    db.close()
                with self.subTest(mutation=mutation), self.assertRaises(DigestMismatchError):
                    BundleStore(store.path).read_event_page(EventCursor("history", 0, None))

    def test_read_head_verifies_long_history_without_materializing_events_list(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "bundle.sqlite3")
            for revision in range(70):
                store.append_event("long-history", revision, "changed", {"revision": revision})
            expected = store.events("long-history")[-1]
            with patch.object(store, "events", side_effect=AssertionError("read_head loaded the full event list")), \
                 patch.object(store, "read_event_page", side_effect=AssertionError("read_head used page materialization")):
                head = store.read_head("long-history")

            self.assertEqual((70, expected["event_sha256"]), (head.revision, head.digest))

    def test_read_head_keeps_full_chain_digest_checks(self):
        from contextlib import closing

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "bundle.sqlite3")
            store.append_event("corrupt-history", 0, "changed", {"revision": 0})
            store.append_event("corrupt-history", 1, "changed", {"revision": 1})
            with closing(sqlite3.connect(store.path)) as db:
                db.execute("DROP TRIGGER bundle_events_no_update")
                db.execute("UPDATE bundle_events SET payload=? WHERE stream=? AND revision=?", ('{"revision":9}', "corrupt-history", 1))
                db.commit()
            with self.assertRaisesRegex(DigestMismatchError, "Event content does not match its recorded SHA"):
                store.read_head("corrupt-history")

    def test_full_history_readers_reject_a_rehashed_revision_gap_before_filtering(self):
        import sqlite3
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.identity import context_identity_sha256

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "revision-gap.sqlite3")
            store.append_event("gap-history", 0, "created", {"value": 1})
            with sqlite3.connect(store.path) as db:
                db.execute("DROP TRIGGER bundle_events_no_update")
                db.execute("DROP TRIGGER IF EXISTS bundle_heads_no_update")
                row = db.execute(
                    "SELECT event_type,payload,parent_sha256 FROM bundle_events WHERE stream=? AND revision=1",
                    ("gap-history",),
                ).fetchone()
                event_type, payload_text, parent_sha256 = row
                payload = json.loads(payload_text)
                digest = context_identity_sha256("event", {
                    "revision": 2, "event_type": event_type, "stream": "gap-history",
                    "payload": payload, "parent_sha256": parent_sha256,
                })
                db.execute(
                    "UPDATE bundle_events SET revision=2,event_sha256=? WHERE stream=? AND revision=1",
                    (digest, "gap-history"),
                )
                db.execute(
                    "UPDATE bundle_heads SET revision=2,digest=? WHERE stream=?",
                    (digest, "gap-history"),
                )

            checks = (
                lambda: store.read_head("gap-history"),
                lambda: store.events("gap-history"),
                lambda: store.events("gap-history", after_revision=1),
            )
            for read in checks:
                with self.subTest(read=read), self.assertRaisesRegex(
                    DigestMismatchError, r"Event stream revisions are not contiguous from genesis\."
                ):
                    read()

    def test_full_history_readers_reject_head_rows_outside_verified_chain(self):
        from contextlib import closing
        from ub_execute.context_bundle.errors import DigestMismatchError

        mutations = ("missing", "stale", "future", "wrong_digest", "head_without_chain")
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                store = BundleStore(Path(directory) / "head-parity.sqlite3")
                if mutation != "head_without_chain":
                    store.append_event("head-parity", 0, "created", {"value": 1})
                with closing(sqlite3.connect(store.path)) as db:
                    db.execute("DROP TRIGGER IF EXISTS bundle_heads_no_update")
                    db.execute("DROP TRIGGER IF EXISTS bundle_heads_no_delete")
                    if mutation == "missing":
                        db.execute("DELETE FROM bundle_heads WHERE stream=?", ("head-parity",))
                    elif mutation == "stale":
                        db.execute(
                            "UPDATE bundle_heads SET revision=0,digest=? WHERE stream=?",
                            ("0" * 64, "head-parity"),
                        )
                    elif mutation == "future":
                        db.execute(
                            "UPDATE bundle_heads SET revision=2 WHERE stream=?", ("head-parity",),
                        )
                    elif mutation == "wrong_digest":
                        db.execute(
                            "UPDATE bundle_heads SET digest=? WHERE stream=?",
                            ("f" * 64, "head-parity"),
                        )
                    else:
                        db.execute(
                            "INSERT INTO bundle_heads(stream,revision,digest) VALUES(?,?,?)",
                            ("head-parity", 1, "0" * 64),
                        )
                    db.commit()

                for read in (
                    lambda: store.read_head("head-parity"),
                    lambda: store.events("head-parity"),
                    lambda: store.events("head-parity", after_revision=1),
                ):
                    with self.subTest(read=read), self.assertRaisesRegex(
                        DigestMismatchError, "Stored stream head does not match its verified event lineage\."
                    ):
                        read()

    def test_events_streams_unselected_history_while_verifying_full_chain(self):
        import gc
        import weakref
        from ub_execute.context_bundle import storage as storage_module

        class TrackedEvent(dict):
            pass

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "streaming-events.sqlite3")
            for revision in range(8):
                store.append_event("streaming", revision, "added", {"revision": revision + 1})

            original = storage_module._verified_stream_events
            references = []
            first_event_retained_after_second_yield = []

            def track_stream(db, stream):
                for index, event in enumerate(original(db, stream)):
                    tracked = TrackedEvent(event)
                    references.append(weakref.ref(tracked))
                    yield tracked
                    if index == 1:
                        gc.collect()
                        first_event_retained_after_second_yield.append(references[0]() is not None)

            storage_module._verified_stream_events = track_stream
            try:
                selected = store.events("streaming", after_revision=6)
            finally:
                storage_module._verified_stream_events = original

            self.assertEqual([7, 8], [event["revision"] for event in selected])
            self.assertEqual([False], first_event_retained_after_second_yield)

    def test_read_head_preserves_sqlite_input_errors_from_events_lookup(self):
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "bundle.sqlite3")
            with self.assertRaises(sqlite3.ProgrammingError) as events_error:
                store.events(["not", "a", "sqlite", "parameter"])
            with self.assertRaises(type(events_error.exception)) as head_error:
                store.read_head(["not", "a", "sqlite", "parameter"])
            self.assertEqual(str(events_error.exception), str(head_error.exception))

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
            self.assertEqual([1, 2], [event["revision"] for event in events])
            self.assertEqual(["recorded", "approved"], [event["event_type"] for event in events])
            self.assertEqual([{"value": 1}, {"value": 1}], [event["payload"] for event in events])
            self.assertEqual(["planning", "planning"], [event["stream"] for event in events])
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
            def admitted(principal="principal", request="digest", issuer="host"):
                return lambda permission: {"principal_id": principal, "issuer": issuer, "request_digest": request}
            grant = store.resolve_authority_grant("key", "receipt", fresh_admission=admitted())
            self.assertEqual({"receipt_id": "receipt", "principal_id": "principal", "request_digest": "digest"}, store.authority_grant("key"))
            retry = store.resolve_authority_grant("key", "receipt", fresh_admission=admitted())
            self.assertEqual(grant["request_digest"], retry["request_digest"])
            self.assertEqual(("read", True), (retry["permission"], retry["replayed"]))
            for receipt, principal, request, issuer in (
                ("other", "principal", "digest", "host"),
                ("receipt", "other", "digest", "host"),
                ("receipt", "principal", "other", "host"),
                ("receipt", "principal", "digest", "other-host"),
            ):
                with self.subTest(receipt=receipt, principal=principal, request=request, issuer=issuer), self.assertRaises(ConcurrentWriteError):
                    store.resolve_authority_grant("key", receipt, fresh_admission=admitted(principal, request, issuer))
            store.revoke_authority_receipt("revoked")
            with self.assertRaises(ConcurrentWriteError):
                store.resolve_authority_grant("revoked-key", "revoked", fresh_admission=admitted())

    def test_store_creates_nested_database_parent_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "a" / "b" / "ledger.sqlite3"
            store = BundleStore(path)
            self.assertTrue(path.parent.is_dir())
            self.assertTrue((Path(directory) / "a").is_dir())
            self.assertEqual(sha256_bytes(b"nested"), store.put_artifact(b"nested"))
            reopened = BundleStore(path)
            self.assertEqual(b"nested", reopened.read_artifact(sha256_bytes(b"nested")))


class ApprovedRepairContractTests(unittest.TestCase):
    def test_jcs_vectors_match_python_and_node_and_reject_invalid_json(self):
        from ub_execute.context_bundle.identity import parse_json_strict

        fixture = Path(__file__).parent / "fixtures/context_bundle/serialization_jcs_v1.json"
        raw = fixture.read_bytes()
        self.assertEqual("02b36516f47559bb72bcf9485311a709d7d87fc87f52fd1c91dee7b0ebdc1434", hashlib.sha256(raw).hexdigest())
        vectors = json.loads(raw)
        import rfc8785
        for vector in vectors["rfc_vectors"]:
            with self.subTest(vector=vector["name"]):
                if "ieee754_hex" in vector:
                    value = struct.unpack(">d", bytes.fromhex(vector["ieee754_hex"]))[0]
                else:
                    value = vector["input"]
                if "expected_rejection" in vector:
                    with self.assertRaises(Exception):
                        rfc8785.dumps(value)
                else:
                    encoded = vector["canonical_utf8"].encode()
                    self.assertEqual(encoded, rfc8785.dumps(value))
                    self.assertEqual(vector["sha256"], sha256_bytes(encoded))
        node = os.environ["UB_P0_REFERENCE_NODE"]
        result = subprocess.run(
            [node, str(Path(__file__).parent / "fixtures/context_bundle/verify_jcs_v1.mjs"), str(fixture)],
            check=True, capture_output=True, text=True,
        )
        self.assertIn('"passed":true', result.stdout)
        for value in ({"nested": {1: "bad-key"}}, "lone-surrogate:\ud800", 9007199254740992):
            with self.subTest(value=repr(value)), self.assertRaises(ValidationError):
                canonical_json(value)
        cyclic = []
        cyclic.append(cyclic)
        with self.assertRaises(ValidationError):
            canonical_json(cyclic)
        with self.assertRaises(ValidationError):
            parse_json_strict('{"same":1,"same":2}')
        with self.assertRaises(ValidationError):
            parse_json_strict(b'{"x":"\\ud800"}')

    def test_records_edges_and_graph_bind_exact_identity_and_schema_edges(self):
        from ub_execute.context_bundle.identity import (
            CanonicalRecord, GraphEdge, RecordRef, canonical_record_sha256,
            edge_sha256, graph_binding_sha256,
        )
        from ub_execute.context_bundle.contracts import validate_graph_bundle

        edge_fixture = Path(__file__).parent / "fixtures/context_bundle/graph_edges_v1.json"
        self.assertEqual("e4eea79cc32f24821cce3f7fa3a46e247910dd3f0488fb6da8b7cb84c1b72618", hashlib.sha256(edge_fixture.read_bytes()).hexdigest())
        edge_vector = json.loads(edge_fixture.read_text())["vectors"][0]
        self.assertEqual(edge_vector["edge_sha256"], edge_sha256(GraphEdge(
            edge_vector["relation_schema_id"],
            RecordRef(**edge_vector["source"]),
            RecordRef(**edge_vector["target"]),
            edge_vector["properties"],
        )))

        bodies = {
            "SRC-1": {"kind": "source", "body": {"authority": {"decision_status": "approved"}, "locator": "spec.md#r1"}},
            "REQ-1": {"kind": "requirement", "body": {"criterion_ids": ["AC-1"], "source_refs": ["SRC-1"]}},
            "AC-1": {"kind": "acceptance_criterion", "body": {"requirement_ids": ["REQ-1"], "scenario_ids": ["SC-1"], "accountable_task": "TASK-1"}},
            "SC-1": {"kind": "scenario", "body": {"criterion_ids": ["AC-1"], "applicability": {"equals": {"platform": "web"}}}},
            "TASK-1": {"kind": "task", "body": {"requirement_ids": ["REQ-1"], "criterion_ids": ["AC-1"], "depends_on": []}},
        }
        records = tuple(CanonicalRecord(key, 1, value["kind"], 1, value["body"]) for key, value in bodies.items())
        refs = {record.id: RecordRef(record.id, 1, record.kind, 1, record.content_sha256) for record in records}
        edges = (
            GraphEdge("requirement.criterion_ids.v1", refs["REQ-1"], refs["AC-1"], {}),
            GraphEdge("requirement.source_refs.v1", refs["REQ-1"], refs["SRC-1"], {}),
            GraphEdge("criterion.requirement_ids.v1", refs["AC-1"], refs["REQ-1"], {}),
            GraphEdge("criterion.scenario_ids.v1", refs["AC-1"], refs["SC-1"], {}),
            GraphEdge("criterion.accountable_task.v1", refs["AC-1"], refs["TASK-1"], {}),
            GraphEdge("scenario.criterion_ids.v1", refs["SC-1"], refs["AC-1"], {}),
            GraphEdge("task.requirement_ids.v1", refs["TASK-1"], refs["REQ-1"], {}),
            GraphEdge("task.criterion_ids.v1", refs["TASK-1"], refs["AC-1"], {}),
        )
        self.assertEqual(records[0].content_sha256, canonical_record_sha256(records[0]))
        self.assertEqual(edges[0].edge_sha256, edge_sha256(edges[0]))
        self.assertEqual(64, len(graph_binding_sha256(records, edges)))
        self.assertEqual(graph_binding_sha256(records, edges), graph_binding_sha256(tuple(reversed(records)), tuple(reversed(edges))))
        canonical = validate_graph_bundle(records, edges, mode="canonical", target_inputs={"platform": "web"})
        self.assertIn("source_authority_status", {finding.code for finding in canonical.findings})
        self.assertFalse({"missing_edge", "extra_edge", "orphan_edge", "task_cycle"}.intersection(
            finding.code for finding in canonical.findings
        ))
        self.assertFalse(canonical.freeze_ready)
        cyclic_task = CanonicalRecord("TASK-CYCLE", 1, "task", 1, {"depends_on": ["TASK-CYCLE"]})
        cycle = validate_graph_bundle(
            (cyclic_task,),
            (GraphEdge("task.depends_on.v1", cyclic_task.reference(), cyclic_task.reference(), {}),),
            mode="canonical",
        )
        self.assertIn("task_cycle", {finding.code for finding in cycle.findings})
        for broken, code in (
            (edges[:-1], "missing_edge"),
            (edges + (edges[0],), "duplicate_edge"),
            (edges + (GraphEdge("extra.v1", refs["REQ-1"], refs["SRC-1"], {}),), "extra_edge"),
            (edges + (GraphEdge("orphan.v1", RecordRef("ORPHAN-S", 1, "source", 1, "f" * 64), refs["SRC-1"], {}),), "orphan_edge"),
            ((GraphEdge("requirement.criterion_ids.v1", refs["REQ-1"], RecordRef("AC-1", 1, "source", 1, refs["AC-1"].content_sha256), {}),) + edges[1:], "wrong_target_kind"),
            ((GraphEdge("requirement.criterion_ids.v1", refs["REQ-1"], RecordRef("AC-1", 2, "acceptance_criterion", 1, refs["AC-1"].content_sha256), {}),) + edges[1:], "stale_target_revision"),
            ((GraphEdge("requirement.criterion_ids.v1", refs["REQ-1"], RecordRef("AC-1", 1, "acceptance_criterion", 1, "0" * 64), {}),) + edges[1:], "wrong_target_digest"),
        ):
            with self.subTest(code=code):
                result = validate_graph_bundle(records, broken, mode="canonical")
                self.assertFalse(result.valid)
                self.assertIn(code, {finding.code for finding in result.findings})
        requirement = next(item for item in records if item.id == "REQ-1")
        changed = CanonicalRecord("REQ-1", 2, "requirement", 1, requirement.body)
        self.assertNotEqual(records[0].content_sha256, changed.content_sha256)
        self.assertNotEqual(records[0].content_sha256, canonical_record_sha256({
            "id": "OTHER", "revision": 1, "kind": "requirement", "schema_version": 1, "body": records[0].body,
        }))
        for malformed in (
            {"id": "REQ-1", "revision": True, "kind": "requirement", "schema_version": 1, "body": {}},
            {"id": "REQ-1", "revision": 1, "kind": " ", "schema_version": 1, "body": {}},
            {"id": "REQ-1", "revision": 1, "kind": "requirement", "schema_version": 1, "body": {}, "extra": 1},
        ):
            with self.subTest(malformed=malformed), self.assertRaises(ValidationError):
                canonical_record_sha256(malformed)
        with self.assertRaises(ValidationError):
            CanonicalRecord("REQ-1", 1, "requirement", 1, {"id": "spoofed"})

    def test_canonical_records_deep_freeze_inputs_and_reject_mutation(self):
        from ub_execute.context_bundle.identity import CanonicalRecord

        source = {"nested": {"items": ["before"]}}
        record = CanonicalRecord("X-1", 1, "decision", 1, source)
        digest = record.content_sha256
        source["nested"]["items"].append("after")
        self.assertEqual(("before",), record.body["nested"]["items"])
        self.assertEqual(digest, record.content_sha256)
        with self.assertRaises(TypeError):
            record.body["nested"]["new"] = True
        with self.assertRaises((AttributeError, TypeError)):
            record.body["nested"]["items"].append("mutate")

    def test_source_raw_and_normalized_derivative_keep_separate_provenance(self):
        from ub_execute.context_bundle.contracts import SourceArtifact, normalized_source_derivative, read_normalized_derivative, read_source_artifact

        store = BundleStore(Path(tempfile.mkdtemp()) / "sources.sqlite3")
        mutable_spans = [[9, 21]]
        raw_a = SourceArtifact.from_bytes(b"heading\r\nrequirement\r\n", locator="spec.md", artifact_store=store, spans=mutable_spans)
        mutable_spans[0][0] = 0
        self.assertEqual(((9, 21),), raw_a.spans)
        raw_b = SourceArtifact.from_bytes(b"heading\nrequirement\n", locator="spec.md", artifact_store=store, spans=((8, 19),))
        normalized = normalized_source_derivative(raw_a, b"heading\nrequirement\n", transform_id="line-ending-normalizer", transform_version="1", artifact_store=store)
        self.assertNotEqual(raw_a.raw_sha256, raw_b.raw_sha256)
        self.assertEqual(raw_a.raw_sha256, normalized.parent_raw_sha256)
        self.assertNotEqual(raw_a.raw_sha256, normalized.derivative_sha256)
        self.assertEqual("line-ending-normalizer", normalized.transform_id)
        self.assertEqual("1", normalized.transform_version)
        self.assertEqual(b"heading\r\nrequirement\r\n", read_source_artifact(store, raw_a))
        self.assertEqual(b"heading\nrequirement\n", read_normalized_derivative(store, normalized))
        with self.assertRaises(ValidationError):
            SourceArtifact.from_bytes(b"abc", locator="spec.md", artifact_store=store, spans=[[0, 3], ["bad", 2]])
        with self.assertRaises(ValidationError):
            SourceArtifact("0" * 64, "spec.md", 3, ((0, 3),), raw_a.artifact_ref)

    def test_review_identity_binds_manifest_policy_catalog_target_and_source(self):
        payload = {
            "requirements": ["REQ-1"], "resolved_manifest_sha256": "a" * 64,
            "derivation_policy_sha256": "b" * 64, "check_catalog_sha256": "c" * 64,
            "target_snapshot_sha256": "d" * 64, "source_inputs": ["e" * 64],
        }
        original = review_content_sha256(payload)
        for key, value in (
            ("resolved_manifest_sha256", "f" * 64),
            ("derivation_policy_sha256", "f" * 64),
            ("check_catalog_sha256", "f" * 64),
            ("target_snapshot_sha256", "f" * 64),
            ("source_inputs", ["f" * 64]),
        ):
            changed = dict(payload)
            changed[key] = value
            with self.subTest(key=key):
                self.assertNotEqual(original, review_content_sha256(changed))

    def test_informative_record_claim_does_not_lower_requiredness_without_store_evidence(self):
        records = _records()
        records[1]["obligation"] = "informative"
        records[1]["authority"] = {"decision_status": "approved", "independent_intent_review": True}
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("REQ-1", result.obligations.required_ids)
        self.assertIn("informative_authority", {finding.code for finding in result.findings})

    def test_planned_check_is_not_current_observation(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, CheckDefinition, PlannedCoverage

        records = _records()
        definition = CheckDefinition.create(
            id="CHECK-1", revision=1, check_type="unit",
            owner="TASK-1", requirement_ids=("REQ-1",), criterion_ids=("AC-1",),
            profile="context_acceptance_v1", applicability={"equals": {"platform": "web"}},
        )
        catalog = CheckCatalog((definition,))
        planned = (PlannedCoverage("AC-1", (definition.reference(),)),)
        result = validate_bundle(
            records, target_inputs={"platform": "web"}, check_catalog=catalog,
            planned_coverage=planned, observed_evidence=(), stage="execution",
        )
        self.assertTrue(any(f.code == "unobserved_check" and f.record_id == "AC-1" for f in result.findings))

    def test_planned_check_binding_matrix_rejects_stale_owner_profile_and_applicability(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, CheckDefinition, CheckRef, PlannedCoverage

        records = _records()
        definitions = (
            (CheckDefinition.create(id="STALE", revision=1, check_type="unit", owner="TASK-1",
                requirement_ids=("REQ-1",), criterion_ids=("AC-1",), profile="context_acceptance_v1", applicability={}),
             CheckRef("STALE", 2, "f" * 64), "stale_check_pin"),
            (CheckDefinition.create(id="PROFILE", revision=1, check_type="unit", owner="TASK-1",
                requirement_ids=("REQ-1",), criterion_ids=("AC-1",), profile="other", applicability={}),
             None, "check_contract"),
            (CheckDefinition.create(id="OWNER", revision=1, check_type="unit", owner="TASK-X",
                requirement_ids=("REQ-1",), criterion_ids=("AC-1",), profile="context_acceptance_v1", applicability={}),
             None, "check_ownership"),
            (CheckDefinition.create(id="REQ-LINK", revision=1, check_type="unit", owner="TASK-1",
                requirement_ids=(), criterion_ids=("AC-1",), profile="context_acceptance_v1", applicability={}),
             None, "check_ownership"),
            (CheckDefinition.create(id="TARGET", revision=1, check_type="unit", owner="TASK-1",
                requirement_ids=("REQ-1",), criterion_ids=("AC-1",), profile="context_acceptance_v1",
                applicability={"equals": {"platform": "ios"}}), None, "inapplicable_check"),
        )
        for definition, pinned, code in definitions:
            reference = pinned or definition.reference()
            result = validate_bundle(
                records, target_inputs={"platform": "web"},
                check_catalog=CheckCatalog((definition,)),
                planned_coverage=(PlannedCoverage("AC-1", (reference,)),),
            )
            with self.subTest(check=definition.id):
                self.assertTrue(any(f.code == code and f.record_id == "AC-1" for f in result.findings))
                if code == "inapplicable_check":
                    self.assertTrue(any(f.code == code and "does not apply" in f.message for f in result.findings))

    def test_unknown_check_applicability_never_counts_as_planned_coverage(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, CheckDefinition, ObservedCheck, PlannedCoverage

        definition = CheckDefinition.create(
            id="UNKNOWN-CHECK", revision=1, check_type="unit", owner="TASK-1",
            requirement_ids=("REQ-1",), criterion_ids=("AC-1",),
            profile="context_acceptance_v1", applicability={"equals": {"unknown-target-key": "value"}},
        )
        result = validate_bundle(
            _records(), target_inputs={"platform": "web"}, check_catalog=CheckCatalog((definition,)),
            planned_coverage=(PlannedCoverage("AC-1", (definition.reference(),)),),
            observed_evidence=(ObservedCheck(
                definition.id, definition.revision, definition.content_sha256, "passed", "e" * 64,
            ),), stage="execution",
        )
        codes = {finding.code for finding in result.findings}
        self.assertIn("unknown_check_applicability", codes)
        self.assertIn("untrusted_check_observation", codes)
        self.assertNotIn("UNKNOWN-CHECK", result.obligations.evidence_mappings.get("AC-1", ()))

    def test_canonical_source_body_status_cannot_approve_source(self):
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge
        from ub_execute.context_bundle.contracts import validate_graph_bundle

        for status in ("approved", "accepted"):
            source = CanonicalRecord("SRC-1", 1, "source", 1, {
                "authority": {"decision_status": status}, "locator": "spec.md#section",
            })
            requirement = CanonicalRecord("REQ-1", 1, "requirement", 1, {
                "source_refs": ["SRC-1"], "title": "A requirement",
            })
            edge = GraphEdge("requirement.source_refs.v1", requirement.reference(), source.reference(), {})
            result = validate_graph_bundle((source, requirement), (edge,), mode="canonical")
            self.assertIn("source_authority_status", {finding.code for finding in result.findings})

    def test_planned_checks_freeze_one_manifest_before_execution_observations(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, CheckDefinition, ObservedCheck, PlannedCoverage

        records = _records()
        records[2]["scenario_ids"] = []
        definition = CheckDefinition.create(
            id="BACKEND-PLAN", revision=1, check_type="backend", owner="TASK-1",
            requirement_ids=("REQ-1",), criterion_ids=("AC-1",),
            profile="context_acceptance_v1", applicability={"equals": {"platform": "web"}},
        )
        catalog = CheckCatalog((definition,))
        planned = (PlannedCoverage("AC-1", (definition.reference(),)),)
        plan = validate_bundle(
            records, target_inputs={"platform": "web"}, check_catalog=catalog,
            planned_coverage=planned, stage="planning",
        )
        self.assertFalse(plan.valid, plan.findings)
        self.assertEqual((), plan.coverage_findings)
        self.assertEqual({"source_authority_unverified"}, {item.code for item in plan.authority_findings})
        observation = (ObservedCheck("BACKEND-PLAN", 1, definition.content_sha256, "passed", "e" * 64),)
        execution = validate_bundle(
            records, target_inputs={"platform": "web"}, check_catalog=catalog,
            planned_coverage=planned, observed_evidence=observation, stage="execution",
        )
        self.assertIn("untrusted_check_observation", {finding.code for finding in execution.findings})
        self.assertFalse(execution.valid)
        self.assertEqual(plan.obligations.digest, execution.obligations.digest)
        blocked = validate_bundle(
            records, target_inputs={"platform": "web"}, check_catalog=catalog,
            planned_coverage=planned, stage="execution",
        )
        self.assertTrue(any(f.code == "unobserved_check" and f.record_id == "AC-1" for f in blocked.findings))
        self.assertEqual(plan.obligations.digest, blocked.obligations.digest)

    def test_internal_criterion_can_use_only_a_pinned_applicable_passed_check(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, CheckDefinition, ObservedCheck, PlannedCoverage

        records = _records()
        records[2]["scenario_ids"] = []
        definition = CheckDefinition.create(
            id="BACKEND-1", revision=1, check_type="backend", owner="TASK-1",
            requirement_ids=("REQ-1",), criterion_ids=("AC-1",),
            profile="context_acceptance_v1", applicability={"equals": {"platform": "ios"}},
        )
        result = validate_bundle(
            records, target_inputs={"platform": "ios"}, check_catalog=CheckCatalog((definition,)),
            planned_coverage=(PlannedCoverage("AC-1", (definition.reference(),)),),
            observed_evidence=(ObservedCheck("BACKEND-1", 1, definition.content_sha256, "passed", "e" * 64),),
            stage="execution",
        )
        self.assertFalse(any(f.code == "missing_scenario_coverage" and f.record_id == "AC-1" for f in result.findings))
        self.assertIn("untrusted_check_observation", {finding.code for finding in result.findings})
        self.assertEqual(("BACKEND-1",), result.obligations.evidence_mappings["AC-1"])
        conflicting = (
            ObservedCheck("BACKEND-1", 1, definition.content_sha256, "passed", "e" * 64),
            ObservedCheck("BACKEND-1", 1, definition.content_sha256, "failed", "f" * 64),
        )
        for evidence in (conflicting, tuple(reversed(conflicting))):
            duplicate = validate_bundle(
                records, target_inputs={"platform": "ios"}, check_catalog=CheckCatalog((definition,)),
                planned_coverage=(PlannedCoverage("AC-1", (definition.reference(),)),), observed_evidence=evidence,
                stage="execution",
            )
            self.assertIn("conflicting_check_evidence", {finding.code for finding in duplicate.findings})
            self.assertIn("BACKEND-1", duplicate.obligations.evidence_mappings["AC-1"])
        with self.assertRaises(ValidationError):
            CheckDefinition("BACKEND-1", 1, "0" * 64, "backend", "TASK-1", ("REQ-1",), ("AC-1",), "context_acceptance_v1", {})

    def test_actual_legacy_runtime_fails_before_profile_or_worktree_side_effects(self):
        fixture = Path(__file__).parent / "fixtures/context_bundle/legacy_runtime_fixture.py"
        self.assertEqual("5239e3b738df7d31be33d14943b18eab4a5ea1b9d171e40749ae5083d2c35a2b", hashlib.sha256(fixture.read_bytes()).hexdigest())
        module_spec = importlib.util.spec_from_file_location("context_legacy_runtime_fixture", fixture)
        module = importlib.util.module_from_spec(module_spec)
        module_spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            result = module.assert_legacy_barrier(Path(directory) / "profile")
        self.assertTrue(result["constructor_blocked"])
        self.assertTrue(result["profile_unchanged"])
        self.assertTrue(result["git_unchanged"])
        self.assertTrue(result["legacy_fixture_passed"])

    def test_capture_journal_records_partial_error_restart_and_retry(self):
        from ub_execute.context_bundle.capture import (
            CaptureState, WorkspaceCaptureAdapter, capture_logical_edit, reconcile_capture,
        )

        class MemoryAdapter(_TestWorkspaceCaptureAdapter):

            def admit_packet(self, packet):

                from ub_execute.context_bundle.capture import CapturePolicyIdentity

                return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            def __init__(self):
                self.data = b"before"
                self.valid_leases = set()
            def admitted_actor(self): return {"principal_id": "host:fixture", "issuer": "host-test"}
            def snapshot(self):
                return self.data
            def acquire_edit_lease(self, operation_id):
                lease = "host-lease:" + operation_id
                self.valid_leases.add(lease)
                return lease
            def edit_lease_valid(self, lease_id):
                return lease_id in self.valid_leases
            def release_edit_lease(self, lease_id):
                self.valid_leases.discard(lease_id)

        store = BundleStore(Path(tempfile.mkdtemp()) / "capture.sqlite3")
        adapter = MemoryAdapter()
        with self.assertRaisesRegex(RuntimeError, "partial"):
            capture_logical_edit(
                store, adapter, packet={"packet_id": "P-1"},
                edit=lambda: (setattr(adapter, "data", b"partial") or (_ for _ in ()).throw(RuntimeError("partial SECRET_SENTINEL"))),
                idempotency_key="capture-1", expected_parent_sha256=None,
            )
        journal = store.capture_operation("capture-1")
        self.assertEqual(CaptureState.INCOMPLETE, journal.state)
        self.assertEqual("callback_error", journal.outcome["category"])
        self.assertEqual(journal.after_artifact_sha256, journal.outcome["workspace_artifact_sha256"])
        self.assertNotIn("exception_type", journal.outcome)
        self.assertNotIn("SECRET_SENTINEL", json.dumps(journal.outcome))
        self.assertEqual(
            {"category", "workspace_artifact_sha256", "patch_unavailable"},
            set(journal.outcome),
        )
        self.assertEqual("adapter_unavailable", journal.outcome["patch_unavailable"])
        self.assertEqual({"principal_id": "host:fixture", "issuer": "host-test"}, journal.actor)
        self.assertEqual(b"partial", store.read_artifact(journal.after_artifact_sha256))
        restarted = BundleStore(store.path)
        reconciliation = reconcile_capture(restarted, adapter, idempotency_key="capture-1")
        self.assertEqual("observed_gap", reconciliation.status)
        self.assertEqual(b"partial", restarted.read_artifact(reconciliation.observed_artifact_sha256))
        with self.assertRaises(Exception):
            capture_logical_edit(
                restarted, adapter, packet={"packet_id": "P-2"},
                edit=lambda: None, idempotency_key="capture-1", expected_parent_sha256=None,
            )

    def test_capture_restart_marks_unknown_and_does_not_replay_callback(self):
        from ub_execute.context_bundle.capture import CaptureState, WorkspaceCaptureAdapter, capture_logical_edit, reconcile_capture

        class MemoryAdapter(_TestWorkspaceCaptureAdapter):

            def admit_packet(self, packet):

                from ub_execute.context_bundle.capture import CapturePolicyIdentity

                return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            def __init__(self): self.data = b"before"; self.valid_leases = set()
            def admitted_actor(self): return {"principal_id": "host:fixture", "issuer": "host-test"}
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id):
                lease = "host-lease:" + operation_id; self.valid_leases.add(lease); return lease
            def edit_lease_valid(self, lease_id): return lease_id in self.valid_leases
            def release_edit_lease(self, lease_id): self.valid_leases.discard(lease_id)

        store = BundleStore(Path(tempfile.mkdtemp()) / "capture-restart.sqlite3")
        adapter = MemoryAdapter()
        calls = []
        def interrupted():
            calls.append("called")
            adapter.data = b"after-interruption"
            raise KeyboardInterrupt("simulate process interruption")
        with self.assertRaises(KeyboardInterrupt):
            capture_logical_edit(
                store, adapter, packet=b"packet",
                edit=interrupted, idempotency_key="capture-crash", expected_parent_sha256=None,
            )
        self.assertEqual(CaptureState.CALLBACK_RUNNING, store.capture_operation("capture-crash").state)
        restarted = BundleStore(store.path)
        result = reconcile_capture(restarted, adapter, idempotency_key="capture-crash")
        self.assertEqual("unknown_after_restart", result.status)
        self.assertEqual(["called"], calls)
        self.assertEqual(b"after-interruption", restarted.read_artifact(result.observed_artifact_sha256))

    def test_capture_stale_head_records_actual_state_without_completion(self):
        from ub_execute.context_bundle.capture import CaptureState, WorkspaceCaptureAdapter, capture_logical_edit

        class MemoryAdapter(_TestWorkspaceCaptureAdapter):

            def admit_packet(self, packet):

                from ub_execute.context_bundle.capture import CapturePolicyIdentity

                return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            def __init__(self): self.data = b"before"; self.valid_leases = set()
            def admitted_actor(self): return {"principal_id": "host:fixture", "issuer": "host-test"}
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id):
                lease = "host-lease:" + operation_id; self.valid_leases.add(lease); return lease
            def edit_lease_valid(self, lease_id): return lease_id in self.valid_leases
            def release_edit_lease(self, lease_id): self.valid_leases.discard(lease_id)

        store = BundleStore(Path(tempfile.mkdtemp()) / "capture-cas.sqlite3")
        store.append_event("workspace", 0, "initial", {"value": 1})
        old_head = store.read_head("workspace").digest
        adapter = MemoryAdapter()
        def concurrent_edit():
            adapter.data = b"observed-after"
            store.append_event("workspace", 1, "concurrent", {"value": 2})
        with self.assertRaises(Exception):
            capture_logical_edit(
                store, adapter, packet=b"packet",
                edit=concurrent_edit, idempotency_key="capture-cas", expected_parent_sha256=old_head,
            )
        journal = store.capture_operation("capture-cas")
        self.assertEqual(CaptureState.INCOMPLETE, journal.state)
        self.assertEqual(b"observed-after", store.read_artifact(journal.after_artifact_sha256))
        self.assertNotEqual(old_head, store.read_head("workspace").digest)

    def test_capture_success_publishes_one_atomic_workspace_event_and_retry_is_read_only(self):
        from ub_execute.context_bundle.capture import CaptureState, WorkspaceCaptureAdapter, capture_logical_edit

        class MemoryAdapter(_TestWorkspaceCaptureAdapter):

            def admit_packet(self, packet):

                from ub_execute.context_bundle.capture import CapturePolicyIdentity

                return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            data = b"before"
            leases = set()
            def admitted_actor(self): return {"principal_id": "host:fixture", "issuer": "host-test"}
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id):
                lease = "lease:" + operation_id; self.leases.add(lease); return lease
            def edit_lease_valid(self, lease_id): return lease_id in self.leases
            def release_edit_lease(self, lease_id): self.leases.discard(lease_id)

        store = BundleStore(Path(tempfile.mkdtemp()) / "capture-success.sqlite3")
        adapter = MemoryAdapter()
        adapter.leases = set()
        calls = []
        result = capture_logical_edit(
            store, adapter, packet={"id": "P-1"},
            edit=lambda: (calls.append("once"), setattr(adapter, "data", b"after"), object())[-1],
            idempotency_key="capture-success", expected_parent_sha256=None,
        )
        head = store.read_head("workspace")
        self.assertEqual(CaptureState.COMMITTED, result.state)
        self.assertEqual(1, head.revision)
        self.assertEqual(result.committed_event_sha256, head.digest)
        self.assertEqual(1, len(store.events("workspace")))
        self.assertEqual("capture:capture-success", store.events("workspace")[0]["idempotency_key"])
        committed_outcome = store.events("workspace")[0]["payload"]["outcome"]
        self.assertEqual("completed", committed_outcome["category"])
        self.assertNotIn("callback_return", committed_outcome)
        self.assertNotIn("result_sha256", committed_outcome)
        with self.assertRaises(ValidationError):
            store.set_capture_state("capture-success", "committed", result.after_artifact_sha256, committed_outcome)
        with self.assertRaises(ValidationError):
            store.set_capture_state("capture-success", "incomplete", result.after_artifact_sha256,
                                    {"reason": "caller supplied outcome"})
        self.assertEqual(set(), adapter.leases)
        retry = capture_logical_edit(
            store, adapter, packet={"id": "P-1"},
            edit=lambda: calls.append("replayed"), idempotency_key="capture-success", expected_parent_sha256=None,
        )
        self.assertEqual(result, retry)
        self.assertEqual(["once"], calls)
        self.assertEqual(1, len(store.events("workspace")))
        second = capture_logical_edit(
            store, adapter, packet={"id": "P-2"},
            edit=lambda: (setattr(adapter, "data", b"after-second"), {"ignored": True})[-1],
            idempotency_key="capture-success-second", expected_parent_sha256=head.digest,
        )
        events = store.events("workspace")
        self.assertEqual([1, 2], [event["revision"] for event in events])
        self.assertEqual("capture:capture-success-second", events[1]["idempotency_key"])
        self.assertEqual(head.digest, events[1]["parent_sha256"])
        self.assertEqual(second.committed_event_sha256, store.read_head("workspace").digest)

    def test_capture_exceptional_lease_paths_keep_observed_state_and_do_not_republish(self):
        from ub_execute.context_bundle.capture import CaptureState, WorkspaceCaptureAdapter, capture_logical_edit, reconcile_capture

        class LeaseAdapter(_TestWorkspaceCaptureAdapter):

            def admit_packet(self, packet):

                from ub_execute.context_bundle.capture import CapturePolicyIdentity

                return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            data = b"before"
            release_calls = 0
            release_throws = True
            validation_throws = False
            def admitted_actor(self): return {"principal_id": "host:lease", "issuer": "fixture"}
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id): return "lease:" + operation_id
            def edit_lease_valid(self, lease_id):
                if self.validation_throws:
                    raise OSError("host lease provider failed")
                return True
            def release_edit_lease(self, lease_id):
                self.release_calls += 1
                if self.release_throws:
                    raise OSError("sensitive host error text")
                return True

        store = BundleStore(Path(tempfile.mkdtemp()) / "capture-exceptional-lease.sqlite3")
        adapter = LeaseAdapter()
        committed = capture_logical_edit(
            store, adapter, packet={"id": "packet"},
            edit=lambda: setattr(adapter, "data", b"committed bytes"),
            idempotency_key="capture-release-exception", expected_parent_sha256=None,
        )
        self.assertEqual(CaptureState.CLEANUP_PENDING, committed.state)
        saved_head = store.read_head("workspace")
        self.assertEqual(1, len(store.events("workspace")))
        self.assertNotIn("sensitive host error text", json.dumps(committed.outcome))
        retry = reconcile_capture(BundleStore(store.path), adapter, idempotency_key="capture-release-exception")
        self.assertEqual("cleanup_pending", retry.status)
        self.assertEqual(saved_head, store.read_head("workspace"))
        self.assertEqual(1, len(store.events("workspace")))
        adapter.release_throws = False
        retry = reconcile_capture(BundleStore(store.path), adapter, idempotency_key="capture-release-exception")
        self.assertEqual("committed", retry.status)
        self.assertEqual(saved_head, store.read_head("workspace"))
        self.assertEqual(1, len(store.events("workspace")))

        adapter.validation_throws = True
        with self.assertRaises(ConcurrentWriteError):
            capture_logical_edit(
                store, adapter, packet={"id": "packet-2"},
                edit=lambda: setattr(adapter, "data", b"lease provider lost"),
                idempotency_key="capture-validation-exception", expected_parent_sha256=saved_head.digest,
            )
        incomplete = store.capture_operation("capture-validation-exception")
        self.assertEqual(CaptureState.INCOMPLETE, incomplete.state)
        self.assertEqual("lease_lost", incomplete.outcome["category"])
        self.assertEqual(saved_head, store.read_head("workspace"))
        adapter.validation_throws = False
        adapter.release_throws = True
        blocked = reconcile_capture(BundleStore(store.path), adapter, idempotency_key="capture-validation-exception")
        self.assertEqual("cleanup_pending", blocked.status)
        self.assertEqual(CaptureState.INCOMPLETE, store.capture_operation("capture-validation-exception").state)
        adapter.release_throws = False
        observed = reconcile_capture(BundleStore(store.path), adapter, idempotency_key="capture-validation-exception")
        self.assertEqual("already_recorded", observed.status)
        self.assertEqual(CaptureState.RECONCILED, store.capture_operation("capture-validation-exception").state)

    def test_reconcile_preserves_incomplete_gap_when_host_release_fails(self):
        from ub_execute.context_bundle.capture import CaptureState, WorkspaceCaptureAdapter, capture_logical_edit, reconcile_capture

        class Adapter(_TestWorkspaceCaptureAdapter):

            def admit_packet(self, packet):

                from ub_execute.context_bundle.capture import CapturePolicyIdentity

                return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            data = b"before"
            calls = []
            def admitted_actor(self): return {"principal_id": "host:test", "issuer": "fixture"}
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id): return "lease:" + operation_id
            def edit_lease_valid(self, lease_id): return True
            def release_edit_lease(self, lease_id): return False

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "incomplete-gap.sqlite3")
            adapter = Adapter()

            def observed_failure():
                adapter.calls.append("once")
                adapter.data = b"observed partial edit"
                raise ValidationError("safe test failure")

            with self.assertRaises(ValidationError):
                capture_logical_edit(
                    store, adapter, packet={"edit": "partial"}, edit=observed_failure,
                    idempotency_key="incomplete-gap", expected_parent_sha256=None,
                )
            before_reconcile = store.capture_operation("incomplete-gap")
            self.assertEqual(CaptureState.INCOMPLETE, before_reconcile.state)
            self.assertEqual([], store.events("workspace"))

            result = reconcile_capture(store, adapter, idempotency_key="incomplete-gap")

            self.assertEqual("cleanup_pending", result.status)
            recovered = store.capture_operation("incomplete-gap")
            self.assertEqual(CaptureState.INCOMPLETE, recovered.state)
            self.assertEqual("observed_gap", recovered.outcome["category"])
            self.assertEqual(2, len(store.capture_observations("incomplete-gap")))
            events = store.events("workspace")
            self.assertEqual(1, len(events))
            self.assertEqual("workspace_capture_gap", events[0]["event_type"])
            self.assertEqual("incomplete-gap", events[0]["payload"]["capture_key"])
            self.assertEqual(["once"], adapter.calls)

    def test_host_lease_release_false_report_after_unlock_reconciles_without_republishing(self):
        from ub_execute.context_bundle.capture import CaptureState, WorkspaceCaptureAdapter, capture_logical_edit, reconcile_capture

        class ReleaseFailureAdapter(_TestWorkspaceCaptureAdapter):

            def admit_packet(self, packet):

                from ub_execute.context_bundle.capture import CapturePolicyIdentity

                return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            data = b"before"
            releases = 0
            def admitted_actor(self): return {"principal_id": "host:fixture", "issuer": "host-test"}
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id): return "lease:" + operation_id
            def edit_lease_valid(self, lease_id): return True
            def release_edit_lease(self, lease_id):
                self.releases += 1
                return self.releases > 2

        store = BundleStore(Path(tempfile.mkdtemp()) / "capture-cleanup.sqlite3")
        adapter = ReleaseFailureAdapter()
        adapter.releases = 0
        result = capture_logical_edit(
            store, adapter, packet=b"packet", edit=lambda: setattr(adapter, "data", b"after"),
            idempotency_key="cleanup-pending", expected_parent_sha256=None,
        )
        self.assertEqual(CaptureState.CLEANUP_PENDING, result.state)
        original_head = store.read_head("workspace")
        self.assertEqual(1, len(store.events("workspace")))
        first_recovery = reconcile_capture(BundleStore(store.path), adapter, idempotency_key="cleanup-pending")
        self.assertEqual("cleanup_pending", first_recovery.status)
        self.assertEqual(CaptureState.CLEANUP_PENDING, store.capture_operation("cleanup-pending").state)
        second_recovery = reconcile_capture(BundleStore(store.path), adapter, idempotency_key="cleanup-pending")
        self.assertEqual("committed", second_recovery.status)
        self.assertEqual(CaptureState.COMMITTED, store.capture_operation("cleanup-pending").state)
        self.assertEqual(original_head, store.read_head("workspace"))

    def test_checkpointed_capture_uses_real_filesystem_bytes_packet_and_host_lock(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter, capture_logical_edit

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "owned.txt"
            second = root / "second.txt"
            target.write_bytes(b"before bytes")
            second.write_bytes(b"second before")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "capture@example.invalid"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Capture Fixture"], cwd=root, check=True)
            subprocess.run(["git", "add", "owned.txt", "second.txt"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "before capture"], cwd=root, check=True)

            store = BundleStore(root / "context.sqlite3")
            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt", "second.txt"),
                lambda: {"principal_id": "host:fixture", "issuer": "host-test"},
                exclusion_policy=_TestGitCapturePolicy(),
            )
            packet = {"packet_id": "actual-packet", "edit": "replace owned text"}

            def edit_files():
                from ub_execute.context_bundle.errors import ConcurrentWriteError
                rival = GitWorkingTreeCaptureAdapter(
                    root, ("owned.txt", "second.txt"),
                    lambda: {"principal_id": "host:fixture", "issuer": "host-test"},
                )
                with self.assertRaises(ConcurrentWriteError):
                    rival.acquire_edit_lease("racing-edit")
                target.write_bytes(b"after bytes")
                second.write_bytes(b"second after")

            journal = capture_logical_edit(
                store, adapter,
                packet=packet, edit=edit_files,
                idempotency_key="filesystem-edit", expected_parent_sha256=None,
            )
            before_files = json.loads(store.read_artifact(journal.before_artifact_sha256))
            after_files = json.loads(store.read_artifact(journal.after_artifact_sha256))
            self.assertEqual(["owned.txt", "second.txt"], before_files["selected_paths"])
            self.assertEqual(before_files["selected_paths"], after_files["selected_paths"])
            self.assertEqual("rejected", before_files["snapshot_rules"]["symlinks"])
            self.assertEqual([b"before bytes", b"second before"], [base64.b64decode(item["content_base64"]) for item in before_files["files"]])
            self.assertEqual([b"after bytes", b"second after"], [base64.b64decode(item["content_base64"]) for item in after_files["files"]])
            self.assertEqual(packet, __import__("json").loads(store.read_artifact(journal.packet_artifact_sha256)))
            event = store.events("workspace")[0]
            self.assertEqual(journal.committed_event_sha256, event["event_sha256"])
            self.assertEqual(journal.after_artifact_sha256, event["payload"]["after_artifact_sha256"])
            self.assertEqual({"principal_id": "host:fixture", "issuer": "host-test"}, event["payload"]["actor"])
            self.assertEqual(journal.outcome["patch_sha256"], event["payload"]["outcome"]["patch_sha256"])
            self.assertEqual(journal.outcome["patch_sha256"], journal.outcome["patch_artifact_sha256"])
            patch = store.read_artifact(journal.outcome["patch_artifact_sha256"])
            self.assertIn(b"diff --git a/owned.txt b/owned.txt", patch)
            self.assertIn(b"diff --git a/second.txt b/second.txt", patch)
            self.assertEqual("application/vnd.git.binary-patch", store.artifact_reference(journal.outcome["patch_artifact_sha256"]).media_type)
            with self.assertRaises(ConcurrentWriteError):
                store.finish_capture_cleanup(journal.idempotency_key)
            for malformed in (
                {"category": "completed", "workspace_artifact_sha256": journal.after_artifact_sha256,
                 "patch_artifact_sha256": "f" * 64},
                {"category": "callback_error", "workspace_artifact_sha256": journal.after_artifact_sha256,
                 "patch_sha256": "f" * 64},
            ):
                with self.subTest(malformed=malformed), self.assertRaises(ValidationError):
                    store.set_capture_state(journal.idempotency_key, "cleanup_pending",
                                            journal.after_artifact_sha256, malformed)
            with self.assertRaises(ConcurrentWriteError):
                store.set_capture_state(
                    journal.idempotency_key, "incomplete", journal.after_artifact_sha256,
                    {"category": "callback_error", "workspace_artifact_sha256": journal.after_artifact_sha256},
                )
            with self.assertRaises(ConcurrentWriteError):
                store.set_capture_state(
                    "no-such-operation", "incomplete", journal.after_artifact_sha256,
                    {"category": "callback_error", "workspace_artifact_sha256": journal.after_artifact_sha256},
                )

    def test_git_snapshot_contract_rejects_unsafe_inventory_and_tampering(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "kept.txt").write_bytes(b"before")
            adapter = GitWorkingTreeCaptureAdapter(root, ("kept.txt", "missing.txt"),
                lambda: {"principal_id": "operator", "issuer": "local-host"})
            before = adapter.snapshot()
            snapshot = json.loads(before)
            entries = {item["path"]: item for item in snapshot["files"]}
            self.assertFalse(entries["missing.txt"]["exists"])
            with self.assertRaises(ValidationError):
                GitWorkingTreeCaptureAdapter(root, ("../outside",), lambda: {})
            with self.assertRaises(ValidationError):
                GitWorkingTreeCaptureAdapter(root, ("kept.txt", "kept.txt"), lambda: {})
            for unsafe_path in ("/absolute", "a//b", "a/./b", "a/../b", "back\\slash", "x" * 513):
                with self.subTest(path=unsafe_path), self.assertRaises(ValidationError):
                    GitWorkingTreeCaptureAdapter(root, (unsafe_path,), lambda: {})

            bad_manifests = []
            wrong_paths = dict(snapshot)
            wrong_paths["selected_paths"] = ["other.txt"]
            bad_manifests.append(wrong_paths)
            wrong_version = dict(snapshot)
            wrong_version["snapshot_version"] = "unknown"
            bad_manifests.append(wrong_version)
            changed_rules = dict(snapshot)
            changed_rules["snapshot_rules"] = {"symlinks": "follow"}
            bad_manifests.append(changed_rules)
            extra_envelope = dict(snapshot)
            extra_envelope["unbound_metadata"] = True
            bad_manifests.append(extra_envelope)
            malformed_inventory = dict(snapshot)
            malformed_inventory["selected_paths"] = 4
            bad_manifests.append(malformed_inventory)
            wrong_entry = json.loads(json.dumps(snapshot))
            wrong_entry["files"][0]["content_base64"] = "%%%"
            bad_manifests.append(wrong_entry)
            wrong_flags = json.loads(json.dumps(snapshot))
            wrong_flags["files"][0]["exists"] = 1
            bad_manifests.append(wrong_flags)
            wrong_content_type = json.loads(json.dumps(snapshot))
            wrong_content_type["files"][0]["content_base64"] = None
            bad_manifests.append(wrong_content_type)
            missing_with_bytes = json.loads(json.dumps(snapshot))
            next(item for item in missing_with_bytes["files"] if item["path"] == "missing.txt")["content_base64"] = base64.b64encode(b"invented").decode("ascii")
            bad_manifests.append(missing_with_bytes)
            missing_with_mode = json.loads(json.dumps(snapshot))
            next(item for item in missing_with_mode["files"] if item["path"] == "missing.txt")["executable"] = True
            bad_manifests.append(missing_with_mode)
            for manifest in bad_manifests:
                with self.subTest(manifest=manifest), self.assertRaises(ValidationError):
                    adapter.patch_bytes(before, canonical_json(manifest))

            outside = root.parent / (root.name + "-outside.txt")
            outside.write_bytes(b"outside")
            try:
                (root / "link.txt").symlink_to(outside)
                link_adapter = GitWorkingTreeCaptureAdapter(root, ("link.txt",), lambda: {})
                with self.assertRaises(ValidationError):
                    link_adapter.snapshot()
            finally:
                outside.unlink()

    def test_git_snapshot_bounds_reads_and_rejects_parent_swap(self):
        from unittest.mock import patch
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            nested = root / "nested"
            nested.mkdir()
            (nested / "owned.txt").write_bytes(b"owned")
            adapter = GitWorkingTreeCaptureAdapter(root, ("nested/owned.txt",), lambda: {})
            external = root.parent / (root.name + "-external")
            external.mkdir()
            (external / "owned.txt").write_bytes(b"outside")
            open_original = os.open
            did_swap = False

            def swap_parent_on_leaf(path, flags, *args, **kwargs):
                nonlocal did_swap
                if path == "owned.txt" and kwargs.get("dir_fd") is not None and not did_swap:
                    did_swap = True
                    (root / "nested").rename(root / "nested-held")
                    (root / "nested").symlink_to(external, target_is_directory=True)
                return open_original(path, flags, *args, **kwargs)

            try:
                with patch("ub_execute.context_bundle.capture.os.open", side_effect=swap_parent_on_leaf):
                    with self.assertRaises(ValidationError):
                        adapter.snapshot()
                self.assertEqual(b"outside", (external / "owned.txt").read_bytes())
            finally:
                (root / "nested").unlink(missing_ok=True)
                (root / "nested-held").rename(root / "nested")
                import shutil
                shutil.rmtree(external)

            (root / "large.bin").write_bytes(b"")
            with (root / "large.bin").open("r+b") as handle:
                handle.truncate(GitWorkingTreeCaptureAdapter.MAX_FILE_CONTENT_BYTES + 1)
            oversized = GitWorkingTreeCaptureAdapter(root, ("large.bin",), lambda: {})
            with self.assertRaises(ValidationError):
                oversized.snapshot()

    def test_git_capture_rejects_missing_root_before_git_invocation(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing-repository"
            with patch("ub_execute.context_bundle.capture.subprocess.run") as git_run:
                with self.assertRaises(ValidationError):
                    GitWorkingTreeCaptureAdapter(missing, ("owned.txt",), lambda: {})
                git_run.assert_not_called()

    def test_real_filesystem_capture_lease_loss_keeps_observed_gap(self):
        from ub_execute.context_bundle.capture import CaptureState, WorkspaceCaptureAdapter, capture_logical_edit

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target, lock = root / "owned.txt", root / ".capture-lock"
            target.write_bytes(b"before")

            class FileAdapter(_TestWorkspaceCaptureAdapter):

                def admit_packet(self, packet):

                    from ub_execute.context_bundle.capture import CapturePolicyIdentity

                    return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

                def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                    return True
                def admitted_actor(self): return {"principal_id": "host:fixture", "issuer": "host-test"}
                def snapshot(self): return target.read_bytes()
                def acquire_edit_lease(self, operation_id):
                    fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    with os.fdopen(fd, "w") as handle: handle.write(operation_id)
                    return operation_id
                def edit_lease_valid(self, lease_id): return lock.is_file() and lock.read_text() == lease_id
                def release_edit_lease(self, lease_id):
                    if self.edit_lease_valid(lease_id):
                        lock.unlink()
                        return True
                    return False

            store = BundleStore(root / "context.sqlite3")
            adapter = FileAdapter()
            packet = {"packet_id": "filesystem-gap", "edit": "rewrite owned file"}
            def edit_and_lose_lease():
                target.write_bytes(b"after with lost lock")
                lock.write_text("external-owner")
            with self.assertRaises(Exception):
                capture_logical_edit(
                    store, adapter, packet=packet, edit=edit_and_lose_lease,
                    idempotency_key="filesystem-gap", expected_parent_sha256=None,
                )
            journal = store.capture_operation("filesystem-gap")
            self.assertEqual(CaptureState.INCOMPLETE, journal.state)
            self.assertEqual({"principal_id": "host:fixture", "issuer": "host-test"}, journal.actor)
            self.assertEqual(b"before", store.read_artifact(journal.before_artifact_sha256))
            self.assertIsNone(journal.after_artifact_sha256)
            self.assertEqual("lease_lost", journal.outcome["category"])
            self.assertEqual("lease_lost", journal.outcome["blocked_reason"])
            self.assertEqual(packet, __import__("json").loads(store.read_artifact(journal.packet_artifact_sha256)))
            self.assertIsNone(store.read_head("workspace"))

    def test_same_process_begin_with_missing_durable_lease_still_blocks_recovery(self):
        from ub_execute.context_bundle.capture import CaptureState, WorkspaceCaptureAdapter, capture_logical_edit, reconcile_capture

        class MemoryAdapter(_TestWorkspaceCaptureAdapter):

            def admit_packet(self, packet):

                from ub_execute.context_bundle.capture import CapturePolicyIdentity

                return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            data = b"before"
            leases = set()
            def admitted_actor(self): return {"principal_id": "host:fixture", "issuer": "host-test"}
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id):
                lease = "lease:" + operation_id; self.leases.add(lease); return lease
            def edit_lease_valid(self, lease_id): return lease_id in self.leases
            def release_edit_lease(self, lease_id): self.leases.discard(lease_id)

        store = BundleStore(Path(tempfile.mkdtemp()) / "capture-begun.sqlite3")
        adapter = MemoryAdapter(); adapter.leases = set(); calls = []
        original = store.set_capture_state
        def crash_before_callback(key, state, after, outcome):
            if state == CaptureState.CALLBACK_RUNNING.value:
                raise KeyboardInterrupt("crash after durable begin")
            return original(key, state, after, outcome)
        store.set_capture_state = crash_before_callback
        with self.assertRaises(KeyboardInterrupt):
            capture_logical_edit(store, adapter, packet=b"packet", edit=lambda: calls.append("called"), idempotency_key="capture-begun", expected_parent_sha256=None)
        self.assertEqual(CaptureState.BEGUN, store.capture_operation("capture-begun").state)
        store.set_capture_state = original
        store.release_capture_lease("capture-begun")
        with self.assertRaises(ConcurrentWriteError):
            original("capture-begun", CaptureState.CALLBACK_RUNNING.value, None, {})
        self.assertEqual(CaptureState.BEGUN, store.capture_operation("capture-begun").state)
        with self.assertRaises(ConcurrentWriteError):
            reconcile_capture(BundleStore(store.path), adapter, idempotency_key="capture-begun")
        self.assertEqual(CaptureState.BEGUN, store.capture_operation("capture-begun").state)
        self.assertEqual([], calls)

    def test_child_process_begin_death_recovers_as_unknown_gap_without_replay(self):
        from ub_execute.context_bundle.capture import CaptureState, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.storage import BundleStore

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            owned = root / "owned.txt"
            owned.write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-ran"
            key = "process-begin-death"
            source_path = Path(__file__).resolve().parents[1] / "src"
            environment = {**os.environ, "PYTHONPATH": os.pathsep.join((str(source_path), os.environ["UB_P0_CONTEXT_DEPS"]))}
            child = (
                "import os,sys\n"
                "from pathlib import Path\n"
                "from ub_execute.context_bundle.capture import CapturePolicyIdentity,GitWorkingTreeCaptureAdapter,capture_logical_edit\n"
                "from ub_execute.context_bundle.storage import BundleStore\n"
                "class Policy:\n"
                " def identity(self): return CapturePolicyIdentity('begin-death-policy','v1','f'*64)\n"
                " def admit_paths(self,paths): return True\n"
                " def admit_packet(self,packet): return True\n"
                " def admit_file(self,path,content): return True\n"
                "root,database,marker=map(Path,sys.argv[1:])\n"
                "adapter=GitWorkingTreeCaptureAdapter(root,('owned.txt',),lambda:{'principal_id':'operator','issuer':'local'},exclusion_policy=Policy())\n"
                "store=BundleStore(database)\n"
                "original=store.set_capture_state\n"
                "def die_after_begin(key,state,after,outcome):\n"
                " if state=='callback_running': os._exit(77)\n"
                " return original(key,state,after,outcome)\n"
                "store.set_capture_state=die_after_begin\n"
                "capture_logical_edit(store,adapter,packet={'op':'begin-death'},edit=lambda:marker.write_text('ran'),"
                "idempotency_key='process-begin-death',expected_parent_sha256=None)\n"
            )
            child_result = subprocess.run(
                [sys.executable, "-B", "-c", child, str(root), str(database), str(marker)],
                env=environment, capture_output=True, text=True,
            )
            self.assertEqual(77, child_result.returncode, child_result.stderr)

            store = BundleStore(database)
            begun = store.capture_operation(key)
            self.assertEqual(CaptureState.BEGUN, begun.state)
            self.assertEqual(("active", None), store.capture_pending_recovery(key))

            class Policy(_TestGitCapturePolicy):
                def identity(self):
                    from ub_execute.context_bundle.capture import CapturePolicyIdentity
                    return CapturePolicyIdentity("begin-death-policy", "v1", "f" * 64)

            actor = lambda: {"principal_id": "operator", "issuer": "local"}
            adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), actor, exclusion_policy=Policy())
            result = reconcile_capture(store, adapter, idempotency_key=key)
            journal = store.capture_operation(key)
            self.assertEqual("unknown_after_restart", result.status)
            self.assertEqual(CaptureState.RECONCILED, journal.state)
            self.assertEqual("unknown_after_restart", journal.outcome["category"])
            self.assertFalse(marker.exists())
            self.assertEqual(b"before", owned.read_bytes())
            observations = store.capture_observations(key)
            self.assertEqual(1, len(observations))
            self.assertEqual("unknown_after_restart", observations[-1]["category"])
            events = store.events("workspace")
            self.assertEqual(1, len(events))
            self.assertEqual("workspace_capture_gap", events[0]["event_type"])
            self.assertEqual(key, events[0]["payload"]["capture_key"])

            probe = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), actor, exclusion_policy=Policy())
            lease_id = probe.acquire_edit_lease("post-recovery-probe")
            self.assertTrue(probe.edit_lease_valid(lease_id))
            self.assertTrue(probe.release_edit_lease(lease_id))

    def test_capture_refuses_missing_or_lost_host_edit_lease(self):
        from ub_execute.context_bundle.capture import WorkspaceCaptureAdapter, capture_logical_edit

        class NoLeaseAdapter:
            def snapshot(self): return b"before"
            def admitted_actor(self): return {"principal_id": "host:fixture", "issuer": "host-test"}
        store = BundleStore(Path(tempfile.mkdtemp()) / "capture-lease.sqlite3")
        with self.assertRaises(Exception):
            capture_logical_edit(store, NoLeaseAdapter(), packet=b"packet", edit=lambda: None, idempotency_key="no-lease", expected_parent_sha256=None)

        class InvalidAdmissionAdapter(_TestWorkspaceCaptureAdapter):

            def admit_packet(self, packet):

                from ub_execute.context_bundle.capture import CapturePolicyIdentity

                return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            def __init__(self, actor, lease="host-lease"):
                self.actor, self.lease, self.data = actor, lease, b"before"
            def admitted_actor(self): return self.actor
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id): return self.lease
            def edit_lease_valid(self, lease_id): return True
            def release_edit_lease(self, lease_id): return True

        for index, actor in enumerate((
            {"principal_id": " ", "issuer": "fixture"},
            {"principal_id": "host:user", "issuer": ""},
            {"principal_id": "host:user"},
        )):
            key = f"bad-actor-{index}"
            with self.subTest(actor=actor), self.assertRaises(ValidationError):
                capture_logical_edit(
                    store, InvalidAdmissionAdapter(actor), packet={"id": "p"}, edit=lambda: self.fail("must not run"),
                    idempotency_key=key, expected_parent_sha256=None,
                )
            self.assertIsNone(store.capture_operation(key))
        with self.assertRaises(ValidationError):
            capture_logical_edit(
                store, InvalidAdmissionAdapter({"principal_id": "host:user", "issuer": "fixture"}),
                packet=object(), edit=lambda: self.fail("must not run"), idempotency_key="bad-packet",
                expected_parent_sha256=None,
            )
        with self.assertRaises(ValidationError):
            capture_logical_edit(
                store, InvalidAdmissionAdapter({"principal_id": "host:user", "issuer": "fixture"}),
                packet={"id": "p"}, edit=lambda: self.fail("must not run"), idempotency_key="bad-parent",
                expected_parent_sha256="bad",
            )
        with self.assertRaises(ConcurrentWriteError):
            capture_logical_edit(
                store, InvalidAdmissionAdapter({"principal_id": "host:user", "issuer": "fixture"}, lease=" "),
                packet={"id": "p"}, edit=lambda: self.fail("must not run"), idempotency_key="bad-lease",
                expected_parent_sha256=None,
            )

        class LostLeaseAdapter:
            valid = True
            def admit_packet(self, packet):
                from ub_execute.context_bundle.capture import CapturePolicyIdentity
                return CapturePolicyIdentity("test-host-policy", "v1", "a" * 64)
            def admitted_actor(self): return {"principal_id": "host:fixture", "issuer": "host-test"}
            def snapshot(self): return b"before" if self.valid else b"after"
            def acquire_edit_lease(self, operation_id): return "host-lease"
            def edit_lease_valid(self, lease_id): return self.valid
            def release_edit_lease(self, lease_id): self.valid = False
        adapter = LostLeaseAdapter()
        def edit(): adapter.valid = False
        with self.assertRaises(Exception):
            capture_logical_edit(store, adapter, packet=b"packet", edit=edit, idempotency_key="lost-lease", expected_parent_sha256=None)
        self.assertEqual("incomplete", store.capture_operation("lost-lease").state.value)
        self.assertIsNone(store.read_head("workspace"))

    def test_context_profile_legacy_views_block_old_store_indexes(self):
        from ub_execute.context_bundle.compatibility import install_legacy_barrier, verify_legacy_barrier

        path = Path(tempfile.mkdtemp()) / "context-v1" / "state.sqlite3"
        BundleStore(path)
        install_legacy_barrier(path)
        result = verify_legacy_barrier(path)
        self.assertEqual("views may not be indexed", result.error)
        self.assertTrue(result.profile_tables_separate)


class ContractsPublicConstructorBoundaryTests(unittest.TestCase):
    def test_manifest_rejects_blank_policy_when_digest_matches_public_body(self):
        from ub_execute.context_bundle.contracts import ObligationManifest
        from ub_execute.context_bundle.identity import sha256_json

        valid = validate_bundle(_records(), target_inputs={"platform": "web"}).obligations
        policy_version = ""
        body = {
            "policy_version": policy_version,
            "required_ids": valid.required_ids,
            "applicable_scenario_ids": valid.applicable_scenario_ids,
            "owners": dict(valid.owners),
            "evidence_mappings": dict(valid.evidence_mappings),
            "applicability": dict(valid.applicability),
        }
        if valid.graph_binding_sha256 is not None:
            body["graph_binding_sha256"] = valid.graph_binding_sha256
        with self.assertRaises(ValidationError):
            ObligationManifest(
                required_ids=valid.required_ids,
                applicable_scenario_ids=valid.applicable_scenario_ids,
                owners=dict(valid.owners),
                evidence_mappings=dict(valid.evidence_mappings),
                applicability=dict(valid.applicability),
                policy_version=policy_version,
                digest=sha256_json(body),
                graph_binding_sha256=valid.graph_binding_sha256,
            )


class ContractsCompatibilityV2BoundaryTests(unittest.TestCase):
    def _check_definition(self, **changes):
        from ub_execute.context_bundle.contracts import CheckDefinition
        values = {
            "id": "CHECK-1", "revision": 1, "check_type": "unit",
            "owner": "TASK-1", "requirement_ids": ("REQ-1",),
            "criterion_ids": ("AC-1",), "profile": "context_acceptance_v1",
            "applicability": {"equals": {"platform": "web"}},
        }
        values.update(changes)
        return CheckDefinition.create(**values)

    def test_public_positive_and_zero_revision_boundaries(self):
        from ub_execute.context_bundle.contracts import ArtifactReference, ClassificationProof, CheckRef, ObservedCheck

        args = ("AC-1", 0, "a" * 64, "b" * 64, "c" * 64, "receipt", "stream", "d" * 64)
        with self.assertRaises(ValidationError):
            ClassificationProof(*args)
        with self.assertRaises(ValidationError):
            CheckRef("CHECK-1", 0, "a" * 64)
        with self.assertRaises(ValidationError):
            ObservedCheck("CHECK-1", 0, "a" * 64, "passed", "b" * 64)
        self.assertEqual(0, ArtifactReference("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "application/octet-stream", 0).byte_length)

    def test_source_artifact_accepts_empty_bytes_and_rejects_text_input(self):
        from ub_execute.context_bundle.contracts import SourceArtifact

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "source.sqlite3")
            empty = SourceArtifact.from_bytes(b"", locator="empty.md", artifact_store=store)
            self.assertEqual(0, empty.byte_length)
            with self.assertRaises(ValidationError):
                SourceArtifact.from_bytes("text", locator="valid.md", artifact_store=store)

    def test_public_source_and_derivative_constructors_validate_single_fields(self):
        import hashlib
        from ub_execute.context_bundle.contracts import (
            ArtifactReference, NormalizedSourceDerivative, SourceArtifact,
            normalized_source_derivative,
        )

        raw_digest = hashlib.sha256(b"").hexdigest()
        empty_ref = ArtifactReference(raw_digest, "application/octet-stream", 0)
        for locator in ("", " "):
            with self.subTest(locator=locator), self.assertRaises(ValidationError):
                SourceArtifact(raw_digest, locator, 0, (), empty_ref)
        one_byte = b"x"
        one_byte_digest = hashlib.sha256(one_byte).hexdigest()
        one_byte_ref = ArtifactReference(one_byte_digest, "application/octet-stream", 1)
        for invalid_length in (True, 1.0):
            with self.subTest(invalid_length=invalid_length), self.assertRaises(ValidationError):
                SourceArtifact(one_byte_digest, "valid.md", invalid_length, (), one_byte_ref)
        with self.assertRaises(ValidationError):
            SourceArtifact(raw_digest, "valid.md", 0, (), object())
        derivative_digest = hashlib.sha256(b"out").hexdigest()
        derivative_ref = ArtifactReference(derivative_digest, "application/octet-stream", 3)
        for parent_digest, transform_id, transform_version in (
            ("bad", "normalize", "1"),
            ("b" * 64, " ", "1"),
            ("b" * 64, "normalize", ""),
        ):
            with self.subTest(parent_digest=parent_digest, transform_id=transform_id, transform_version=transform_version), self.assertRaises(ValidationError):
                NormalizedSourceDerivative(
                    derivative_digest, parent_digest, transform_id,
                    transform_version, derivative_ref,
                )
        with self.assertRaises(ValidationError):
            NormalizedSourceDerivative(derivative_digest, "b" * 64, "normalize", "1", object())
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "derivative.sqlite3")
            source = SourceArtifact.from_bytes(b"raw", locator="valid.md", artifact_store=store)
            with self.assertRaises(ValidationError):
                normalized_source_derivative(
                    source, "text", transform_id="normalize",
                    transform_version="1", artifact_store=store,
                )

    def test_public_source_span_rejects_non_sequence_shapes(self):
        from ub_execute.context_bundle.contracts import SourceArtifact

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "span.sqlite3")
            for spans in (None, (object(),)):
                with self.subTest(spans=spans), self.assertRaises(ValidationError):
                    SourceArtifact.from_bytes(b"x", locator="valid.md", artifact_store=store, spans=spans)

    def test_canonical_bundle_rejects_missing_typed_edge_sequence(self):
        from ub_execute.context_bundle.identity import CanonicalRecord

        record = CanonicalRecord("TASK-1", 1, "task", 1, {"depends_on": []})
        with self.assertRaises(ValidationError):
            _validate_bundle((record,), mode="canonical", edges=None)

    def test_public_check_containers_reject_non_sequence_values(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, PlannedCoverage

        with self.assertRaises(ValidationError):
            CheckCatalog(None)
        with self.assertRaises(ValidationError):
            PlannedCoverage("AC-1", None)
        with self.assertRaises(ValidationError):
            self._check_definition(requirement_ids=None)
        with self.assertRaises(ValidationError):
            self._check_definition(requirement_ids=(" ",))

    def test_planning_returns_shape_findings_for_bad_public_inputs(self):
        result = validate_bundle(
            _records(), target_inputs={"platform": "web"},
            check_catalog=None, planned_coverage=None,
        )
        self.assertIn("planned_check_shape", {item.code for item in result.findings})
        result = validate_bundle(
            _records(), target_inputs={"platform": "web"},
            planned_coverage=(object(),),
        )
        self.assertIn("planned_check_target", {item.code for item in result.findings})

    def test_invalid_planned_check_never_becomes_observable_evidence(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, PlannedCoverage

        definition = self._check_definition(owner="MISSING-TASK")
        result = validate_bundle(
            _records(), target_inputs={"platform": "web"},
            check_catalog=CheckCatalog((definition,)),
            planned_coverage=(PlannedCoverage("AC-1", (definition.reference(),)),),
        )
        codes = {item.code for item in result.findings}
        self.assertIn("check_ownership", codes)
        self.assertNotIn("CHECK-1", result.obligations.evidence_mappings["AC-1"])

    def test_missing_check_owner_returns_a_validation_finding(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, PlannedCoverage

        definition = self._check_definition(owner="MISSING-TASK")
        result = validate_bundle(
            _records(), target_inputs={"platform": "web"},
            check_catalog=CheckCatalog((definition,)),
            planned_coverage=(PlannedCoverage("AC-1", (definition.reference(),)),),
        )
        self.assertIn("check_ownership", {item.code for item in result.findings})

    def test_check_messages_and_conflict_record_ids_bind_public_identity(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import CheckCatalog, ObservedCheck, PlannedCoverage

        definition = self._check_definition()
        stale = replace(definition.reference(), revision=2)
        stale_result = validate_bundle(
            _records(), target_inputs={"platform": "web"},
            check_catalog=CheckCatalog((definition,)),
            planned_coverage=(PlannedCoverage("AC-1", (stale,)),),
        )
        finding = next(item for item in stale_result.findings if item.code == "stale_check_pin")
        self.assertEqual("The planned check pin does not match its immutable catalog definition.", finding.message)
        valid = definition.reference()
        observed = ObservedCheck(
            definition.id, definition.revision, definition.content_sha256,
            "passed", "e" * 64,
        )
        conflict = replace(observed, outcome="failed", evidence_sha256="f" * 64)
        result = validate_bundle(
            _records(), target_inputs={"platform": "web"},
            check_catalog=CheckCatalog((definition,)),
            planned_coverage=(PlannedCoverage("AC-1", (valid,)),),
            observed_evidence=(observed, conflict), stage="execution",
        )
        finding = next(item for item in result.findings if item.code == "conflicting_check_evidence")
        self.assertEqual("CHECK-1", finding.record_id)

    def test_valid_check_covers_an_inapplicable_scenario_for_a_criterion(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, PlannedCoverage

        records = _records()
        records[3]["applicability"] = {"equals": {"platform": "ios"}}
        definition = self._check_definition()
        result = validate_bundle(
            records, target_inputs={"platform": "web"},
            check_catalog=CheckCatalog((definition,)),
            planned_coverage=(PlannedCoverage("AC-1", (definition.reference(),)),),
            stage="planning",
        )
        self.assertNotIn(
            "inapplicable_scenario_coverage",
            {item.code for item in result.findings},
        )

    def test_informative_child_reports_required_parent(self):
        records = _records()
        records[2]["obligation"] = "informative"
        records[3]["criterion_ids"] = []
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("inherited_obligation", {item.code for item in result.findings})

    def test_manifest_rejects_blank_owner_with_matching_body_digest(self):
        from ub_execute.context_bundle.contracts import ObligationManifest
        from ub_execute.context_bundle.identity import sha256_json

        valid = validate_bundle(_records(), target_inputs={"platform": "web"}).obligations
        owners = {"AC-1": ""}
        body = {
            "policy_version": valid.policy_version,
            "required_ids": valid.required_ids,
            "applicable_scenario_ids": valid.applicable_scenario_ids,
            "owners": owners,
            "evidence_mappings": dict(valid.evidence_mappings),
            "applicability": dict(valid.applicability),
        }
        with self.assertRaises(ValidationError):
            ObligationManifest(
                required_ids=valid.required_ids,
                applicable_scenario_ids=valid.applicable_scenario_ids,
                owners=owners,
                evidence_mappings=dict(valid.evidence_mappings),
                applicability=dict(valid.applicability),
                policy_version=valid.policy_version,
                digest=sha256_json(body),
                graph_binding_sha256=valid.graph_binding_sha256,
            )

    def test_source_factory_validates_locator_and_store_before_writing(self):
        from ub_execute.context_bundle.contracts import SourceArtifact

        class InvalidLocator:
            def strip(self):
                return "locator"

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "source.sqlite3")
            for locator in (InvalidLocator(), ""):
                raw = b"source:" + str(type(locator)).encode()
                digest = sha256_bytes(raw)
                with self.subTest(locator=type(locator)), self.assertRaises(ValidationError):
                    SourceArtifact.from_bytes(raw, locator=locator, artifact_store=store)
                with self.subTest(locator_written=type(locator)), self.assertRaises(DigestMismatchError):
                    store.read_artifact(digest)
            with self.assertRaises(ValidationError):
                SourceArtifact.from_bytes(b"source", locator="valid.md", artifact_store=object())

    def test_derivative_factory_checks_transform_before_writing(self):
        import hashlib
        from ub_execute.context_bundle.contracts import (
            SourceArtifact, normalized_source_derivative,
        )

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "derivative.sqlite3")
            source = SourceArtifact.from_bytes(b"source", locator="source.md", artifact_store=store)
            output = b"normalized output"
            digest = hashlib.sha256(output).hexdigest()
            with self.assertRaises(ValidationError):
                normalized_source_derivative(
                    source, output, transform_id=" ", transform_version="1",
                    artifact_store=store,
                )
            with self.assertRaises(DigestMismatchError):
                store.read_artifact(digest)

    def test_derivative_reader_rejects_untyped_store(self):
        import hashlib
        from ub_execute.context_bundle.contracts import (
            ArtifactReference, NormalizedSourceDerivative, read_normalized_derivative,
        )

        content = b"out"
        digest = hashlib.sha256(content).hexdigest()
        derivative = NormalizedSourceDerivative(
            digest, "b" * 64, "normalize", "1",
            ArtifactReference(digest, "application/octet-stream", len(content)),
        )
        with self.assertRaises(ValidationError):
            read_normalized_derivative(object(), derivative)

    def test_source_reader_rejects_public_reference_with_false_length(self):
        import hashlib
        from ub_execute.context_bundle.contracts import (
            ArtifactReference, SourceArtifact, read_source_artifact,
        )

        content = b"actual source bytes"
        digest = hashlib.sha256(content).hexdigest()
        reference = ArtifactReference(
            digest, "application/octet-stream", len(content) + 1,
        )
        source = SourceArtifact(digest, "source.md", len(content) + 1, (), reference)
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "source.sqlite3")
            self.assertEqual(digest, store.put_artifact(content))
            with self.assertRaises((ValidationError, DigestMismatchError)):
                read_source_artifact(store, source)

    def test_source_reader_rejects_subclass_with_mismatched_raw_digest(self):
        import hashlib
        from ub_execute.context_bundle.contracts import (
            ArtifactReference, SourceArtifact, read_source_artifact,
        )

        referenced = b"reference bytes"
        declared = b"declared bytes!"
        referenced_digest = hashlib.sha256(referenced).hexdigest()
        declared_digest = hashlib.sha256(declared).hexdigest()

        class CallerSourceArtifact(SourceArtifact):
            def __init__(self, *args, spoofed_digest):
                object.__setattr__(self, "spoofed_digest", spoofed_digest)
                object.__setattr__(self, "spoofing_enabled", False)
                super().__init__(*args)
                object.__setattr__(self, "spoofing_enabled", True)

            def __getattribute__(self, name):
                if name == "raw_sha256" and object.__getattribute__(self, "spoofing_enabled"):
                    return object.__getattribute__(self, "spoofed_digest")
                return super().__getattribute__(name)

        source = CallerSourceArtifact(
            referenced_digest, "source.md", len(referenced), (),
            ArtifactReference(referenced_digest, "application/octet-stream", len(referenced)),
            spoofed_digest=declared_digest,
        )
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "source-subclass.sqlite3")
            store.put_artifact(referenced)
            store.put_artifact(declared)
            with self.assertRaises(ValidationError):
                read_source_artifact(store, source)

    def test_derivative_reader_rejects_public_reference_with_false_length(self):
        import hashlib
        from ub_execute.context_bundle.contracts import (
            ArtifactReference, NormalizedSourceDerivative,
            read_normalized_derivative,
        )

        content = b"actual derivative bytes"
        digest = hashlib.sha256(content).hexdigest()
        derivative = NormalizedSourceDerivative(
            digest, "b" * 64, "normalize", "1",
            ArtifactReference(digest, "application/octet-stream", len(content) + 1),
        )
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "derivative.sqlite3")
            self.assertEqual(digest, store.put_artifact(content))
            with self.assertRaises((ValidationError, DigestMismatchError)):
                read_normalized_derivative(store, derivative)

    def test_execution_reports_non_sequence_observations(self):
        result = validate_bundle(
            _records(), target_inputs={"platform": "web"},
            observed_evidence=None, stage="execution",
        )
        self.assertIn("invalid_check_evidence", {item.code for item in result.findings})

    def test_check_owner_must_match_accountable_task(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, PlannedCoverage

        records = _records()
        records.append({
            "id": "TASK-2", "kind": "task", "revision": 1,
            "requirement_ids": [], "criterion_ids": [],
        })
        definition = self._check_definition(owner="TASK-2")
        result = validate_bundle(
            records, target_inputs={"platform": "web"},
            check_catalog=CheckCatalog((definition,)),
            planned_coverage=(PlannedCoverage("AC-1", (definition.reference(),)),),
        )
        self.assertIn("check_ownership", {item.code for item in result.findings})
        self.assertNotIn("CHECK-1", result.obligations.evidence_mappings["AC-1"])

    def test_non_requirement_parent_does_not_imply_parent_obligation(self):
        records = [
            {
                "id": "AC-1", "kind": "acceptance_criterion", "revision": 1,
                "requirement_ids": [], "scenario_ids": [],
                "accountable_task": "TASK-1", "obligation": "informative",
            },
            {
                "id": "TASK-1", "kind": "task", "revision": 1,
                "criterion_ids": ["AC-1"],
            },
        ]
        result = validate_bundle(records, target_inputs={})
        codes = {item.code for item in result.findings}
        self.assertNotIn("inherited_obligation", codes)
        self.assertIn("informative_authority", codes)

    def test_one_sided_requirement_link_still_inherits_fail_closed_status(self):
        records = _records()
        records[1]["criterion_ids"] = []
        records[2]["obligation"] = "informative"
        records[3]["criterion_ids"] = []
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("inherited_obligation", {item.code for item in result.findings})

    def test_legacy_barrier_accepts_exact_public_table_and_view_sets(self):
        import sqlite3
        from ub_execute.context_bundle.compatibility import install_legacy_barrier, verify_legacy_barrier

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.sqlite3"
            sqlite3.connect(path).close()
            install_legacy_barrier(path)
            result = verify_legacy_barrier(path)
            self.assertTrue(result.profile_tables_separate, result.error)
            self.assertIn("views may not be indexed", result.error)
            with sqlite3.connect(path) as db:
                before = tuple(db.execute(
                    "SELECT name,type,sql FROM sqlite_master WHERE name IN "
                    "('context_records','context_events','context_tool_spans','objects','events','tool_spans') "
                    "ORDER BY name"
                ))
            self.assertEqual(6, len(before))

            install_legacy_barrier(path)
            repeated = verify_legacy_barrier(path)
            self.assertTrue(repeated.profile_tables_separate, repeated.error)
            self.assertIn("views may not be indexed", repeated.error)
            with sqlite3.connect(path) as db:
                after = tuple(db.execute(
                    "SELECT name,type,sql FROM sqlite_master WHERE name IN "
                    "('context_records','context_events','context_tool_spans','objects','events','tool_spans') "
                    "ORDER BY name"
                ))
            self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()


class CorePublicMutationBoundaryTests(unittest.TestCase):
    """Exercise surviving identity and capture rules through public APIs."""

    def test_git_snapshot_policy_receives_exact_binary_empty_and_missing_inventory(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter,
        )

        class Policy:
            def __init__(self):
                self.files = []
            def identity(self):
                return CapturePolicyIdentity("byte-policy", "v1", "a" * 64)
            def admit_paths(self, paths):
                return True
            def admit_packet(self, packet):
                return True
            def admit_file(self, path, content):
                self.files.append((path, content))
                return True

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            binary = b"\x00\xffbinary\x10"
            (root / "binary.dat").write_bytes(binary)
            (root / "empty.dat").write_bytes(b"")
            selected = ("binary.dat", "empty.dat", "missing.dat")
            expected = GitWorkingTreeCaptureAdapter(root, selected, self._actor).snapshot()
            policy = Policy()
            actual = GitWorkingTreeCaptureAdapter(
                root, selected, self._actor, exclusion_policy=policy,
            ).snapshot()
            self.assertEqual(expected, actual)
            manifest = json.loads(actual)
            self.assertEqual(list(selected), manifest["selected_paths"])
            self.assertEqual(binary, base64.b64decode(manifest["files"][0]["content_base64"]))
            self.assertEqual(b"", base64.b64decode(manifest["files"][1]["content_base64"]))
            self.assertFalse(manifest["files"][2]["exists"])
            self.assertEqual([("binary.dat", binary), ("empty.dat", b"")], policy.files)

    def test_policy_identity_and_capture_request_reject_single_bad_fields(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, CaptureRequest

        identity = CapturePolicyIdentity("policy", "v1", "a" * 64)
        self.assertEqual("policy", identity.policy_id)
        invalid_identities = (
            {"policy_id": " ", "version": "v1", "policy_sha256": "a" * 64},
            {"policy_id": 3, "version": "v1", "policy_sha256": "a" * 64},
            {"policy_id": "policy", "version": "v1", "policy_sha256": "bad"},
        )
        for fields in invalid_identities:
            with self.subTest(fields=fields), self.assertRaises(ValidationError):
                CapturePolicyIdentity(**fields)

        valid = CaptureRequest("capture-valid", self._actor(), "b" * 64, None, identity)
        self.assertEqual("capture-valid", valid.key)
        invalid_requests = (
            {"key": " ", "actor": self._actor(), "packet_sha256": "b" * 64, "parent_sha256": None},
            {"key": "capture-bad-packet", "actor": self._actor(), "packet_sha256": "bad", "parent_sha256": None},
            {"key": "capture-bad-parent", "actor": self._actor(), "packet_sha256": "b" * 64, "parent_sha256": "bad"},
            {"key": "capture-bad-actor", "actor": {"principal_id": 4, "issuer": "issuer"}, "packet_sha256": "b" * 64, "parent_sha256": None},
        )
        for fields in invalid_requests:
            with self.subTest(fields=fields), self.assertRaises(ValidationError):
                CaptureRequest(**fields, policy_identity=identity)
        with self.assertRaises(ValidationError):
            CaptureRequest("capture-bad-actor-shape", ("principal_id", "issuer"), "b" * 64, None, identity)

    @staticmethod
    def _actor():
        return {"principal_id": "host:test", "issuer": "fixture"}

    def test_git_capture_policy_denial_is_explicit_and_preserves_allowed_bytes(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyDenied, CapturePolicyIdentity, GitWorkingTreeCaptureAdapter,
        )

        class Policy(_TestGitCapturePolicy):
            def __init__(self, *, paths=True, packet=True, file=True):
                self.paths_ok, self.packet_ok, self.file_ok = paths, packet, file
                self.seen = []
            def admit_paths(self, requested):
                self.seen.append(("paths", requested))
                return self.paths_ok
            def admit_packet(self, packet):
                self.seen.append(("packet", packet))
                return self.packet_ok
            def admit_file(self, path, content):
                self.seen.append(("file", path, content))
                return self.file_ok

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "owned.txt").write_bytes(b"allowed bytes")
            self._git_root(root)
            policy = Policy()
            adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=policy)
            snapshot = json.loads(adapter.snapshot())
            self.assertEqual(b"allowed bytes", base64.b64decode(snapshot["files"][0]["content_base64"]))
            self.assertIn(("file", "owned.txt", b"allowed bytes"), policy.seen)
            self.assertEqual(identity := CapturePolicyIdentity("test-git-policy", "v1", "b" * 64), adapter.admit_packet(b"packet"))

            for denied in (Policy(paths=False), Policy(packet=False)):
                denied_adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=denied)
                with self.subTest(denial=denied):
                    with self.assertRaises(ValidationError):
                        denied_adapter.admit_packet(b"packet")
            no_policy = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor)
            with self.assertRaises(ValidationError):
                no_policy.admit_packet(b"packet")
            denied_file = Policy(file=False)
            denied_adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=denied_file)
            with self.assertRaises(ValidationError):
                denied_adapter.snapshot()
            self.assertIn(("file", "owned.txt", b"allowed bytes"), denied_file.seen)

            denied_inventory = Policy(paths=False)
            denied_snapshot = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=denied_inventory,
            )
            with self.assertRaises(CapturePolicyDenied):
                denied_snapshot.snapshot()
            self.assertEqual([("paths", ("owned.txt",))], denied_inventory.seen)

            mismatched_policy = Policy()
            mismatched_snapshot = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=mismatched_policy,
            )
            with self.assertRaises(CapturePolicyDenied):
                mismatched_snapshot.snapshot_for_policy(
                    CapturePolicyIdentity("different-policy", "v1", "c" * 64),
                )
            self.assertEqual([], mismatched_policy.seen)

    def _git_root(self, path):
        subprocess.run(["git", "init", "-q"], cwd=path, check=True)

    def test_git_edit_lease_public_methods_check_live_handle_and_inode(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "owned.txt").write_bytes(b"selected bytes")
            adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor)
            lease = adapter.acquire_edit_lease("lease-test")
            self.assertTrue(adapter.edit_lease_valid(lease))
            self.assertTrue(adapter.lease_resource_matches(lease, lease))
            device, inode = map(int, lease.rsplit(":", 2)[1:])
            self.assertFalse(adapter.lease_resource_matches(lease, f"other:{device + 1}:{inode}"))
            self.assertFalse(adapter.lease_resource_matches("malformed", lease))
            lock_path = root / ".git" / "spec-relay-capture.lock"
            lock_path.unlink()
            self.assertFalse(adapter.edit_lease_valid(lease))
            self.assertFalse(adapter.lease_resource_matches(lease, lease))
            self.assertTrue(adapter.release_edit_lease(lease))
            self.assertFalse(adapter.edit_lease_valid(lease))

    def test_git_edit_lease_validity_race_after_public_release_returns_false(self):
        import threading
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        fetched = threading.Event()
        resume = threading.Event()

        class PausingLeaseMap(dict):
            pause_next_get = True
            def get(self, key, default=None):
                value = super().get(key, default)
                if self.pause_next_get:
                    self.pause_next_get = False
                    fetched.set()
                    if not resume.wait(5):
                        raise AssertionError("lease validity did not resume after release")
                return value

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "owned.txt").write_bytes(b"selected bytes")
            adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor)
            lease = adapter.acquire_edit_lease("concurrent-validity")
            # Keep the real, publicly acquired handle and lease ID. The mapping
            # only pauses its public get operation to order this race exactly.
            adapter._leases = PausingLeaseMap(adapter._leases)
            results, errors = [], []

            def check_validity():
                try:
                    results.append(adapter.edit_lease_valid(lease))
                except BaseException as exc:
                    errors.append(exc)

            checker = threading.Thread(target=check_validity)
            checker.start()
            self.assertTrue(fetched.wait(5), "validity check did not fetch the active lease")
            try:
                self.assertTrue(adapter.release_edit_lease(lease))
            finally:
                resume.set()
                checker.join(5)
            self.assertFalse(checker.is_alive())
            self.assertEqual([], errors)
            self.assertEqual([False], results)

    def test_obligation_manifest_valid_graph_digest_and_source_proof_length_zero(self):
        from ub_execute.context_bundle.contracts import ObligationManifest, ClassificationProof
        from ub_execute.context_bundle.identity import RecordRef, context_identity_sha256

        valid = validate_bundle(_records(), target_inputs={"platform": "web"}).obligations
        graph = "c" * 64
        body = {
            "required_ids": valid.required_ids,
            "applicable_scenario_ids": valid.applicable_scenario_ids,
            "owners": dict(valid.owners),
            "evidence_mappings": {key: tuple(value) for key, value in valid.evidence_mappings.items()},
            "applicability": dict(valid.applicability),
            "policy_version": valid.policy_version,
            "graph_binding_sha256": graph,
        }
        with_graph = ObligationManifest(
            required_ids=valid.required_ids,
            applicable_scenario_ids=valid.applicable_scenario_ids,
            owners=dict(valid.owners), evidence_mappings=dict(valid.evidence_mappings),
            applicability=dict(valid.applicability), policy_version=valid.policy_version,
            digest=context_identity_sha256("obligation_manifest", body), graph_binding_sha256=graph,
        )
        self.assertEqual(graph, with_graph.graph_binding_sha256)

        proof = ClassificationProof(
            "SRC-ZERO", 1, "a" * 64, "b" * 64, "c" * 64, "receipt-zero",
            "workflow:zero", "d" * 64, action="source_approval", raw_source_sha256="e" * 64,
            raw_source_media_type="text/plain", raw_source_byte_length=0,
            approval_scope="source:approve",
            independent_review_ref=RecordRef("REV-ZERO", 1, "review", 1, "f" * 64).to_mapping(),
        )
        self.assertEqual(0, proof.raw_source_byte_length)
        with self.assertRaises(ValidationError):
            replace(proof, raw_source_byte_length=-1)

    def test_identity_context_and_source_reference_boundaries(self):
        from ub_execute.context_bundle.identity import (
            ClassificationContext, RawSourceIdentity, RecordRef,
            classification_target_sha256_for, context_identity_sha256,
            verify_context_identity_envelope,
        )

        source = RecordRef("SRC-IDENTITY", 1, "source", 1, "a" * 64)
        raw = RawSourceIdentity(source, "b" * 64, "text/plain", 0)
        self.assertEqual(0, raw.byte_length)
        for digest in (None, "A" * 64, "g" * 64, "a" * 63, 5):
            with self.subTest(digest=digest), self.assertRaises(ValidationError):
                RecordRef("SRC-BAD-SHA", 1, "source", 1, digest)
        for changes in (
            {"media_type": None},
            {"byte_length": True},
            {"byte_length": 1.5},
            {"byte_length": -1},
        ):
            values = {"source_ref": source, "raw_sha256": "b" * 64, "media_type": "text/plain", "byte_length": 0}
            values.update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                RawSourceIdentity(**values)

        context_args = ("1" * 64, "2" * 64, {}, 0, None)
        self.assertEqual(0, ClassificationContext((raw,), *context_args).preparatory_parent_revision)
        for sources in ([raw], (object(),)):
            with self.subTest(sources=sources), self.assertRaises(ValidationError):
                ClassificationContext(sources, *context_args)
        with self.assertRaises(ValidationError):
            RawSourceIdentity(source, "g" * 64, "text/plain", 0)
        for parent in (-1, True):
            args = ("1" * 64, "2" * 64, {}, parent, None)
            with self.subTest(parent=parent), self.assertRaises(ValidationError):
                ClassificationContext((raw,), *args)

        valid_envelope = {
            "identity_version": 3, "serialization_profile": "spec-relay-jcs-v1",
            "product_value_domain": "spec-relay-safe-number-v3", "purpose": "record", "payload": {},
        }
        self.assertEqual(context_identity_sha256("record", {}), verify_context_identity_envelope(valid_envelope, "record"))
        for invalid in (
            {**valid_envelope, "extra": "field"},
            {key: value for key, value in valid_envelope.items() if key != "payload"},
            {**valid_envelope, "identity_version": 2},
            {**valid_envelope, "serialization_profile": "other"},
            {**valid_envelope, "product_value_domain": "other"},
            {**valid_envelope, "purpose": "edge"},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValidationError):
                verify_context_identity_envelope(invalid, "record")

        classification_context = ClassificationContext((raw,), *context_args)
        for graph, policy in (("bad", "d" * 64), ("c" * 64, "bad")):
            with self.subTest(graph=graph, policy=policy), self.assertRaises(ValidationError):
                classification_target_sha256_for(source, (), graph, policy, None, classification_context)
        for values in ({}, "", "not-a-reference", ("bad",)):
            with self.subTest(values=values), self.assertRaises(ValidationError):
                classification_target_sha256_for(source, values, "c" * 64, "d" * 64, None, classification_context)

    def test_public_jcs_number_bytes_preserve_zero_sign_and_exponent_edges(self):
        from ub_execute.context_bundle.identity import MAX_SAFE_INTEGER, canonical_json

        expected = (
            (0, b"0"), (-0.0, b"0"), (0.0, b"0"),
            (1e-7, b"1e-7"), (1e-6, b"0.000001"),
            (float(2**53 - 1), b"9007199254740991"), (1e21, b"1e+21"),
            (-1e21, b"-1e+21"),
        )
        for value, encoded in expected:
            with self.subTest(value=value):
                self.assertEqual(encoded, canonical_json(value))
        self.assertEqual(b'{"x":0}', canonical_json({"x": -0.0}))
        with self.assertRaises(ValidationError):
            canonical_json(1e20)
        with self.assertRaises(ValidationError):
            canonical_json(-1e20)
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "number-bytes.sqlite3")
            zero = store.put_artifact(canonical_json({"x": 0}), "application/json")
            self.assertEqual(7, store.artifact_reference(zero).byte_length)
        with self.assertRaises(ValidationError):
            canonical_json(MAX_SAFE_INTEGER + 1)

    def _trusted_source_approval(self, *, body_media_type=None):
        """Create a proof with the real host-verifier and durable-ledger path."""
        from ub_execute.context_bundle.authority import AuthorityTarget, AuthorityVerifier
        from ub_execute.context_bundle.contracts import CheckCatalog
        from ub_execute.context_bundle.identity import (
            CanonicalRecord, ClassificationContext, RawSourceIdentity,
            classification_target_sha256_for, graph_binding_sha256, target_snapshot_sha256,
        )
        from test_bundle_core_authority import AtomicAuthorityTransitionTests

        fixture = AtomicAuthorityTransitionTests("test_source_approval_requires_trusted_receipt_and_exact_raw_artifact")
        fixture.setUp()
        raw = b"approved source bytes"
        raw_sha = fixture.store.put_artifact(raw, "text/plain")
        artifact = fixture.store.artifact_reference(raw_sha)
        source = CanonicalRecord("SRC-PUBLIC", 1, "source", 1, {
            "raw_artifact_ref": {
                "digest": artifact.digest, "media_type": body_media_type or artifact.media_type,
                "byte_length": artifact.byte_length,
            },
            "authority": {"decision_status": "draft"}, "locator": "spec.md#public",
        })
        review = CanonicalRecord("REV-PUBLIC", 1, "review", 1, {"title": "Independent review"})
        catalog = CheckCatalog(())
        context = ClassificationContext(
            (RawSourceIdentity(source.reference(), raw_sha, artifact.media_type, artifact.byte_length),),
            target_snapshot_sha256({}), catalog.content_sha256, {}, 0, None,
        )
        graph_sha = graph_binding_sha256((source,), ())
        policy_sha = "c" * 64
        classification_sha = classification_target_sha256_for(
            source.reference(), (), graph_sha, policy_sha, None, context,
        )
        target = AuthorityTarget(
            action="source_approval", workflow_stream="workflow:source-approval-public",
            target_record_ref=source.reference(), source_record_refs=(),
            independent_intent_review_ref=review.reference(),
            classification_target_sha256=classification_sha, graph_binding_sha256=graph_sha,
            prior_manifest_sha256=None, report_set_sha256="d" * 64, policy_sha256=policy_sha,
            scope=("source:approve",), expected_parent_revision=0,
            expected_state_head_sha256=None, delegation_id="delegation-1", delegation_version=7,
            classification_context=context,
        )
        receipt = fixture._receipt(target, "public-source-receipt")
        payload = {
            "source_ref": source.reference().to_mapping(), "raw_source_sha256": raw_sha,
            "classification_target_sha256": classification_sha, "policy_sha256": policy_sha,
            "scope": "source:approve", "independent_review_ref": review.reference().to_mapping(),
        }
        fixture._commit(
            receipt, target, idempotency_key="public-source-approval",
            event_type="source_approved", payload=payload,
        )
        index = AuthorityVerifier(fixture.host, BundleStore(fixture.store.path)).load_verified_authority_index(
            policy_sha256=policy_sha,
        )
        return fixture, source, review, context, catalog, raw_sha, index, policy_sha

    def test_source_approval_queries_bind_each_public_field_and_current_policy(self):
        from ub_execute.context_bundle.authority import AuthorityVerifier
        from ub_execute.context_bundle.identity import RecordRef

        fixture, source, _review, _context, _catalog, raw_sha, index, policy_sha = self._trusted_source_approval()
        self.addCleanup(fixture.doCleanups)
        reference = source.reference()
        self.assertEqual(1, len(index.matching_source_approval(reference, raw_sha)))
        mismatches = (
            (RecordRef("SRC-OTHER", reference.revision, reference.kind, reference.schema_version, reference.content_sha256), raw_sha, "source:approve", index),
            (RecordRef(reference.id, reference.revision + 1, reference.kind, reference.schema_version, reference.content_sha256), raw_sha, "source:approve", index),
            (RecordRef(reference.id, reference.revision, reference.kind, reference.schema_version, "e" * 64), raw_sha, "source:approve", index),
            (reference, "f" * 64, "source:approve", index),
            (reference, raw_sha, "source:read", index),
        )
        wrong_policy = AuthorityVerifier(fixture.host, BundleStore(fixture.store.path)).load_verified_authority_index(
            policy_sha256="f" * 64,
        )
        mismatches += ((reference, raw_sha, "source:approve", wrong_policy),)
        self.assertEqual(policy_sha, index.policy_sha256)
        for mismatched_reference, mismatched_raw, scope, candidate_index in mismatches:
            with self.subTest(reference=mismatched_reference, raw=mismatched_raw, scope=scope):
                self.assertEqual((), candidate_index.matching_source_approval(mismatched_reference, mismatched_raw, scope))

    def test_classification_target_generation_requires_current_raw_artifact_bytes(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle

        fixture, source, _review, context, catalog, _raw_sha, index, _policy = self._trusted_source_approval()
        self.addCleanup(fixture.doCleanups)
        missing_store = BundleStore(Path(fixture._temporary.name) / "missing-artifacts.sqlite3")
        result = validate_graph_bundle(
            (source,), (), mode="canonical", authority_index=index,
            prior_manifest_sha256=None, target_inputs={}, check_catalog=catalog,
            classification_contexts={source.id: context}, artifact_store=missing_store,
        )
        self.assertFalse(result.valid)
        self.assertIn("source_authority_status", {finding.code for finding in result.findings})

    def test_source_approval_requires_current_target_and_exact_artifact_metadata(self):
        from dataclasses import replace as dc_replace
        from ub_execute.context_bundle.contracts import validate_graph_bundle

        fixture, source, _review, context, catalog, _raw_sha, index, _policy = self._trusted_source_approval()
        self.addCleanup(fixture.doCleanups)
        changed_context = dc_replace(context, proposed_changes={"change": "different target"})
        stale_target = validate_graph_bundle(
            (source,), (), mode="canonical", authority_index=index,
            prior_manifest_sha256=None, target_inputs={}, check_catalog=catalog,
            classification_contexts={source.id: changed_context}, artifact_store=fixture.store,
        )
        self.assertIn("source_authority_status", {finding.code for finding in stale_target.findings})

        mismatch_fixture, mismatch_source, _review, mismatch_context, mismatch_catalog, _sha, mismatch_index, _policy = (
            self._trusted_source_approval(body_media_type="application/octet-stream")
        )
        self.addCleanup(mismatch_fixture.doCleanups)
        metadata_mismatch = validate_graph_bundle(
            (mismatch_source,), (), mode="canonical", authority_index=mismatch_index,
            prior_manifest_sha256=None, target_inputs={}, check_catalog=mismatch_catalog,
            classification_contexts={mismatch_source.id: mismatch_context},
            artifact_store=mismatch_fixture.store,
        )
        self.assertIn("source_authority_status", {finding.code for finding in metadata_mismatch.findings})

    def test_classification_target_readiness_requires_loaded_authority(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, validate_graph_bundle
        from ub_execute.context_bundle.identity import (
            CanonicalRecord, ClassificationContext, RawSourceIdentity,
            graph_binding_sha256, target_snapshot_sha256,
        )

        raw = b"unapproved but present source bytes"
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "present-artifact.sqlite3")
            raw_sha = store.put_artifact(raw, "application/octet-stream")
            artifact = store.artifact_reference(raw_sha)
            source = CanonicalRecord("SRC-NO-AUTHORITY", 1, "source", 1, {
                "raw_artifact_ref": {
                    "digest": artifact.digest, "media_type": artifact.media_type,
                    "byte_length": artifact.byte_length,
                },
                "authority": {"decision_status": "approved"}, "locator": "spec.md#unapproved",
            })
            catalog = CheckCatalog(())
            context = ClassificationContext(
                (RawSourceIdentity(source.reference(), raw_sha, artifact.media_type, artifact.byte_length),),
                target_snapshot_sha256({}), catalog.content_sha256, {}, 0, None,
            )
            result = validate_graph_bundle(
                (source,), (), mode="canonical", target_inputs={}, check_catalog=catalog,
                classification_contexts={source.id: context}, artifact_store=store,
            )
            self.assertFalse(result.valid)
            self.assertIn("source_authority_status", {finding.code for finding in result.findings})

        from ub_execute.context_bundle.contracts import VerifiedAuthorityIndex

        fixture, source, _review, context, catalog, _sha, _valid_index, _policy = self._trusted_source_approval()
        self.addCleanup(fixture.doCleanups)
        unsealed_index = object.__new__(VerifiedAuthorityIndex)
        malformed = validate_graph_bundle(
            (source,), (), mode="canonical", authority_index=unsealed_index,
            prior_manifest_sha256=None, target_inputs={}, check_catalog=catalog,
            classification_contexts={source.id: context}, artifact_store=fixture.store,
        )
        authority_finding = next(
            finding for finding in malformed.findings if finding.code == "source_authority_status"
        )
        self.assertEqual("Source authority needs a current trusted approval proof.", authority_finding.message)

    def test_source_status_needs_exact_record_and_raw_artifact_mapping(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord, RawSourceIdentity, graph_binding_sha256, target_snapshot_sha256

        raw = b"not approved"
        digest = hashlib.sha256(raw).hexdigest()
        source = CanonicalRecord("SRC-STATUS", 1, "source", 1, {
            "raw_artifact_ref": {"digest": digest, "media_type": "text/plain", "byte_length": len(raw)},
            "authority": {"decision_status": "approved"}, "locator": "spec.md#status",
        })
        reference = source.reference()
        result = validate_graph_bundle((source,), (), mode="canonical", target_inputs={}, check_catalog=CheckCatalog(()))
        self.assertIn("source_authority_status", {finding.code for finding in result.findings})

        missing_reference = CanonicalRecord("SRC-STATUS-MISSING", 1, "source", 1, {
            "authority": {"decision_status": "approved"}, "locator": "spec.md#missing",
        })
        result = validate_graph_bundle((missing_reference,), (), mode="canonical", target_inputs={}, check_catalog=CheckCatalog(()))
        source_status = next(finding for finding in result.findings if finding.code == "source_authority_status")
        self.assertIn("trusted exact approval proof", source_status.message)
        self.assertEqual("SRC-STATUS", reference.id)

    def test_manifest_mapping_rejects_one_bad_owner_field_at_a_time(self):
        from ub_execute.context_bundle.contracts import ObligationManifest
        from ub_execute.context_bundle.identity import context_identity_sha256

        valid = validate_bundle(_records(), target_inputs={"platform": "web"}).obligations
        for owners in ({"": "TASK-1"}, {"REQ-1": " "}, {"REQ-1": 3}):
            with self.subTest(owners=owners), self.assertRaises(ValidationError):
                replace(valid, owners=owners)

        # Recompute the identity so the malformed owner reaches its own guard.
        owners = {"REQ-1": " "}
        body = {
            "policy_version": valid.policy_version,
            "required_ids": valid.required_ids,
            "applicable_scenario_ids": valid.applicable_scenario_ids,
            "owners": owners,
            "evidence_mappings": dict(valid.evidence_mappings),
            "applicability": dict(valid.applicability),
        }
        if valid.graph_binding_sha256 is not None:
            body["graph_binding_sha256"] = valid.graph_binding_sha256
        with self.assertRaises(ValidationError):
            ObligationManifest(
                valid.required_ids, valid.applicable_scenario_ids, owners,
                valid.evidence_mappings, valid.applicability, valid.policy_version,
                context_identity_sha256("obligation_manifest", body), valid.graph_binding_sha256,
            )
        blank_version_body = dict(body, owners=dict(valid.owners), policy_version=" ")
        with self.assertRaises(ValidationError):
            replace(valid, policy_version=" ", digest=context_identity_sha256("obligation_manifest", blank_version_body))

    def test_public_source_artifact_reader_checks_bytes_digest_and_length(self):
        import hashlib
        from ub_execute.context_bundle.contracts import ArtifactReference, SourceArtifact, read_source_artifact

        content = b"stored raw bytes"
        digest = hashlib.sha256(content).hexdigest()
        reference = ArtifactReference(digest, "application/octet-stream", len(content))
        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "raw-read.sqlite3")
            store.put_artifact(content, "application/octet-stream")
            valid = SourceArtifact(digest, "spec.md", len(content), (), reference)
            self.assertEqual(content, read_source_artifact(store, valid))
            false_length_ref = ArtifactReference(digest, "application/octet-stream", len(content) + 1)
            false_length = SourceArtifact(digest, "spec.md", len(content) + 1, (), false_length_ref)
            with self.assertRaises((ValidationError, DigestMismatchError)):
                read_source_artifact(store, false_length)

            class CorruptReadStore(BundleStore):
                def read_artifact_reference(self, reference):
                    return content[:-1] + (b"!" if content[-1:] != b"!" else b"?")

            with self.assertRaises((ValidationError, DigestMismatchError)):
                read_source_artifact(CorruptReadStore(store.path), valid)

    def test_source_artifact_reader_rejects_mismatched_subclass_before_store_read(self):
        from ub_execute.context_bundle.contracts import ArtifactReference, SourceArtifact, read_source_artifact

        raw = b"source bytes"
        other = b"target bytes"
        self.assertEqual(len(raw), len(other))

        class UncheckedSourceArtifact(SourceArtifact):
            def __post_init__(self):
                pass

        class ReadCountingStore(BundleStore):
            def __init__(self, path):
                super().__init__(path)
                self.read_count = 0
            def read_artifact_reference(self, reference):
                self.read_count += 1
                return super().read_artifact_reference(reference)

        with tempfile.TemporaryDirectory() as directory:
            store = ReadCountingStore(Path(directory) / "subclass-raw-read.sqlite3")
            raw_sha = store.put_artifact(raw, "application/octet-stream")
            other_sha = store.put_artifact(other, "application/octet-stream")
            malformed = UncheckedSourceArtifact(
                raw_sha, "spec.md", len(raw), (),
                ArtifactReference(other_sha, "application/octet-stream", len(raw)),
            )
            with self.assertRaises(ValidationError) as caught:
                read_source_artifact(store, malformed)
            self.assertEqual("Artifact reference does not match its declared provenance.", str(caught.exception))
            self.assertEqual(0, store.read_count)

    def test_capture_prepare_failure_cleans_only_a_released_incomplete_same_resource(self):
        from ub_execute.context_bundle.capture import (
            CaptureJournal, CapturePolicyIdentity, CaptureState, capture_logical_edit,
        )

        class Adapter:
            def __init__(self, resource_result=None):
                self.resource_result = resource_result
                self.released = []
            def __getattribute__(self, name):
                if name == "lease_resource_matches" and object.__getattribute__(self, "resource_result") is None:
                    raise AttributeError(name)
                return object.__getattribute__(self, name)
            def admitted_actor(self): return CorePublicMutationBoundaryTests._actor()
            def admit_packet(self, packet): return CapturePolicyIdentity("policy", "v1", "a" * 64)
            def snapshot(self): return b"before"
            def acquire_edit_lease(self, operation_id): return "lease-1"
            def edit_lease_valid(self, lease_id): return True
            def release_edit_lease(self, lease_id):
                self.released.append(lease_id)
                return True
            def lease_resource_matches(self, old, new): return self.resource_result is True

        class Store:
            def __init__(self):
                self.journal = None
                self.cleaned = []
            def capture_operation(self, key): return self.journal
            def put_artifact(self, content, media): return hashlib.sha256(content).hexdigest()
            def begin_capture(self, key, *args):
                self.journal = CaptureJournal(
                    key, "a" * 64, CaptureState.INCOMPLETE, "b" * 64, "c" * 64,
                    None, None, {}, CorePublicMutationBoundaryTests._actor(), "lease-1", None,
                )
                raise RuntimeError("injected begin failure")
            def finish_capture_failure_cleanup(self, key): self.cleaned.append(key)

        for resource_result, expected_cleanup in ((None, True), (True, True), (False, False)):
            with self.subTest(resource_result=resource_result):
                adapter, store = Adapter(resource_result), Store()
                with self.assertRaises(RuntimeError):
                    capture_logical_edit(
                        store, adapter, packet={"change": "one"},
                        edit=lambda: self.fail("preparation failure must block the callback"),
                        idempotency_key="prepare-" + str(resource_result), expected_parent_sha256=None,
                    )
                self.assertEqual(["lease-1"], adapter.released)
                self.assertEqual(expected_cleanup, bool(store.cleaned))

    def test_capture_requires_each_callable_host_lease_operation(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, capture_logical_edit

        class Adapter:
            def __init__(self, missing):
                self.missing = missing
                self.acquired = []
            def __getattribute__(self, name):
                if name == object.__getattribute__(self, "missing"):
                    raise AttributeError(name)
                return object.__getattribute__(self, name)
            def admitted_actor(self): return CorePublicMutationBoundaryTests._actor()
            def admit_packet(self, packet): return CapturePolicyIdentity("policy", "v1", "a" * 64)
            def snapshot(self): return b"before"
            def acquire_edit_lease(self, operation_id):
                self.acquired.append(operation_id)
                return "lease"
            def edit_lease_valid(self, lease_id): return True
            def release_edit_lease(self, lease_id): return True

        class Store:
            def __init__(self): self.journals = []
            def capture_operation(self, key): return None
            def put_artifact(self, content, media): return hashlib.sha256(content).hexdigest()
            def begin_capture(self, *args): self.journals.append(args)

        for missing in ("acquire_edit_lease", "edit_lease_valid", "release_edit_lease"):
            adapter, store = Adapter(missing), Store()
            with self.subTest(missing=missing), self.assertRaises(ValidationError):
                capture_logical_edit(
                    store, adapter, packet={"change": "one"}, edit=lambda: self.fail("must not run"),
                    idempotency_key="missing-" + missing, expected_parent_sha256=None,
                )
            self.assertEqual([], adapter.acquired)
            self.assertEqual([], store.journals)

    def test_reconcile_pending_release_accepts_adapter_without_optional_resource_matcher(self):
        from ub_execute.context_bundle.capture import CaptureJournal, CaptureState, reconcile_capture

        class Store:
            def __init__(self, journal): self.journal, self.finished = journal, []
            def capture_operation(self, key): return self.journal
            def capture_pending_recovery(self, key): return ("release_pending", "host-lease")
            def finish_capture_cleanup(self, key): self.finished.append(key)

        class AdapterWithoutMatcher:
            def __getattribute__(self, name):
                if name == "lease_resource_matches":
                    raise AttributeError(name)
                return object.__getattribute__(self, name)
            def admitted_actor(self): return CorePublicMutationBoundaryTests._actor()
            def edit_lease_valid(self, lease_id): return lease_id == "host-lease"
            def release_edit_lease(self, lease_id): return lease_id == "host-lease"

        journal = CaptureJournal(
            "no-matcher", "a" * 64, CaptureState.CLEANUP_PENDING, "b" * 64, "c" * 64,
            None, None, {}, self._actor(), "host-lease", "d" * 64,
        )
        store = Store(journal)
        result = reconcile_capture(store, AdapterWithoutMatcher(), idempotency_key="no-matcher")
        self.assertEqual("committed", result.status)
        self.assertEqual(["no-matcher"], store.finished)

    def test_reconcile_uses_recorded_digests_and_exact_pending_lease(self):
        from ub_execute.context_bundle.capture import (
            CaptureJournal, CaptureState, reconcile_capture,
        )

        class Store:
            def __init__(self, journal, pending):
                self.journal, self.pending = journal, pending
                self.finished = []
            def capture_operation(self, key): return self.journal
            def capture_pending_recovery(self, key): return self.pending
            def finish_capture_cleanup(self, key): self.finished.append(("cleanup", key))
            def finish_capture_reconciliation(self, key, *, expected_state):
                self.finished.append(("reconcile", key, expected_state))
            def read_artifact(self, digest): return b"before snapshot"
            def put_artifact(self, content, media): return hashlib.sha256(content).hexdigest()
            def recover_capture(self, *args, **kwargs): raise RuntimeError("transaction unavailable")

        class Adapter:
            def __init__(self, valid=True):
                self.valid = valid
                self.validated = []
                self.released = []
            def admitted_actor(self): return CorePublicMutationBoundaryTests._actor()
            def edit_lease_valid(self, lease_id):
                self.validated.append(lease_id)
                return self.valid
            def release_edit_lease(self, lease_id):
                self.released.append(lease_id)
                return lease_id in {"host-lease", "recovery-lease"}
            def lease_resource_matches(self, old, new): return old == "host-lease" and new in {"host-lease", "recovery-lease"}
            def acquire_edit_lease(self, operation_id): return "recovery-lease"
            def snapshot(self): return b"after snapshot"
            def patch_bytes(self, before, after): return None

        committed = CaptureJournal(
            "saved", "a" * 64, CaptureState.COMMITTED, "b" * 64, "c" * 64,
            None, None, {}, self._actor(), "host-lease", "d" * 64,
        )
        saved = reconcile_capture(Store(committed, None), Adapter(), idempotency_key="saved")
        self.assertEqual("already_recorded", saved.status)
        self.assertEqual("b" * 64, saved.observed_artifact_sha256)

        pending_journal = replace(committed, state=CaptureState.CLEANUP_PENDING, after_artifact_sha256="e" * 64)
        pending_store = Store(pending_journal, ("release_pending", "host-lease"))
        pending_adapter = Adapter()
        finished = reconcile_capture(pending_store, pending_adapter, idempotency_key="saved")
        self.assertEqual("committed", finished.status)
        self.assertEqual(["host-lease"], pending_adapter.validated)
        self.assertEqual(["host-lease"], pending_adapter.released)
        self.assertEqual([("cleanup", "saved")], pending_store.finished)

        invalid_adapter = Adapter(valid=False)
        invalid_store = Store(pending_journal, ("release_pending", "host-lease"))
        invalid_result = reconcile_capture(invalid_store, invalid_adapter, idempotency_key="saved")
        self.assertEqual("recovery_required", invalid_result.status)
        self.assertEqual(["host-lease"], invalid_adapter.validated)
        self.assertEqual(["recovery-lease"], invalid_adapter.released)
        self.assertEqual([], invalid_store.finished)

    def test_recovery_required_outcome_uses_before_digest_when_after_is_missing(self):
        from ub_execute.context_bundle.capture import (
            CaptureJournal, CaptureState, reconcile_capture,
        )

        class Store:
            def __init__(self, journal): self.journal = journal
            def capture_operation(self, key): return self.journal
            def capture_pending_recovery(self, key): return None
            def read_artifact(self, digest): return b"before snapshot"
            def put_artifact(self, data, media): return hashlib.sha256(data).hexdigest()
            def recover_capture(self, *args, **kwargs): raise RuntimeError("injected transaction failure")

        class Adapter:
            def admitted_actor(self): return CorePublicMutationBoundaryTests._actor()
            def acquire_edit_lease(self, operation_id): return "recovery-lease"
            def release_edit_lease(self, lease_id): return True
            def lease_resource_matches(self, old, new): return old == "host-lease" and new == "recovery-lease"
            def snapshot(self): return b"after snapshot"
            def patch_bytes(self, before, after): return None

        journal = CaptureJournal(
            "recover", "a" * 64, CaptureState.UNKNOWN_AFTER_RESTART, "b" * 64,
            "c" * 64, None, None, {}, self._actor(), "host-lease", None,
        )
        result = reconcile_capture(Store(journal), Adapter(), idempotency_key="recover")
        self.assertEqual("recovery_required", result.status)
        self.assertEqual("b" * 64, result.observed_artifact_sha256)

"""Private unittest additions for the frozen P0 contracts/compatibility source.

Paste this class into tests/test_bundle_core.py after its existing imports and
fixture helpers. It uses only public contract APIs and owned temporary stores.
"""

import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from ub_execute.context_bundle.errors import ValidationError
from ub_execute.context_bundle.storage import BundleStore


class ContractsCompatibilitySurvivorDraftTests(unittest.TestCase):
    def _check_definition(self, **changes):
        from ub_execute.context_bundle.contracts import CheckDefinition

        values = {
            "id": "CHECK-1", "revision": 1, "check_type": "unit",
            "owner": "TASK-1", "requirement_ids": ("REQ-1",),
            "criterion_ids": ("AC-1",), "profile": "context_acceptance_v1",
            "applicability": {"equals": {"platform": "web"}},
        }
        values.update(changes)
        return CheckDefinition.create(**values)

    def test_c1_manifest_proof_and_authority_index_public_boundaries(self):
        from ub_execute.context_bundle.contracts import (
            ClassificationProof, VerifiedAuthorityIndex,
        )

        manifest = validate_bundle(_records(), target_inputs={"platform": "web"}).obligations
        invalid = (
            {"policy_version": " "},
            {"digest": "0" * 63},
            {"owners": {" ": "TASK-1"}},
            {"applicability": {"SC-1": 1}},
        )
        for fields in invalid:
            with self.subTest(fields=fields), self.assertRaises(ValidationError):
                replace(manifest, **fields)
        proof_fields = (
            ("AC-1", True, "a" * 64, "b" * 64, "c" * 64, "receipt", "stream", "d" * 64),
            ("AC-1", 1, "A" * 64, "b" * 64, "c" * 64, "receipt", "stream", "d" * 64),
            ("AC-1", 1, "a" * 64, "b" * 64, "c" * 64, " ", "stream", "d" * 64),
        )
        for fields in proof_fields:
            with self.subTest(fields=fields), self.assertRaises(ValidationError):
                ClassificationProof(*fields)
        with self.assertRaises(ValidationError):
            VerifiedAuthorityIndex()

        records = _records()
        records[1]["obligation"] = "informative"
        records[1]["authority"] = {
            "decision_status": "approved", "independent_intent_review": True,
        }
        for untrusted_index in (None, object()):
            result = validate_bundle(
                records, target_inputs={"platform": "web"},
                authority_index=untrusted_index,
            )
            self.assertIn("REQ-1", result.obligations.required_ids)

    def test_c2_public_canonical_edge_sequence_boundaries(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        task = CanonicalRecord("TASK-1", 1, "task", 1, {"depends_on": []})
        valid = validate_graph_bundle((task,), (), mode="canonical")
        self.assertFalse(any(f.code == "edge_shape" for f in valid.findings))
        for edges in ("bad", b"bad"):
            with self.subTest(edges=edges), self.assertRaises(ValidationError):
                validate_graph_bundle((task,), edges, mode="canonical")

    def test_c3_informative_proof_and_record_digest_each_bind_exact_content(self):
        records = _records()
        records[1]["obligation"] = "informative"
        records[1]["authority"] = {
            "decision_status": "approved", "independent_intent_review": True,
        }
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("REQ-1", result.obligations.required_ids)
        self.assertIn("informative_authority", {f.code for f in result.findings})

        records = _records()
        records[0]["content_digest"] = "1" * 64
        records[0]["locator"] = "spec.md#changed"
        records[1]["source_refs"] = [{
            "id": "SRC-1", "revision": 1, "digest": "1" * 64,
        }]
        result = validate_bundle(records, target_inputs={"platform": "web"})
        self.assertIn("record_digest_mismatch", {f.code for f in result.findings})

    def test_c4_scenario_applicability_and_check_coverage_boundaries(self):
        for platform, expected, expected_finding in (
            ("web", True, None),
            ("ios", False, "inapplicable_scenario_coverage"),
        ):
            records = _records()
            result = validate_bundle(records, target_inputs={"platform": platform})
            self.assertEqual(expected, "SC-1" in result.obligations.applicable_scenario_ids)
            codes = {f.code for f in result.findings}
            if expected_finding:
                self.assertIn(expected_finding, codes)
            else:
                self.assertNotIn("inapplicable_scenario_coverage", codes)

        journey_records = _records()
        journey_records.append({
            "id": "UJ-1", "kind": "user_journey", "revision": 1,
            "scenario_ids": ["SC-1"],
        })
        planning = validate_bundle(journey_records, target_inputs={"platform": "web"})
        self.assertFalse(planning.valid, planning.findings)
        self.assertEqual((), planning.coverage_findings)
        self.assertEqual({"source_authority_unverified"}, {item.code for item in planning.authority_findings})
        self.assertEqual(("SC-1",), planning.obligations.evidence_mappings["UJ-1"])

        records = _records()
        records[3]["applicability"] = {"equals": {"platform": "ios"}}
        for coverage in (None, {"AC-1": ["CHECK-1"]}):
            result = validate_bundle(
                records, target_inputs={"platform": "web"},
                declared_coverage=coverage,
            )
            self.assertIn("inapplicable_scenario_coverage", {f.code for f in result.findings})
            self.assertNotIn("CHECK-1", result.obligations.evidence_mappings["AC-1"])

    def test_c5_public_identifier_and_coverage_sequence_boundaries(self):
        for coverage, expected in (
            ({"AC-1": []}, "coverage_shape"),
            ({"AC-1": [" "]}, "coverage_shape"),
            ({"MISSING": ["CHECK-1"]}, "coverage_unknown_criterion"),
            ({1: ["CHECK-1"]}, "coverage_unknown_criterion"),
        ):
            result = validate_bundle(
                _records(), target_inputs={"platform": "web"},
                declared_coverage=coverage,
            )
            self.assertIn(expected, {f.code for f in result.findings})
        manifest = validate_bundle(_records(), target_inputs={"platform": "web"}).obligations
        with self.assertRaises(ValidationError):
            replace(manifest, owners={"AC-1": "TASK-1", " ": "TASK-1"})

    def test_c6_parent_kind_link_reciprocity_and_requiredness_boundaries(self):
        cases = (
            ("wrong-kind", lambda r: r[1].update({"kind": "task"})),
            ("missing-parent-link", lambda r: r[1].update({"criterion_ids": []})),
        )
        for label, change in cases:
            records = _records()
            change(records)
            result = validate_bundle(records, target_inputs={"platform": "web"})
            with self.subTest(label=label):
                self.assertIn("AC-1", result.obligations.required_ids)

        for parent_obligation in ("required", "informative", "invalid"):
            records = _records()
            records[1]["obligation"] = parent_obligation
            records[2]["obligation"] = "informative"
            records[2]["authority"] = {
                "decision_status": "approved", "independent_intent_review": True,
            }
            result = validate_bundle(records, target_inputs={"platform": "web"})
            with self.subTest(parent_obligation=parent_obligation):
                self.assertIn("AC-1", result.obligations.required_ids)

    def test_c7_artifact_reference_accepts_zero_and_rejects_bad_length_types(self):
        from ub_execute.context_bundle.contracts import ArtifactReference

        empty = ArtifactReference(hashlib.sha256(b"").hexdigest(), "application/octet-stream", 0)
        self.assertEqual(0, empty.byte_length)
        for length in (True, 0.0, -1):
            with self.subTest(length=length), self.assertRaises(ValidationError):
                ArtifactReference("a" * 64, "application/octet-stream", length)
        for media_type, digest in ((" ", "a" * 64), ("application/octet-stream", "A" * 64)):
            with self.subTest(media_type=media_type, digest=digest), self.assertRaises(ValidationError):
                ArtifactReference(digest, media_type, 0)

    def test_c8_raw_and_derivative_artifacts_keep_distinct_provenance(self):
        from ub_execute.context_bundle.contracts import (
            SourceArtifact, normalized_source_derivative,
            read_normalized_derivative, read_source_artifact,
        )

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "source.sqlite3")
            raw = b"line one\r\nline two\r\n"
            source = SourceArtifact.from_bytes(raw, locator="spec.md", artifact_store=store)
            derivative_bytes = b"line one\nline two\n"
            derivative = normalized_source_derivative(
                source, derivative_bytes, transform_id="line-ending-normalizer",
                transform_version="1", artifact_store=store,
            )
            self.assertEqual(hashlib.sha256(raw).hexdigest(), source.raw_sha256)
            self.assertEqual(source.raw_sha256, derivative.parent_raw_sha256)
            self.assertEqual(hashlib.sha256(derivative_bytes).hexdigest(), derivative.derivative_sha256)
            self.assertEqual(raw, read_source_artifact(store, source))
            self.assertEqual(derivative_bytes, read_normalized_derivative(store, derivative))
            for locator in ("", " "):
                with self.subTest(locator=locator), self.assertRaises(ValidationError):
                    SourceArtifact.from_bytes(b"x", locator=locator, artifact_store=store)
            for transform_id, version in ((" ", "1"), ("normalize", "")):
                with self.subTest(transform_id=transform_id, version=version), self.assertRaises(ValidationError):
                    normalized_source_derivative(
                        source, b"x", transform_id=transform_id,
                        transform_version=version, artifact_store=store,
                    )
            with self.assertRaises(ValidationError):
                read_source_artifact(object(), source)

    def test_c9_source_spans_accept_exact_byte_boundaries(self):
        from ub_execute.context_bundle.contracts import SourceArtifact

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "spans.sqlite3")
            for span in ((0, 0), (3, 3), (0, 3)):
                source = SourceArtifact.from_bytes(
                    b"abc", locator="spec.md", artifact_store=store, spans=(span,),
                )
                self.assertEqual((span,), source.spans)
            for span in ((-1, 0), (2, 1), (0, 4), (True, 2), ("0", 1), (0,)):
                with self.subTest(span=span), self.assertRaises(ValidationError):
                    SourceArtifact.from_bytes(
                        b"abc", locator="spec.md", artifact_store=store, spans=(span,),
                    )

    def test_c10_check_contract_types_revisions_and_pinned_refs(self):
        from ub_execute.context_bundle.contracts import (
            CheckCatalog, CheckDefinition, CheckRef, ObservedCheck, PlannedCoverage,
        )

        definition = self._check_definition()
        catalog = CheckCatalog((definition,))
        self.assertEqual(definition.reference(), catalog.definitions[0].reference())
        with self.assertRaises(ValidationError):
            CheckCatalog((definition, definition))
        with self.assertRaises(ValidationError):
            CheckCatalog(("CHECK-1",))
        for revision in (True, 0):
            with self.subTest(revision=revision), self.assertRaises(ValidationError):
                self._check_definition(revision=revision)
        with self.assertRaises(ValidationError):
            CheckRef("CHECK-1", True, definition.content_sha256)
        with self.assertRaises(ValidationError):
            ObservedCheck("CHECK-1", True, definition.content_sha256, "passed", "e" * 64)
        with self.assertRaises(ValidationError):
            PlannedCoverage("AC-1", ("CHECK-1",))

    def test_c11_planning_uses_valid_pins_and_execution_requires_observations(self):
        from ub_execute.context_bundle.contracts import (
            CheckCatalog, ObservedCheck, PlannedCoverage,
        )

        records = _records()
        records[2]["scenario_ids"] = []
        definition = self._check_definition()
        catalog = CheckCatalog((definition,))
        plan = (PlannedCoverage("AC-1", (definition.reference(),)),)
        planned = validate_bundle(
            records, target_inputs={"platform": "web"}, check_catalog=catalog,
            planned_coverage=plan, stage="planning",
        )
        self.assertFalse(planned.valid, planned.findings)
        self.assertEqual((), planned.coverage_findings)
        self.assertEqual({"source_authority_unverified"}, {item.code for item in planned.authority_findings})
        execution_blocked = validate_bundle(
            records, target_inputs={"platform": "web"}, check_catalog=catalog,
            planned_coverage=plan, stage="execution",
        )
        self.assertIn("unobserved_check", {f.code for f in execution_blocked.findings})
        self.assertEqual(planned.obligations.digest, execution_blocked.obligations.digest)
        observed = (ObservedCheck(
            definition.id, definition.revision, definition.content_sha256,
            "passed", "e" * 64,
        ),)
        execution = validate_bundle(
            records, target_inputs={"platform": "web"}, check_catalog=catalog,
            planned_coverage=plan, observed_evidence=observed, stage="execution",
        )
        self.assertFalse(execution.valid)
        self.assertIn("untrusted_check_observation", {finding.code for finding in execution.findings})
        self.assertEqual(planned.obligations.digest, execution.obligations.digest)

    def test_c12_current_observation_must_match_exact_pinned_definition(self):
        from ub_execute.context_bundle.contracts import (
            CheckCatalog, ObservedCheck, PlannedCoverage,
        )

        records = _records()
        records[2]["scenario_ids"] = []
        definition = self._check_definition()
        catalog = CheckCatalog((definition,))
        plan = (PlannedCoverage("AC-1", (definition.reference(),)),)
        valid = ObservedCheck(
            definition.id, definition.revision, definition.content_sha256,
            "passed", "e" * 64,
        )
        stale = ObservedCheck(
            definition.id, definition.revision + 1, definition.content_sha256,
            "passed", "e" * 64,
        )
        failed = replace(valid, outcome="failed")
        for observation, expected in ((stale, "unobserved_check"), (failed, "invalid_check_evidence")):
            result = validate_bundle(
                records, target_inputs={"platform": "web"}, check_catalog=catalog,
                planned_coverage=plan, observed_evidence=(observation,), stage="execution",
            )
            with self.subTest(observation=observation):
                self.assertIn(expected, {f.code for f in result.findings})
        conflict = replace(valid, outcome="failed", evidence_sha256="f" * 64)
        result = validate_bundle(
            records, target_inputs={"platform": "web"}, check_catalog=catalog,
            planned_coverage=plan, observed_evidence=(valid, conflict), stage="execution",
        )
        self.assertIn("conflicting_check_evidence", {f.code for f in result.findings})

    def test_c13_check_owner_links_and_predicate_boundaries(self):
        from ub_execute.context_bundle.contracts import CheckCatalog, PlannedCoverage

        for target, expected in (("web", True), ("ios", False), (None, None)):
            records = _records()
            definition = self._check_definition()
            result = validate_bundle(
                records, target_inputs={} if target is None else {"platform": target},
                check_catalog=CheckCatalog((definition,)),
                planned_coverage=(PlannedCoverage("AC-1", (definition.reference(),)),),
            )
            finding = "inapplicable_check" in {f.code for f in result.findings}
            if expected is False:
                self.assertTrue(finding)
            else:
                self.assertFalse(finding)

        wrong_owner = self._check_definition(owner="TASK-OTHER")
        result = validate_bundle(
            _records(), target_inputs={"platform": "web"},
            check_catalog=CheckCatalog((wrong_owner,)),
            planned_coverage=(PlannedCoverage("AC-1", (wrong_owner.reference(),)),),
        )
        self.assertIn("check_ownership", {f.code for f in result.findings})

    def test_k1_legacy_barrier_requires_exact_minimal_table_and_view_sets(self):
        import sqlite3
        from contextlib import closing
        from ub_execute.context_bundle.compatibility import (
            install_legacy_barrier, verify_legacy_barrier,
        )

        expected_tables = ("context_records", "context_events", "context_tool_spans")
        expected_views = ("objects", "events", "tool_spans")
        for object_type, name in (
            [("table", item) for item in expected_tables]
            + [("view", item) for item in expected_views]
        ):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "profile.sqlite3"
                BundleStore(path)
                install_legacy_barrier(path)
                with closing(sqlite3.connect(path)) as db:
                    db.execute(f'DROP {object_type.upper()} "{name}"')
                    db.commit()
                if name == "objects":
                    with self.assertRaises(ValidationError):
                        verify_legacy_barrier(path)
                else:
                    result = verify_legacy_barrier(path)
                    self.assertFalse(result.profile_tables_separate, (object_type, name))

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.sqlite3"
            BundleStore(path)
            install_legacy_barrier(path)
            result = verify_legacy_barrier(path)
            self.assertEqual("views may not be indexed", result.error)
            self.assertTrue(result.profile_tables_separate)


class LegacyBarrierPreflightTests(unittest.TestCase):
    def test_barrier_rejects_conflicting_legacy_objects_without_modifying_database(self):
        import sqlite3
        from contextlib import closing
        from ub_execute.context_bundle.compatibility import install_legacy_barrier

        for object_type in ("table", "view"):
            with self.subTest(object_type=object_type), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "legacy-conflict.sqlite3"
                with closing(sqlite3.connect(path)) as db:
                    if object_type == "table":
                        db.execute("CREATE TABLE objects(kind TEXT, id TEXT, marker TEXT)")
                        db.execute("INSERT INTO objects VALUES('legacy', 'kept', 'sentinel')")
                    else:
                        db.execute("CREATE VIEW objects AS SELECT 'foreign' AS kind, 'kept' AS id")
                    db.commit()
                    original = db.execute(
                        "SELECT type,sql FROM sqlite_master WHERE name='objects'"
                    ).fetchone()

                with self.assertRaisesRegex(ValidationError, "reserved legacy"):
                    install_legacy_barrier(path)

                with closing(sqlite3.connect(path)) as db:
                    self.assertEqual(original, db.execute(
                        "SELECT type,sql FROM sqlite_master WHERE name='objects'"
                    ).fetchone())
                    if object_type == "table":
                        self.assertEqual(("legacy", "kept", "sentinel"), db.execute(
                            "SELECT kind,id,marker FROM objects"
                        ).fetchone())
                    created_profile_tables = db.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'context_%'"
                    ).fetchall()
                    self.assertEqual([], created_profile_tables)

    def test_barrier_rejects_foreign_profile_table_and_index_without_changes(self):
        import sqlite3
        from contextlib import closing
        from ub_execute.context_bundle.compatibility import install_legacy_barrier

        cases = ("profile_table", "legacy_index")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "foreign-reserved.sqlite3"
                with closing(sqlite3.connect(path)) as db:
                    if case == "profile_table":
                        db.execute("CREATE TABLE context_records(record_id TEXT, foreign_value TEXT)")
                        db.execute("INSERT INTO context_records VALUES('kept', 'sentinel')")
                    else:
                        db.execute("CREATE TABLE unrelated(marker TEXT)")
                        db.execute("INSERT INTO unrelated VALUES('sentinel')")
                        db.execute("CREATE INDEX objects_run ON unrelated(marker)")
                    db.commit()
                    before = tuple(db.execute(
                        "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"
                    ))

                with self.assertRaises(ValidationError):
                    install_legacy_barrier(path)

                with closing(sqlite3.connect(path)) as db:
                    after = tuple(db.execute(
                        "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"
                    ))
                    self.assertEqual(before, after)
                    if case == "profile_table":
                        self.assertEqual(("kept", "sentinel"), db.execute(
                            "SELECT record_id,foreign_value FROM context_records"
                        ).fetchone())
                    else:
                        self.assertEqual(("sentinel",), db.execute(
                            "SELECT marker FROM unrelated"
                        ).fetchone())


class StrictProfileFoundationTests(unittest.TestCase):
    def _concept(self, record_id, applicability=None, source_refs=(), links=()):
        from ub_execute.context_bundle.identity import CanonicalRecord

        body = {
            "meaning": "A stable concept.",
            "examples": ["example"],
            "distinctions": [],
        }
        if applicability is not None:
            body["applicability"] = applicability
        if source_refs:
            body["source_refs"] = list(source_refs)
        if links:
            body["links"] = list(links)
        return CanonicalRecord(record_id, 1, "domain_concept", 1, body)

    def _task(self, record_id, dependencies=()):
        from ub_execute.context_bundle.identity import CanonicalRecord

        return CanonicalRecord(record_id, 1, "task", 1, {
            "accountable_owner": "owner-a", "criterion_ids": ["AC-1"],
            "context_refs": [], "scope": {"files": ["src/example.py"]},
            "depends_on": list(dependencies), "checks": [],
            "tdd_contract": {"red": "fail", "green": "pass"},
        })

    def _criterion(self):
        from ub_execute.context_bundle.identity import CanonicalRecord

        return CanonicalRecord("AC-1", 1, "acceptance_criterion", 1, {
            "preconditions": [], "action": {"verb": "run"},
            "expected_observations": ["result"], "negative_conditions": [],
            "evidence_needs": [], "requirement_ids": ["REQ-1"], "scenario_ids": [],
        })

    def test_foundation_rejects_draft_mode_and_preserves_generic_entry_point(self):
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import CanonicalRecord
        from ub_execute.context_bundle.contracts import validate_bundle as validate_canonical_bundle
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1

        record = self._concept("CONCEPT-1")
        with self.assertRaisesRegex(ValidationError, "canonical records only"):
            validate_profile_foundation_v1(
                [record], (), target_inputs={}, mode="draft",
            )
        old = validate_canonical_bundle([record], mode="canonical", edges=[], target_inputs={})
        self.assertTrue(old.valid)

        from ub_execute.context_bundle.contracts import (
            ProfileFoundationValidationV1, resolve_obligation_manifest_v2, validate_profile_foundation_v1,
        )
        unsealed = object.__new__(ProfileFoundationValidationV1)
        object.__setattr__(unsealed, "_seal", None)
        with self.assertRaisesRegex(ValidationError, "canonical validation"):
            resolve_obligation_manifest_v2(unsealed, object())
        stale_version = validate_profile_foundation_v1([record], (), target_inputs={}, mode="canonical")
        object.__setattr__(stale_version, "schema_version", "profile-foundation-v2")
        with self.assertRaisesRegex(ValidationError, "version is unsupported"):
            resolve_obligation_manifest_v2(stale_version, object())

    def test_direct_applicability_v2_uses_jcs_scalars_and_blocks_unknown(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1

        records = (
            self._concept("TRUE", {"equals": {"flag": True}}),
            self._concept("FALSE", {"equals": {"flag": False}}),
            self._concept("UNKNOWN", {"equals": {"missing": "x"}}),
            self._concept("UNCONDITIONAL", {}),
        )
        foundation = validate_profile_foundation_v1(
            records, (), target_inputs={"flag": 1}, mode="canonical",
        )
        result = foundation.direct_applicability_v2
        self.assertIs(result.results["TRUE"].value, False)
        self.assertIs(result.results["FALSE"].value, False)
        self.assertIsNone(result.results["UNKNOWN"].value)
        self.assertIs(result.results["UNCONDITIONAL"].value, True)
        self.assertIn("UNKNOWN", result.blocking_record_ids)

    def test_direct_applicability_v2_blocks_unsupported_empty_and_missing_inputs(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1

        records = (
            self._concept("UNSUPPORTED", {
                "equals": {"platform": "web"}, "not_equals": {"environment": "prod"},
            }),
            self._concept("EMPTY", {"equals": {}}),
            self._concept("MISSING", {"equals": {"platform": "web"}}),
        )
        result = validate_profile_foundation_v1(
            records, (), target_inputs={"environment": "test"}, mode="canonical",
        ).direct_applicability_v2
        self.assertEqual({"UNSUPPORTED", "EMPTY", "MISSING"}, set(result.blocking_record_ids))
        self.assertEqual({"predicate_operator_unsupported"}, set(result.results["UNSUPPORTED"].finding_codes))
        self.assertEqual({"predicate_equals_empty"}, set(result.results["EMPTY"].finding_codes))
        self.assertEqual({"target_input_missing"}, set(result.results["MISSING"].finding_codes))

        additional = (
            self._concept("NOT-OBJECT", ["equals"]),
            self._concept("BAD-EQUALS", {"equals": "web"}),
            self._concept("BAD-KEY", {"equals": {" ": "web"}}),
            self._concept("BAD-WANTED", {"equals": {"platform": []}}),
            self._concept("BAD-TARGET", {"equals": {"platform": "web"}}),
        )
        more = validate_profile_foundation_v1(
            additional, (), target_inputs={"platform": ["web"]}, mode="canonical",
        ).direct_applicability_v2
        expected_codes = {
            "NOT-OBJECT": "predicate_not_object",
            "BAD-EQUALS": "predicate_equals_missing",
            "BAD-KEY": "predicate_key_malformed",
            "BAD-WANTED": "predicate_value_malformed",
            "BAD-TARGET": "target_input_malformed",
        }
        for record_id, code in expected_codes.items():
            with self.subTest(record_id=record_id):
                self.assertEqual((code,), more.results[record_id].finding_codes)

    def test_profile_foundation_identity_binds_all_coverage_claim_inputs(self):
        from ub_execute.context_bundle.contracts import (
            CheckCatalog, CheckDefinition, CheckRef, ObservedCheck, PlannedCoverage,
            validate_profile_foundation_v1,
        )

        record = self._concept("COVERAGE-IDENTITY")
        check = CheckDefinition.create(
            id="CHECK-1", revision=1, check_type="unit", owner="owner-a",
            requirement_ids=(), criterion_ids=(), profile="context_profile_v1", applicability={},
        )
        catalog = CheckCatalog((check,))
        planned = PlannedCoverage("CRITERION-1", (CheckRef(check.id, check.revision, check.content_sha256),))
        observed = ObservedCheck("CHECK-1", 1, check.content_sha256, "passed", "c" * 64)
        empty = validate_profile_foundation_v1((record,), (), mode="canonical", target_inputs={})
        claimed = validate_profile_foundation_v1(
            (record,), (), mode="canonical", target_inputs={}, check_catalog=catalog,
            planned_coverage=(planned,), observed_evidence=(observed,),
            declared_coverage={"CRITERION-1": ["CHECK-1"]},
        )
        self.assertNotEqual(empty.coverage_inputs_sha256, claimed.coverage_inputs_sha256)
        self.assertNotEqual(empty.foundation_sha256, claimed.foundation_sha256)

    def test_direct_applicability_v2_records_exact_source_provenance(self):
        from ub_execute.context_bundle.contracts import ArtifactReference, validate_profile_foundation_v1
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge, sha256_bytes
        from ub_execute.context_bundle.storage import BundleStore

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "profile.sqlite3")
            raw = b"source bytes"
            artifact_sha = store.put_artifact(raw, "text/plain")
            source = CanonicalRecord("SRC-1", 2, "source", 1, {
                "authority": {
                    "source_type": "document", "decision_status": "approved",
                    "approval_refs": [], "applicability": None,
                },
                "locator": "docs/source.md",
                "raw_artifact_ref": {
                    "digest": artifact_sha, "media_type": "text/plain", "byte_length": len(raw),
                },
                "inclusion_reason": "supports the concept",
            })
            concept = self._concept("CONCEPT-SOURCE", None, ("SRC-1",))
            edge = GraphEdge(
                "domain_concept.source_refs.v1", concept.reference(), source.reference(), {},
            )
            foundation = validate_profile_foundation_v1(
                (source, concept), (edge,), target_inputs={}, mode="canonical", artifact_store=store,
            )
            provenance = foundation.direct_applicability_v2.results["CONCEPT-SOURCE"].source_provenance
            self.assertEqual((source.reference(),), tuple(item.record_ref for item in provenance))
            self.assertEqual(artifact_sha, provenance[0].raw_artifact_reference.digest)
            self.assertEqual(sha256_bytes(raw), artifact_sha)

    def test_strict_graph_accepts_external_semantic_edge_without_changing_legacy_findings(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.identity import GraphEdge

        requirement = __import__("ub_execute.context_bundle.identity", fromlist=["CanonicalRecord"]).CanonicalRecord(
            "REQ-1", 1, "requirement", 1,
            {"observable_outcome": "result", "criterion_ids": ["AC-1"]},
        )
        criterion = self._criterion()
        task = self._task("TASK-1")
        legacy = (
            GraphEdge("requirement.criterion_ids.v1", requirement.reference(), criterion.reference(), {}),
            GraphEdge("criterion.requirement_ids.v1", criterion.reference(), requirement.reference(), {}),
            GraphEdge("task.criterion_ids.v1", task.reference(), criterion.reference(), {}),
        )
        semantic = GraphEdge(
            "spec-relay-link.implements.v1", task.reference(), requirement.reference(), {},
        )
        foundation = validate_profile_foundation_v1(
            (requirement, criterion, task), legacy, semantic_edges=(semantic,),
            target_inputs={}, mode="canonical",
        )
        self.assertNotIn("extra_edge", {item.code for item in foundation.generic_validation.findings})
        self.assertIn(semantic, foundation.strict_links.edges)

    def test_strict_graph_rejects_wrong_relation_properties_and_stale_refs(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import GraphEdge

        requirement = __import__("ub_execute.context_bundle.identity", fromlist=["CanonicalRecord"]).CanonicalRecord(
            "REQ-1", 1, "requirement", 1,
            {"observable_outcome": "result", "criterion_ids": ["AC-1"]},
        )
        criterion = self._criterion()
        task = self._task("TASK-1")
        scenario = __import__("ub_execute.context_bundle.identity", fromlist=["CanonicalRecord"]).CanonicalRecord(
            "SC-1", 1, "scenario", 1,
            {"steps": ["run"], "assertions": ["result"], "criterion_ids": ["AC-1"]},
        )
        legacy = (
            GraphEdge("requirement.criterion_ids.v1", requirement.reference(), criterion.reference(), {}),
            GraphEdge("criterion.requirement_ids.v1", criterion.reference(), requirement.reference(), {}),
            GraphEdge("task.criterion_ids.v1", task.reference(), criterion.reference(), {}),
        )
        invalid_edges = (
            GraphEdge("unknown.v1", task.reference(), requirement.reference(), {}),
            GraphEdge("spec-relay-link.implements.v1", requirement.reference(), task.reference(), {}),
            GraphEdge("spec-relay-link.implements.v1", task.reference(), requirement.reference(), {"reason": "x"}),
            GraphEdge("spec-relay-link.implements.v1", task.reference(), replace(requirement.reference(), revision=2), {}),
            GraphEdge("spec-relay-link.implements.v1", task.reference(), scenario.reference(), {}),
        )
        expected_codes = (
            "unknown_relation", "wrong_endpoint_kind", "unsupported_properties",
            "stale_reference", "wrong_endpoint_kind",
        )
        for index, edge in enumerate(invalid_edges):
            with self.subTest(relation=edge.relation_schema_id, source=edge.source.kind, target=edge.target.kind):
                foundation = validate_profile_foundation_v1(
                    (requirement, criterion, task, scenario), legacy, semantic_edges=(edge,),
                    target_inputs={}, mode="canonical",
                )
                codes = {item.code for item in foundation.strict_links.findings}
                self.assertEqual({expected_codes[index]}, codes)
                if index == len(invalid_edges) - 1:
                    with self.assertRaisesRegex(ValidationError, "findings must be unique"):
                        replace(
                            foundation.strict_links,
                            findings=(foundation.strict_links.findings[0], foundation.strict_links.findings[0]),
                        )

    def test_dependency_cycle_across_legacy_and_semantic_edges_blocks_foundation(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.identity import GraphEdge

        requirement = __import__("ub_execute.context_bundle.identity", fromlist=["CanonicalRecord"]).CanonicalRecord(
            "REQ-1", 1, "requirement", 1,
            {"observable_outcome": "result", "criterion_ids": ["AC-1"]},
        )
        criterion = self._criterion()
        first = self._task("TASK-1", ("TASK-2",))
        second = self._task("TASK-2")
        legacy = (
            GraphEdge("requirement.criterion_ids.v1", requirement.reference(), criterion.reference(), {}),
            GraphEdge("criterion.requirement_ids.v1", criterion.reference(), requirement.reference(), {}),
            GraphEdge("task.criterion_ids.v1", first.reference(), criterion.reference(), {}),
            GraphEdge("task.criterion_ids.v1", second.reference(), criterion.reference(), {}),
            GraphEdge("task.depends_on.v1", first.reference(), second.reference(), {}),
        )
        semantic = GraphEdge("task.depends_on.v1", second.reference(), first.reference(), {})
        foundation = validate_profile_foundation_v1(
            (requirement, criterion, first, second), legacy,
            semantic_edges=(semantic,), target_inputs={}, mode="canonical",
        )
        self.assertIn("task_cycle", {item.code for item in foundation.strict_links.findings})

    def test_context_cycle_and_reordered_inputs_keep_exact_graph_identity(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge

        first = CanonicalRecord("COMP-A", 1, "component", 1, {
            "responsibility": "first", "inputs": [], "outputs": [],
            "ownership": "team", "interfaces": [], "context_refs": ["COMP-B"],
        })
        second = CanonicalRecord("COMP-B", 1, "component", 1, {
            "responsibility": "second", "inputs": [], "outputs": [],
            "ownership": "team", "interfaces": [], "context_refs": ["COMP-A"],
        })
        edges = (
            GraphEdge("component.context_refs.v1", first.reference(), second.reference(), {}),
            GraphEdge("component.context_refs.v1", second.reference(), first.reference(), {}),
        )
        left = validate_profile_foundation_v1(
            (first, second), edges, target_inputs={}, mode="canonical",
        )
        right = validate_profile_foundation_v1(
            (second, first), tuple(reversed(edges)), target_inputs={}, mode="canonical",
        )
        self.assertFalse(left.blocked)
        self.assertFalse(left.freeze_ready)
        self.assertEqual(left.record_set_sha256, right.record_set_sha256)
        self.assertEqual(left.strict_graph_sha256, right.strict_graph_sha256)
        self.assertEqual(left.foundation_sha256, right.foundation_sha256)
        self.assertEqual(2, len(left.strict_links.edges))
        with self.assertRaisesRegex(ValidationError, "records must be unique and canonically ordered"):
            replace(left.strict_links, record_refs=tuple(reversed(left.strict_links.record_refs)))
        with self.assertRaisesRegex(ValidationError, "links must be canonically ordered"):
            replace(left.strict_links, edges=tuple(reversed(left.strict_links.edges)))
        with self.assertRaisesRegex(ValidationError, "cannot repeat an edge identity"):
            replace(left.strict_links, edges=left.strict_links.edges + (left.strict_links.edges[-1],))

    def test_body_and_external_link_deduplicate_across_forms_but_repeat_fails(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge

        target = CanonicalRecord("CONTRACT-TARGET", 1, "contract", 1, {
            "input_shape": {}, "output_shape": {}, "invariants": [], "errors": [],
            "limits": [], "compatibility_rules": [],
        })
        body_source = CanonicalRecord("COMP-SOURCE", 1, "component", 1, {
            "responsibility": "source", "inputs": [], "outputs": [],
            "ownership": "team", "interfaces": [],
            "links": [{
                "relation_schema_id": "spec-relay-link.uses_contract.v1",
                "target": target.reference().to_mapping(), "properties": {},
            }],
        })
        edge = GraphEdge(
            "spec-relay-link.uses_contract.v1", body_source.reference(), target.reference(), {},
        )
        deduplicated = validate_profile_foundation_v1(
            (body_source, target), (), semantic_edges=(edge,),
            target_inputs={}, mode="canonical",
        )
        self.assertFalse(deduplicated.strict_links.findings)
        self.assertEqual(1, len(deduplicated.strict_links.edges))
        duplicate = validate_profile_foundation_v1(
            (body_source, target), (), semantic_edges=(edge, edge),
            target_inputs={}, mode="canonical",
        )
        self.assertIn("duplicate_within_form", {
            item.code for item in duplicate.strict_links.findings
        })

    def test_policy_bound_manifest_checks_parent_result_inputs_and_rule_sha(self):
        from ub_execute.context_bundle.contracts import (
            ParentApplicabilityEntryV1, ParentApplicabilityV1,
            resolve_obligation_manifest_v2, validate_profile_foundation_v1,
        )
        from ub_execute.context_bundle.identity import CanonicalRecord, context_identity_sha256

        record = self._concept("CONCEPT-MANIFEST")
        foundation = validate_profile_foundation_v1(
            (record,), (), target_inputs={}, mode="canonical",
        )
        rule = {
            "rule_id": "p1-direct-only-test-v1",
            "algorithm_version": "1",
            "selected_behavior": "use the direct result when no declared parent applies",
            "unknown_policy": "block",
        }
        rule_sha = context_identity_sha256("parent_applicability_rule", rule)
        parent = ParentApplicabilityV1.create(
            rule_descriptor=rule, rule_sha256=rule_sha,
            foundation=foundation,
            entries=(ParentApplicabilityEntryV1(None, record.reference(), True),),
            blockers=(),
        )
        manifest = resolve_obligation_manifest_v2(foundation, parent)
        self.assertEqual(foundation.foundation_sha256, manifest.foundation_sha256)
        self.assertEqual(rule_sha, manifest.parent_rule_sha256)
        self.assertEqual(record.reference(), manifest.record_refs[0])

        bad_parent = ParentApplicabilityV1.create(
            rule_descriptor=rule, rule_sha256=rule_sha,
            foundation=foundation,
            entries=(ParentApplicabilityEntryV1(None, record.reference(), False),),
            blockers=(),
        )
        with self.assertRaisesRegex(ValidationError, "does not match the exact direct result"):
            resolve_obligation_manifest_v2(foundation, bad_parent)

    def test_resolved_manifest_exposes_and_binds_the_native_policy_descriptor(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import (
            ParentApplicabilityEntryV1, ParentApplicabilityV1,
            resolve_obligation_manifest_v2, validate_profile_foundation_v1,
        )
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import context_identity_sha256

        record = self._concept("NATIVE-POLICY-MANIFEST")
        foundation = validate_profile_foundation_v1((record,), (), target_inputs={}, mode="canonical")
        rule = {
            "rule_id": "test-direct-v1", "algorithm_version": "1",
            "selected_behavior": "preserve the direct value when there is no parent",
            "unknown_policy": "block",
        }
        parent = ParentApplicabilityV1.create(
            rule_descriptor=rule,
            rule_sha256=context_identity_sha256("parent_applicability_rule", rule),
            foundation=foundation,
            entries=(ParentApplicabilityEntryV1(None, record.reference(), True),),
            blockers=(),
        )
        manifest = resolve_obligation_manifest_v2(foundation, parent)
        self.assertEqual({
            "policy_id": "p0-native-obligation-projection-v1",
            "algorithm_version": "1",
            "required_ids": "canonical graph obligations",
            "scenario_policy": "applicability true",
            "unknown_policy": "block",
            "owner_projection": "criterion.accountable_task_to_task.v1",
            "owner_projection_algorithm_version": "1",
            "evidence_mapping_projection": "scenario_ids_then_verified_check_ids.v1",
            "evidence_mapping_projection_algorithm_version": "1",
        }, dict(manifest.p0_policy))
        with self.assertRaisesRegex(ValidationError, "declared P0 projection policy"):
            replace(manifest, p0_policy={**manifest.p0_policy, "unknown_policy": "allow"})
        with self.assertRaisesRegex(ValidationError, "declared P0 projection policy"):
            replace(manifest, p0_policy_id="unrecognized-projection-policy-v1")
        with self.assertRaisesRegex(ValidationError, "declared P0 projection policy"):
            replace(manifest, p0_policy_sha256="0" * 64)

    def test_parent_and_resolved_manifests_canonicalize_and_freeze_their_inputs(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import (
            ParentApplicabilityEntryV1, ParentApplicabilityV1,
            resolve_obligation_manifest_v2, validate_profile_foundation_v1,
        )
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import context_identity_sha256

        records = (self._concept("A-MANIFEST"), self._concept("B-MANIFEST"))
        foundation = validate_profile_foundation_v1(records, (), target_inputs={}, mode="canonical")
        rule = {
            "rule_id": "test-direct-v1", "algorithm_version": "1",
            "selected_behavior": "preserve the direct value when there is no parent",
            "unknown_policy": "block",
        }
        rule_sha = context_identity_sha256("parent_applicability_rule", rule)
        entries = tuple(
            ParentApplicabilityEntryV1(None, record.reference(), True)
            for record in records
        )
        first = ParentApplicabilityV1.create(
            rule_descriptor=rule, rule_sha256=rule_sha, foundation=foundation,
            entries=entries, blockers=(),
        )
        reordered = ParentApplicabilityV1.create(
            rule_descriptor=rule, rule_sha256=rule_sha, foundation=foundation,
            entries=tuple(reversed(entries)), blockers=(),
        )
        self.assertEqual(first.digest, reordered.digest)
        manifest = resolve_obligation_manifest_v2(foundation, first)
        with self.assertRaises(TypeError):
            manifest.applicability["A-MANIFEST"] = False
        with self.assertRaises(TypeError):
            manifest.owners["A-MANIFEST"] = "changed"
        self.assertFalse(foundation.freeze_ready)
        with self.assertRaises(ValidationError):
            replace(foundation.strict_links, edges=None)
        with self.assertRaises(ValidationError):
            replace(manifest, applicability=None)
        with self.assertRaises(ValidationError):
            replace(manifest, record_refs=None)
        with self.assertRaises(ValidationError):
            ParentApplicabilityV1.create(
                rule_descriptor=rule, rule_sha256=rule_sha, foundation=foundation,
                entries=(None,), blockers=(),
            )

    def test_versioned_applicability_and_parent_values_reject_bad_public_shapes(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import (
            ParentApplicabilityEntryV1, ParentApplicabilityV1,
            validate_profile_foundation_v1,
        )
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import context_identity_sha256

        record = self._concept("SHAPE-MANIFEST")
        foundation = validate_profile_foundation_v1((record,), (), target_inputs={}, mode="canonical")
        direct = foundation.direct_applicability_v2
        result = direct.results[record.id]
        invalid_results = (
            {"source_refs": None},
            {"source_provenance": None},
            {"finding_codes": None},
            {"value": 1},
        )
        for changes in invalid_results:
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                replace(result, **changes)
        for changes in ({"record_refs": None}, {"findings": None}, {"results": None}):
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                replace(direct, **changes)
        with self.assertRaises(ValidationError):
            ParentApplicabilityEntryV1(None, record.reference(), 1)
        with self.assertRaises(ValidationError):
            ParentApplicabilityEntryV1("not-a-reference", record.reference(), True)
        with self.assertRaises(ValidationError):
            ParentApplicabilityEntryV1(None, None, True)
        rule = {
            "rule_id": "test-direct-v1", "algorithm_version": "1",
            "selected_behavior": "preserve the direct value when there is no parent",
            "unknown_policy": "block",
        }
        with self.assertRaises(ValidationError):
            ParentApplicabilityV1.create(
                rule_descriptor=rule,
                rule_sha256=context_identity_sha256("parent_applicability_rule", rule),
                foundation=foundation, entries=(), blockers=None,
            )

    def test_versioned_manifests_reject_unordered_or_unbound_public_values(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import (
            ParentApplicabilityEntryV1, ParentApplicabilityV1,
            resolve_obligation_manifest_v2, validate_profile_foundation_v1,
        )
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import context_identity_sha256

        records = (self._concept("MANIFEST-A"), self._concept("MANIFEST-B"))
        foundation = validate_profile_foundation_v1(records, (), target_inputs={}, mode="canonical")
        direct = foundation.direct_applicability_v2
        with self.assertRaisesRegex(ValidationError, "exact record references"):
            replace(direct, record_refs=(None,))
        with self.assertRaisesRegex(ValidationError, "unique and ordered"):
            replace(direct, record_refs=tuple(reversed(direct.record_refs)))
        with self.assertRaisesRegex(ValidationError, "unique and ordered"):
            replace(direct, record_refs=(direct.record_refs[0], direct.record_refs[0]))
        with self.assertRaisesRegex(ValidationError, "cover exact records"):
            replace(direct, results={records[0].id: direct.results[records[0].id]})
        with self.assertRaisesRegex(ValidationError, "cover exact records"):
            replace(direct, results={
                **direct.results, "EXTRA-RESULT": direct.results[records[0].id],
            })
        with self.assertRaisesRegex(ValidationError, "bind exact records"):
            replace(direct, results={
                records[0].id: direct.results[records[1].id],
                records[1].id: direct.results[records[0].id],
            })
        with self.assertRaisesRegex(ValidationError, "version is not supported"):
            replace(direct, schema_version="direct-applicability-v3")
        with self.assertRaisesRegex(ValidationError, "needs exact full digests"):
            replace(direct, schema_sha256="short")

        rule = {
            "rule_id": "test-direct-v1", "algorithm_version": "1",
            "selected_behavior": "preserve the direct value when there is no parent",
            "unknown_policy": "block",
        }
        rule_sha = context_identity_sha256("parent_applicability_rule", rule)
        parent = ParentApplicabilityV1.create(
            rule_descriptor=rule, rule_sha256=rule_sha, foundation=foundation,
            entries=tuple(ParentApplicabilityEntryV1(None, record.reference(), True) for record in records),
            blockers=(),
        )
        with self.assertRaisesRegex(ValidationError, "version is unsupported"):
            replace(parent, schema_version="parent-applicability-v2")
        with self.assertRaisesRegex(ValidationError, "rule SHA"):
            replace(parent, rule_descriptor={**rule, "algorithm_version": "2"})
        with self.assertRaisesRegex(ValidationError, "exact in-foundation parents"):
            replace(parent, entries=(parent.entries[0], replace(
                parent.entries[1], parent_ref=replace(records[0].reference(), id="OUTSIDE"),
            )))

        manifest = resolve_obligation_manifest_v2(foundation, parent)
        with self.assertRaisesRegex(ValidationError, "policy identities"):
            replace(manifest, parent_rule_id=" ")
        with self.assertRaisesRegex(ValidationError, "Optional manifest inputs"):
            replace(manifest, check_catalog_sha256="short")
        with self.assertRaisesRegex(ValidationError, "known records"):
            replace(manifest, owners={**manifest.owners, "UNKNOWN": "owner"})
        with self.assertRaisesRegex(ValidationError, "typed check IDs"):
            replace(manifest, evidence_mappings={**manifest.evidence_mappings, records[0].id: ["CHECK-1"]})
        with self.assertRaisesRegex(ValidationError, "exact records"):
            replace(manifest, applicability={records[0].id: True})

    def test_direct_applicability_v2_readiness_blocks_findings_and_unknown_values(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import (
            DirectApplicabilityManifestV2, ProfileFindingV1, validate_profile_foundation_v1,
        )
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import context_identity_sha256

        record = self._concept("READY-TRUE")
        clean = validate_profile_foundation_v1(
            (record,), (), target_inputs={}, mode="canonical",
        ).direct_applicability_v2
        self.assertFalse(clean.readiness_blocked)
        clean_result = clean.results[record.id]
        for changes, message in (
            ({"record_ref": None}, "exact record and tri-state result"),
            ({"value": 1}, "exact record and tri-state result"),
            ({"source_refs": ("SRC-UNBOUND",)}, "exact record references"),
            ({"source_provenance": (object(),)}, "typed references"),
            ({"finding_codes": ("unregistered-code",)}, "unsupported"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValidationError, message):
                replace(clean_result, **changes)

        unknown_record = self._concept("READY-UNKNOWN", {"equals": {"platform": "web"}})
        unknown = validate_profile_foundation_v1(
            (unknown_record,), (), target_inputs={}, mode="canonical",
        ).direct_applicability_v2
        self.assertIsNone(unknown.results[unknown_record.id].value)
        self.assertEqual((unknown_record.id,), unknown.blocking_record_ids)
        self.assertTrue(unknown.readiness_blocked)

        finding = ProfileFindingV1("content", "incomplete_projection", record.id)
        finding_values = ({
            "stage": item.stage, "code": item.code, "record_id": item.record_id,
        } for item in (finding,))
        body = {
            "schema_version": clean.schema_version,
            "schema_sha256": clean.schema_sha256,
            "target_snapshot_sha256": clean.target_snapshot_sha256,
            "record_refs": [item.to_mapping() for item in clean.record_refs],
            "results": {key: item.to_mapping() for key, item in clean.results.items()},
            "blocking_record_ids": [],
            "findings": list(finding_values),
        }
        finding_manifest = DirectApplicabilityManifestV2(
            clean.schema_version, clean.schema_sha256, clean.target_snapshot_sha256,
            clean.record_refs, clean.results, (), (finding,),
            context_identity_sha256("direct_applicability_v2", body),
        )
        self.assertTrue(all(result.value is not None for result in finding_manifest.results.values()))
        self.assertTrue(finding_manifest.findings)
        self.assertTrue(finding_manifest.readiness_blocked)

    def test_versioned_link_values_and_supersedes_policy_keep_public_boundaries(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge

        current = CanonicalRecord("COMP-CURRENT", 1, "component", 1, {
            "responsibility": "current", "inputs": [], "outputs": [],
            "ownership": "team", "interfaces": [],
        })
        old = CanonicalRecord("COMP-OLD", 1, "component", 1, {
            "responsibility": "old", "inputs": [], "outputs": [],
            "ownership": "team", "interfaces": [], "lifecycle": "superseded",
        })
        edge = GraphEdge("spec-relay-link.supersedes.v1", current.reference(), old.reference(), {})
        valid = validate_profile_foundation_v1(
            (current, old), (), semantic_edges=(edge,), target_inputs={}, mode="canonical",
        )
        self.assertTrue(valid.strict_links.valid)

        missing_endpoint = GraphEdge(
            "spec-relay-link.supersedes.v1", current.reference(), old.reference(), {},
        )
        missing_endpoint_result = validate_profile_foundation_v1(
            (current,), (), semantic_edges=(missing_endpoint,), target_inputs={}, mode="canonical",
        )
        self.assertEqual(
            {"missing_endpoint"},
            {item.code for item in missing_endpoint_result.strict_links.findings},
        )
        with self.assertRaisesRegex(ValidationError, "unsupported"):
            replace(valid.strict_links, schema_version="spec-relay-links-v2")
        with self.assertRaisesRegex(ValidationError, "typed edges"):
            replace(valid.strict_links, edges=(None,))

        not_superseded = CanonicalRecord("COMP-NOT-OLD", 1, "component", 1, {
            "responsibility": "not old", "inputs": [], "outputs": [],
            "ownership": "team", "interfaces": [], "lifecycle": "active",
        })
        invalid = GraphEdge(
            "spec-relay-link.supersedes.v1", current.reference(), not_superseded.reference(), {},
        )
        result = validate_profile_foundation_v1(
            (current, not_superseded), (), semantic_edges=(invalid,),
            target_inputs={}, mode="canonical",
        )
        self.assertIn("invalid_supersedes", {item.code for item in result.strict_links.findings})
        self_edge = GraphEdge("spec-relay-link.supersedes.v1", current.reference(), current.reference(), {})
        self_result = validate_profile_foundation_v1(
            (current,), (), semantic_edges=(self_edge,), target_inputs={}, mode="canonical",
        )
        self.assertEqual({"invalid_supersedes"}, {item.code for item in self_result.strict_links.findings})

    def test_external_declared_field_edge_requires_matching_record_projection(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge

        concept = self._concept("UNDECLARED-SOURCE-LINK")
        source = CanonicalRecord("UNDECLARED-SOURCE", 1, "source", 1, {
            "authority": {
                "source_type": "document", "decision_status": "draft",
                "approval_refs": [], "applicability": None,
            },
            "locator": "docs/unapproved.md",
            "raw_artifact_ref": None,
            "inclusion_reason": "context only",
        })
        edge = GraphEdge("domain_concept.source_refs.v1", concept.reference(), source.reference(), {})
        result = validate_profile_foundation_v1(
            (concept, source), (), semantic_edges=(edge,), target_inputs={}, mode="canonical",
        )
        self.assertEqual({"undeclared_field_link"}, {item.code for item in result.strict_links.findings})

class ContextBundleStorageMutationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = BundleStore(Path(self.temp.name) / "bundle.sqlite3")

    def _admission(self, permission):
        return {
            "principal_id": "host:selected-test", "issuer": "test-host",
            "request_digest": "d" * 64,
        }

    def _begin_capture(self, key="capture-selected", lease_id="lease-selected"):
        before = self.store.put_artifact(b"before")
        packet = self.store.put_artifact({"packet_id": "selected"}, "application/json")
        self.store.begin_capture(
            key, {"key": key}, before, packet, None, lease_id,
            {"principal_id": "host:selected-test", "issuer": "test-host"},
        )
        return before, packet

    @staticmethod
    def _execute_sql(database, statement):
        connection = sqlite3.connect(database)
        try:
            connection.execute(statement)
            connection.commit()
        finally:
            connection.close()

    def test_recovery_history_rejects_an_after_digest_that_disagrees_with_its_observation(self):
        key = "recovery-history-after-digest-mismatch"
        before, _packet = self._begin_capture(key)
        self.store.set_capture_state(key, "callback_running", None, {})
        self.store.observe_capture(
            key, expected_state="callback_running", next_state="incomplete",
            after_sha=before, category="callback_error", patch_unavailable=True,
        )
        journal_before = self.store.capture_operation(key)
        observations_before = self.store.capture_observations(key)
        alternate_sha = self.store.put_artifact(b"different observed state")
        self._execute_sql(
            self.store.path,
            "UPDATE bundle_capture_operations SET after_artifact_sha256='" + alternate_sha
            + "' WHERE idempotency_key='" + key + "'",
        )
        corrupt_journal = self.store.capture_operation(key)
        self.assertEqual(alternate_sha, corrupt_journal.after_artifact_sha256)

        with self.assertRaises(DigestMismatchError):
            self.store.recover_capture(
                key, expected_state="incomplete", old_lease_id="lease-selected",
                recovery_lease_id="recovery:1:2", after_sha=alternate_sha,
                patch_unavailable=True,
            )

        self.assertEqual(corrupt_journal, self.store.capture_operation(key))
        self.assertEqual(observations_before, self.store.capture_observations(key))
        self.assertEqual([], self.store.events("workspace"))
        self.assertIsNone(self.store.read_head("workspace"))


    def test_legacy_ticket_guard_rejects_each_invalid_fence_field(self):
        from ub_execute.context_bundle.storage import _validate_legacy_recovery_ticket

        original = "original:1:2"
        ticket = "recovery:1:2"
        valid_lease = ("release_pending", ticket)
        valid_operation = ("cleanup_pending", None, None, None, original)
        cases = (
            (None, valid_operation, "The legacy recovery fence is not a completed publication."),
            (("active", ticket), valid_operation, "The legacy recovery fence is not a completed publication."),
            (("release_pending", ""), valid_operation, "The legacy recovery fence is not a completed publication."),
            (valid_lease, None, "The legacy recovery fence is not a completed publication."),
            (valid_lease, ("callback_running", None, None, None, original),
             "The legacy recovery fence is not a completed publication."),
        )
        for lease, operation, error in cases:
            with self.subTest(lease=lease, operation=operation), self.assertRaisesRegex(
                ConcurrentWriteError, error.replace(".", r"\.")
            ):
                _validate_legacy_recovery_ticket(lease, operation)
        self.assertEqual(ticket, _validate_legacy_recovery_ticket(valid_lease, valid_operation))

    def test_recovery_journal_pointer_contract_rejects_missing_or_behind_operation(self):
        from ub_execute.context_bundle.storage import _validate_recovery_journal_observation_pointer

        cases = ((None, 1), (("incomplete", 4, 0), 1))
        for operation, sequence in cases:
            with self.subTest(operation=operation, sequence=sequence), self.assertRaisesRegex(
                DigestMismatchError, "observation is not present in the capture journal"
            ):
                _validate_recovery_journal_observation_pointer(operation, sequence)

    def test_same_attempt_contract_rejects_missing_row_or_expected_mapping(self):
        from ub_execute.context_bundle.storage import _require_same_capture_attempt

        valid_row = ("capture", 1, "ticket:1:2", "a" * 64, "b" * 64, 1, 1, "nonce",
                     "reserved", 0, None, None, 1.0)
        cases = ((None, {}), (valid_row, None))
        for row, expected in cases:
            with self.subTest(row=row is None, expected=expected), self.assertRaisesRegex(
                ConcurrentWriteError, "exact capture recovery generation is unavailable"
            ):
                _require_same_capture_attempt(row, expected)

    def test_capture_lease_resource_rejects_each_empty_component(self):
        from ub_execute.context_bundle.storage import _capture_lease_resource

        for lease_id in (":1:2", "capture::2", "capture:1:"):
            with self.subTest(lease_id=lease_id), self.assertRaisesRegex(
                ConcurrentWriteError, "no exact lock resource identity"
            ):
                _capture_lease_resource(lease_id)
        self.assertEqual((1, 2), _capture_lease_resource("capture:1:2"))

    def _observe_capture(self, key="capture-selected"):
        self._begin_capture(key)
        self.store.set_capture_state(key, "callback_running", None, {})
        after = self.store.put_artifact(b"after")
        outcome = {"category": "completed", "workspace_artifact_sha256": after}
        self.store.set_capture_state(key, "outcome_observed", after, outcome)
        return after, outcome

    def _record_write(self, *, envelope_extra=None, artifact_extra=None, raw_record_extra=None):
        from ub_execute.context_bundle.identity import CanonicalRecord, canonical_json

        record = CanonicalRecord("STATE-RAW", 1, "bundle", 1, {"value": "valid"})
        envelope = {
            "id": record.id, "revision": record.revision, "kind": record.kind,
            "schema_version": record.schema_version, "body": record.body,
        }
        if raw_record_extra:
            envelope[raw_record_extra] = "invalid-extra-field"
        raw = canonical_json(envelope)
        digest = self.store.put_artifact(raw, "application/json")
        reference = {
            "digest": digest, "media_type": "application/json", "byte_length": len(raw),
        }
        if artifact_extra:
            reference[artifact_extra] = "invalid-extra-field"
        value = {"record_ref": record.reference().to_mapping(), "artifact_ref": reference}
        if envelope_extra:
            value[envelope_extra] = "invalid-extra-field"
        return value

    def _commit_raw_write(self, value):
        admission = {
            "principal_id": "host:raw-test", "issuer": "test-host",
            "request_digest": "e" * 64, "delegation_id": "delegation-raw",
            "delegation_version": 1,
        }
        return self.store.resolve_authority_transition(
            idempotency_key="raw-transition", receipt_id="raw-receipt",
            stream="workflow:raw", expected_revision=0, expected_head_sha256=None,
            event_type="raw_state_written", payload={"ok": True},
            fresh_admission=lambda permission, prior=None: admission,
            receipt_payload={"receipt_id": "raw-receipt"}, target_payload={"action": "test"},
            state_writes=[("context-v1", "raw-key", value)],
        )

    def test_artifact_reference_reports_payload_byte_length(self):
        payload = b"three bytes"
        digest = self.store.put_artifact(payload, "application/octet-stream")
        reference = self.store.artifact_reference(digest)
        self.assertEqual(len(payload), reference.byte_length)

    def test_authority_grant_write_and_retry_preserve_exact_identity(self):
        first = self.store.resolve_authority_grant(
            "grant-selected", "receipt-selected", fresh_admission=self._admission,
        )
        reopened = BundleStore(self.store.path)
        replay = reopened.resolve_authority_grant(
            "grant-selected", "receipt-selected", fresh_admission=self._admission,
        )
        expected = {
            "receipt_id": "receipt-selected", "principal_id": "host:selected-test",
            "request_digest": "d" * 64, "issuer": "test-host",
        }
        self.assertEqual(expected | {"permission": "write", "replayed": False}, first)
        self.assertEqual(expected | {"permission": "read", "replayed": True}, replay)

    def test_capture_running_state_rejects_an_unobserved_digest(self):
        self._begin_capture()
        with self.assertRaises(ValidationError):
            self.store.set_capture_state("capture-selected", "callback_running", "a" * 64, {})

    def test_finish_reconciliation_without_a_lease_is_a_state_preserving_noop(self):
        key = "reconciliation-without-lease"
        self.assertIsNone(self.store.capture_operation(key))
        self.assertIsNone(self.store.read_head("workspace"))
        self.assertEqual([], self.store.events("workspace"))

        self.store.finish_capture_reconciliation(key, expected_state="incomplete")

        self.assertIsNone(self.store.capture_operation(key))
        self.assertIsNone(self.store.capture_pending_recovery(key))
        self.assertIsNone(self.store.read_head("workspace"))
        self.assertEqual([], self.store.events("workspace"))

    def test_finish_reconciliation_rejects_a_stale_expected_state_atomically(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        key = "reconciliation-stale-state"
        self._begin_capture(key)
        self.store.set_capture_state(key, "callback_running", None, {})
        observed_after = self.store.put_artifact(b"after interrupted callback")
        self.store.recover_capture(
            key, expected_state="callback_running", old_lease_id="lease-selected",
            recovery_lease_id="recovery-owner", after_sha=observed_after,
        )
        journal_before = self.store.capture_operation(key)
        lease_before = self.store.capture_pending_recovery(key)
        events_before = self.store.events("workspace")
        head_before = self.store.read_head("workspace")

        with self.assertRaisesRegex(ConcurrentWriteError, "reconciliation changed"):
            self.store.finish_capture_reconciliation(key, expected_state="incomplete")

        self.assertEqual(journal_before, self.store.capture_operation(key))
        self.assertEqual(lease_before, self.store.capture_pending_recovery(key))
        self.assertEqual(events_before, self.store.events("workspace"))
        self.assertEqual(head_before, self.store.read_head("workspace"))

    def test_capture_observed_state_rejects_short_digest(self):
        self._begin_capture()
        self.store.set_capture_state("capture-selected", "callback_running", None, {})
        with self.assertRaises(ValidationError):
            self.store.set_capture_state(
                "capture-selected", "outcome_observed", "abc",
                {"category": "completed", "workspace_artifact_sha256": "abc"},
            )

    def test_capture_observed_state_rejects_invalid_patch_digest(self):
        self._begin_capture()
        self.store.set_capture_state("capture-selected", "callback_running", None, {})
        after = self.store.put_artifact(b"after")
        with self.assertRaises(ValidationError):
            self.store.set_capture_state(
                "capture-selected", "outcome_observed", after,
                {"category": "completed", "workspace_artifact_sha256": after, "patch_sha256": "bad"},
            )

    def test_reconciled_gap_recovery_handles_zero_history_mismatch_and_exact_retry(self):
        def make_reconciled(key, *, observed):
            before, _packet = self._begin_capture(key)
            self.store.set_capture_state(key, "callback_running", None, {})
            original_after = self.store.put_artifact((key + "-original-after").encode())
            if observed:
                self.store.observe_capture(
                    key, expected_state="callback_running", next_state="outcome_observed",
                    after_sha=original_after, category="completed",
                )
                self.store.observe_capture(
                    key, expected_state="outcome_observed", next_state="reconciled",
                    after_sha=original_after, category="observed_gap",
                )
            else:
                completed = {"category": "completed", "workspace_artifact_sha256": original_after}
                self.store.set_capture_state(key, "outcome_observed", original_after, completed)
                gap = {"category": "observed_gap", "workspace_artifact_sha256": original_after}
                self.store.set_capture_state(key, "reconciled", original_after, gap)
            return before, original_after

        no_history_key = "reconciled-gap-no-history"
        _before, _original_after = make_reconciled(no_history_key, observed=False)
        self.assertEqual((), self.store.capture_observations(no_history_key))
        first_after = self.store.put_artifact(b"observed after with no prior observation")
        result = self.store.recover_capture(
            no_history_key, expected_state="reconciled", old_lease_id="lease-selected",
            recovery_lease_id="recovery-no-history", after_sha=first_after,
        )
        self.assertEqual("observed_gap", result)
        self.assertEqual(1, len(self.store.events("workspace")))
        first_event = self.store.events("workspace")[0]
        self.assertEqual(1, first_event["revision"])
        self.assertEqual(f"capture-recovery:{no_history_key}:1", first_event["idempotency_key"])
        self.assertEqual(1, len(self.store.capture_observations(no_history_key)))

        self.store = BundleStore(Path(self.temp.name) / "reconciled-gap-observed.sqlite3")
        observed_key = "reconciled-gap-observed-history"
        _before, original_after = make_reconciled(observed_key, observed=True)
        self.assertEqual(2, len(self.store.capture_observations(observed_key)))
        changed_after = self.store.put_artifact(b"observed after changed since the saved gap")
        before_events = len(self.store.events("workspace"))
        self.assertEqual("observed_gap", self.store.recover_capture(
            observed_key, expected_state="reconciled", old_lease_id="lease-selected",
            recovery_lease_id="recovery-observed-history", after_sha=changed_after,
        ))
        events = self.store.events("workspace")
        observations = self.store.capture_observations(observed_key)
        self.assertEqual(before_events + 1, len(events))
        self.assertEqual(3, len(observations))
        self.assertEqual(f"capture-recovery:{observed_key}:3", events[-1]["idempotency_key"])
        self.assertEqual(changed_after, self.store.capture_operation(observed_key).after_artifact_sha256)

        repeated = self.store.recover_capture(
            observed_key, expected_state="reconciled", old_lease_id="lease-selected",
            recovery_lease_id="recovery-observed-history", after_sha=changed_after,
        )
        self.assertEqual("observed_gap", repeated)
        self.assertEqual(events, self.store.events("workspace"))
        self.assertEqual(observations, self.store.capture_observations(observed_key))
        self.assertNotEqual(original_after, changed_after)

    def test_reconciled_gap_with_no_observation_and_same_after_appends_first_observation(self):
        key = "reconciled-gap-same-after-no-observation"
        before, packet = self._begin_capture(key)
        self.store.set_capture_state(key, "callback_running", None, {})
        after = self.store.put_artifact(b"observed after")
        self.store.set_capture_state(
            key, "outcome_observed", after,
            {"category": "completed", "workspace_artifact_sha256": after},
        )
        self.store.set_capture_state(
            key, "reconciled", after,
            {"category": "observed_gap", "workspace_artifact_sha256": after},
        )
        self.assertEqual((), self.store.capture_observations(key))
        before_events = self.store.events("workspace")
        before_head = self.store.read_head("workspace")

        result = self.store.recover_capture(
            key, expected_state="reconciled", old_lease_id="lease-selected",
            recovery_lease_id="recovery-no-observation", after_sha=after,
        )

        self.assertEqual("observed_gap", result)
        observations = self.store.capture_observations(key)
        self.assertEqual(1, len(observations))
        self.assertEqual("observed_gap", observations[0]["category"])
        self.assertEqual([], before_events)
        events = self.store.events("workspace")
        self.assertEqual(len(before_events) + 1, len(events))
        gap_event = events[-1]
        self.assertEqual(1, gap_event["revision"])
        self.assertEqual("workspace_capture_gap", gap_event["event_type"])
        self.assertEqual(f"capture-recovery:{key}:1", gap_event["idempotency_key"])
        self.assertEqual(before_head.digest if before_head else None, gap_event["parent_sha256"])
        self.assertEqual({
            "capture_key": key, "category": "observed_gap", "prior_state": "reconciled",
            "before_artifact_sha256": before, "packet_artifact_sha256": packet,
            "observed_after_artifact_sha256": after,
            "actor": {"principal_id": "host:selected-test", "issuer": "test-host"},
        }, gap_event["payload"])
        head = self.store.read_head("workspace")
        self.assertEqual(1, head.revision)
        self.assertEqual(gap_event["event_sha256"], head.digest)

    def test_reconciled_gap_with_one_observation_retries_without_appending(self):
        key = "reconciled-gap-same-after-one-observation"
        self._begin_capture(key)
        self.store.set_capture_state(key, "callback_running", None, {})
        after = self.store.put_artifact(b"observed after")
        self.store.observe_capture(
            key, expected_state="callback_running", next_state="outcome_observed",
            after_sha=after, category="completed",
        )
        self.store.set_capture_state(
            key, "reconciled", after,
            {"category": "observed_gap", "workspace_artifact_sha256": after},
        )
        before_journal = self.store.capture_operation(key)
        before_observations = self.store.capture_observations(key)
        before_events = self.store.events("workspace")
        before_head = self.store.read_head("workspace")

        result = self.store.recover_capture(
            key, expected_state="reconciled", old_lease_id="lease-selected",
            recovery_lease_id="recovery-one-observation", after_sha=after,
        )

        self.assertEqual("observed_gap", result)
        self.assertEqual(before_journal, self.store.capture_operation(key))
        self.assertEqual(before_observations, self.store.capture_observations(key))
        self.assertEqual(before_events, self.store.events("workspace"))
        self.assertEqual(before_head, self.store.read_head("workspace"))

    def test_capture_state_rejects_empty_idempotency_key_as_invalid_input(self):
        with self.assertRaises(ValidationError):
            self.store.set_capture_state("", "callback_running", None, {})

    def test_cleanup_missing_operation_raises_concurrency_error(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError
        with self.assertRaises(ConcurrentWriteError):
            self.store.finish_capture_cleanup("missing-capture")

    def test_cleanup_requires_a_published_event_digest(self):
        import sqlite3
        from ub_execute.context_bundle.errors import ConcurrentWriteError
        after, outcome = self._observe_capture()
        self.store.commit_capture("capture-selected", after, outcome)
        from contextlib import closing
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("UPDATE bundle_capture_operations SET committed_event_sha256=NULL WHERE idempotency_key=?", ("capture-selected",))
            db.commit()
        with self.assertRaises(ConcurrentWriteError):
            self.store.finish_capture_cleanup("capture-selected")

    def test_capture_publication_rejects_a_journal_in_the_wrong_state(self):
        import sqlite3
        from ub_execute.context_bundle.errors import ConcurrentWriteError
        after, outcome = self._observe_capture()
        from contextlib import closing
        with closing(sqlite3.connect(self.store.path)) as db:
            db.execute("UPDATE bundle_capture_operations SET state='callback_running' WHERE idempotency_key=?", ("capture-selected",))
            db.commit()
        with self.assertRaises(ConcurrentWriteError):
            self.store.commit_capture("capture-selected", after, outcome)
        self.assertEqual([], self.store.events("workspace"))

    def test_capture_publication_rejects_outcome_different_from_observed_journal(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError
        self._observe_capture()
        alternate_after = self.store.put_artifact(b"alternate after")
        alternate_outcome = {"category": "completed", "workspace_artifact_sha256": alternate_after}
        with self.assertRaises(ConcurrentWriteError):
            self.store.commit_capture("capture-selected", alternate_after, alternate_outcome)
        self.assertEqual([], self.store.events("workspace"))

    def test_capture_state_rejects_nontext_state_value(self):
        with self.assertRaises(ValidationError):
            self.store.set_capture_state("capture-selected", 7, None, {})

    def test_capture_state_rejects_unhashable_nontext_state_value(self):
        with self.assertRaises(ValidationError):
            self.store.set_capture_state("capture-selected", [], None, {})

    def test_context_write_rejects_a_nontriple_before_database_changes(self):
        with self.assertRaises(ValidationError):
            self.store.resolve_authority_transition(
                idempotency_key="raw-shape", receipt_id="raw-receipt", stream="workflow:shape",
                expected_revision=0, expected_head_sha256=None, event_type="raw_state_written",
                payload={"ok": True},
                fresh_admission=lambda permission, prior=None: {
                    "principal_id": "host:raw-test", "issuer": "test-host",
                    "request_digest": "e" * 64, "delegation_id": "delegation-raw", "delegation_version": 1,
                },
                receipt_payload={"receipt_id": "raw-receipt"}, target_payload={"action": "test"},
                state_writes=[("context-v1", "raw-key", {}, "extra")],
            )
        self.assertEqual([], self.store.events("workflow:shape"))

    def test_context_write_rejects_nontext_namespace(self):
        value = self._record_write()
        with self.assertRaises(ValidationError):
            self.store.resolve_authority_transition(
                idempotency_key="raw-bytes", receipt_id="raw-receipt", stream="workflow:bytes",
                expected_revision=0, expected_head_sha256=None, event_type="raw_state_written",
                payload={"ok": True},
                fresh_admission=lambda permission, prior=None: {
                    "principal_id": "host:raw-test", "issuer": "test-host",
                    "request_digest": "e" * 64, "delegation_id": "delegation-raw", "delegation_version": 1,
                },
                receipt_payload={"receipt_id": "raw-receipt"}, target_payload={"action": "test"},
                state_writes=[(b"context-v1", "raw-key", value)],
            )

    def test_context_write_rejects_extra_envelope_field(self):
        from ub_execute.context_bundle.errors import AuthorityError
        with self.assertRaises(ValidationError):
            self._commit_raw_write(self._record_write(envelope_extra="unrecognized"))
        self.assertEqual([], self.store.events("workflow:raw"))

    def test_context_write_rejects_extra_artifact_reference_field(self):
        with self.assertRaises(ValidationError):
            self._commit_raw_write(self._record_write(artifact_extra="unrecognized"))
        self.assertEqual([], self.store.events("workflow:raw"))

    def test_context_write_rejects_extra_record_envelope_field(self):
        from ub_execute.context_bundle.errors import DigestMismatchError
        with self.assertRaises(DigestMismatchError):
            self._commit_raw_write(self._record_write(raw_record_extra="unrecognized"))
        self.assertEqual([], self.store.events("workflow:raw"))



    def test_storage_survivor_observation_rejects_a_missing_operation(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        key = "missing-capture-observation"
        self._begin_capture(key)
        after = self.store.put_artifact(b"observed bytes")
        with self.assertRaisesRegex(
            ConcurrentWriteError, "Capture observation state changed concurrently\\."
        ):
            self.store.observe_capture(
                "missing-capture-operation", expected_state="callback_running",
                next_state="outcome_observed", after_sha=after, category="completed",
            )
        self.assertIsNone(self.store.capture_operation("missing-capture-operation"))
        self.assertEqual((), self.store.capture_observations(key))
    def test_storage_survivor_unknown_recovery_with_empty_history_is_reconciled(self):
        import sqlite3
        from ub_execute.context_bundle.capture import CaptureState

        key = "unknown-empty-history"
        before, _packet = self._begin_capture(key)
        db = sqlite3.connect(self.store.path)
        try:
            db.execute("DROP TRIGGER IF EXISTS bundle_capture_operations_no_update")
            db.execute(
                "UPDATE bundle_capture_operations SET state=? WHERE idempotency_key=?",
                (CaptureState.UNKNOWN_AFTER_RESTART.value, key),
            )
            db.commit()
        finally:
            db.close()

        result = self.store.recover_capture(
            key, expected_state=CaptureState.UNKNOWN_AFTER_RESTART.value,
            old_lease_id="lease-selected", recovery_lease_id="recovery-empty-history",
            after_sha=before,
        )
        self.assertEqual("observed_gap", result)
        self.assertEqual(1, len(self.store.capture_observations(key)))
        self.assertEqual(CaptureState.RECONCILED.value, self.store.capture_operation(key).state.value)
        event = self.store.events("workspace")[-1]
        self.assertEqual(f"capture-recovery:{key}:1", event["idempotency_key"])
    def test_storage_survivor_gap_event_key_uses_exact_next_observation_sequence(self):
        from ub_execute.context_bundle.capture import CaptureState

        key = "capture-gap-sequence"
        self._begin_capture(key)
        self.store.set_capture_state(key, CaptureState.CALLBACK_RUNNING.value, None, {})
        after = self.store.put_artifact(b"partial result")
        result = self.store.recover_capture(
            key, expected_state=CaptureState.CALLBACK_RUNNING.value,
            old_lease_id="lease-selected", recovery_lease_id="recovery-gap-sequence",
            after_sha=after,
        )
        self.assertEqual("unknown_after_restart", result)
        self.assertEqual(1, len(self.store.capture_observations(key)))
        event = self.store.events("workspace")[-1]
        self.assertEqual(f"capture-recovery:{key}:1", event["idempotency_key"])
    def test_storage_survivor_unavailable_observation_rejects_invalid_category(self):
        from ub_execute.context_bundle.errors import ValidationError

        key = "unavailable-category"
        self._begin_capture(key)
        outcome = {
            "category": "lease_lost",
            "workspace_artifact_sha256": None,
            "blocked_reason": "wrong_reason",
        }
        with self.assertRaisesRegex(
            ValidationError, "An unavailable capture observation has a fixed reason and shape\\."
        ):
            self.store.set_capture_state(key, "incomplete", None, outcome)
        self.assertEqual("begun", self.store.capture_operation(key).state.value)
        self.assertEqual((), self.store.capture_observations(key))
    def test_storage_survivor_event_page_zero_byte_limit_reports_argument_error(self):
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.storage import EventCursor

        store = BundleStore(Path(self.temp.name) / "event-page-zero-limit.sqlite")
        with self.assertRaisesRegex(
            ValidationError, "Event page byte limits must be within the fixed ceiling\\."
        ):
            store.read_event_page(EventCursor("empty", 0, None), limit=1, max_bytes=0)
    def test_storage_survivor_event_page_rejects_a_rehashed_revision_gap(self):
        import sqlite3
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.identity import context_identity_sha256
        from ub_execute.context_bundle.storage import EventCursor

        store = BundleStore(Path(self.temp.name) / "event-page-revision-gap.sqlite")
        store.append_event("history-gap", 0, "created", {"value": 1})
        db = sqlite3.connect(store.path)
        try:
            db.execute("DROP TRIGGER IF EXISTS bundle_events_no_update")
            db.execute("DROP TRIGGER IF EXISTS bundle_heads_no_update")
            row = db.execute(
                "SELECT event_type,payload,idempotency_key,created_at,parent_sha256 "
                "FROM bundle_events WHERE stream=? AND revision=1", ("history-gap",),
            ).fetchone()
            event_type, payload_text, idempotency_key, created_at, parent = row
            payload = json.loads(payload_text)
            digest = context_identity_sha256("event", {
                "revision": 2, "event_type": event_type, "stream": "history-gap",
                "payload": payload, "parent_sha256": parent,
            })
            db.execute(
                "UPDATE bundle_events SET revision=2,event_sha256=? WHERE stream=? AND revision=1",
                (digest, "history-gap"),
            )
            db.execute(
                "UPDATE bundle_heads SET revision=2,digest=? WHERE stream=?", (digest, "history-gap"),
            )
            db.commit()
        finally:
            db.close()
        with self.assertRaisesRegex(
            DigestMismatchError, "Event page is not contiguous with its pinned predecessor\\."
        ):
            store.read_event_page(EventCursor("history-gap", 0, None), limit=1)

    def test_storage_survivor_cleanup_repeat_preserves_published_head_and_observation(self):
        from ub_execute.context_bundle.capture import CaptureState, WorkspaceCaptureAdapter, capture_logical_edit, reconcile_capture

        class ReleaseFailureAdapter(_TestWorkspaceCaptureAdapter):
            TEST_POLICY = _TestWorkspaceCaptureAdapter._PolicyIdentity("storage-cleanup", "v1", "a" * 64)
            def admit_packet(self, packet):
                from ub_execute.context_bundle.capture import CapturePolicyIdentity
                return CapturePolicyIdentity("storage-cleanup", "v1", "a" * 64)
            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            def admitted_actor(self): return {"principal_id": "host:storage", "issuer": "test-host"}
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id): return "lease:" + operation_id
            def edit_lease_valid(self, lease_id): return True
            def release_edit_lease(self, lease_id): return False

        store = BundleStore(Path(self.temp.name) / "cleanup-repeat.sqlite")
        adapter = ReleaseFailureAdapter()
        adapter.data = b"before"
        outcome = capture_logical_edit(
            store, adapter, packet=b"packet", edit=lambda: setattr(adapter, "data", b"after"),
            idempotency_key="cleanup-repeat", expected_parent_sha256=None,
        )
        self.assertEqual(CaptureState.CLEANUP_PENDING, outcome.state)
        head = store.read_head("workspace")
        first = reconcile_capture(store, adapter, idempotency_key="cleanup-repeat")
        count = len(store.capture_observations("cleanup-repeat"))
        second = reconcile_capture(store, adapter, idempotency_key="cleanup-repeat")
        self.assertEqual("cleanup_pending", first.status)
        self.assertEqual("cleanup_pending", second.status)
        self.assertEqual(count, len(store.capture_observations("cleanup-repeat")))
        self.assertEqual(head, store.read_head("workspace"))

class ContractsPublicConstructorBoundaryTests(unittest.TestCase):
    def test_manifest_rejects_blank_policy_when_digest_matches_public_body(self):
        from ub_execute.context_bundle.contracts import ObligationManifest
        from ub_execute.context_bundle.identity import sha256_json

        valid = validate_bundle(_records(), target_inputs={"platform": "web"}).obligations
        policy_version = ""
        body = {
            "policy_version": policy_version,
            "required_ids": valid.required_ids,
            "applicable_scenario_ids": valid.applicable_scenario_ids,
            "owners": dict(valid.owners),
            "evidence_mappings": dict(valid.evidence_mappings),
            "applicability": dict(valid.applicability),
        }
        if valid.graph_binding_sha256 is not None:
            body["graph_binding_sha256"] = valid.graph_binding_sha256
        with self.assertRaises(ValidationError):
            ObligationManifest(
                required_ids=valid.required_ids,
                applicable_scenario_ids=valid.applicable_scenario_ids,
                owners=dict(valid.owners),
                evidence_mappings=dict(valid.evidence_mappings),
                applicability=dict(valid.applicability),
                policy_version=policy_version,
                digest=sha256_json(body),
                graph_binding_sha256=valid.graph_binding_sha256,
            )


class P0CaptureIdentityPublicTests(unittest.TestCase):
    def _git_root(self, path):
        subprocess.run(["git", "init", "-q"], cwd=path, check=True)

    def _leave_interrupted_git_capture(self, root, database, key, marker, content):
        source_path = Path(__file__).resolve().parents[1] / "src"
        environment = {
            **os.environ,
            "PYTHONPATH": os.pathsep.join((str(source_path), os.environ["UB_P0_CONTEXT_DEPS"])),
        }
        child = '''
import sys
from pathlib import Path
from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, capture_logical_edit
from ub_execute.context_bundle.storage import BundleStore
class Policy:
    def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c"*64)
    def admit_paths(self, paths): return True
    def admit_packet(self, packet): return True
    def admit_file(self, path, content): return True
root, database, marker, content = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4].encode()
adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), lambda:{"principal_id":"operator","issuer":"local"}, exclusion_policy=Policy())
def edit():
    marker.write_text(marker.read_text() + "called\\n" if marker.exists() else "called\\n")
    (root / "owned.txt").write_bytes(content)
    raise KeyboardInterrupt()
try:
    capture_logical_edit(BundleStore(database), adapter, packet=b"safe packet", edit=edit,
        idempotency_key=sys.argv[5], expected_parent_sha256=None)
except KeyboardInterrupt:
    raise SystemExit(77)
'''
        result = subprocess.run(
            [sys.executable, "-B", "-c", child, str(root), str(database), str(marker), content.decode(), key],
            env=environment, capture_output=True, text=True,
        )
        self.assertEqual(77, result.returncode, result.stderr or result.stdout)
        return environment

    @staticmethod
    def _artifact_contents(store):
        db = sqlite3.connect(store.path)
        try:
            rows = db.execute("SELECT content FROM bundle_artifacts ORDER BY digest").fetchall()
        finally:
            db.close()
        return tuple(bytes(row[0]) for row in rows)

    @staticmethod
    def _execute_sql(database, statement):
        db = sqlite3.connect(database)
        try:
            db.execute(statement)
            db.commit()
        finally:
            db.close()

    @staticmethod
    def _query_sql(database, statement, parameters=()):
        db = sqlite3.connect(database)
        try:
            return db.execute(statement, parameters).fetchall()
        finally:
            db.close()

    @staticmethod
    def _rewrite_workspace_event(database, event_key, *, event_type=None, payload=None):
        from ub_execute.context_bundle.identity import context_identity_sha256

        db = sqlite3.connect(database)
        try:
            row = db.execute(
                "SELECT revision,event_type,payload,idempotency_key,parent_sha256 "
                "FROM bundle_events WHERE stream='workspace' AND idempotency_key=?",
                (event_key,),
            ).fetchone()
            if row is None:
                raise AssertionError("The expected workspace event is unavailable.")
            revision, old_type, payload_text, idempotency_key, parent_sha = row
            changed_type = old_type if event_type is None else event_type
            changed_payload = json.loads(payload_text) if payload is None else payload
            event_sha = context_identity_sha256("event", {
                "stream": "workspace", "revision": revision, "event_type": changed_type,
                "payload": changed_payload, "parent_sha256": parent_sha,
            })
            db.execute("DROP TRIGGER bundle_events_no_update")
            db.execute(
                "UPDATE bundle_events SET event_type=?,payload=?,event_sha256=? "
                "WHERE stream='workspace' AND idempotency_key=?",
                (changed_type, canonical_json(changed_payload).decode("utf-8"), event_sha, idempotency_key),
            )
            db.execute(
                "UPDATE bundle_heads SET digest=? WHERE stream='workspace' AND revision=?",
                (event_sha, revision),
            )
            db.commit()
            return event_sha
        finally:
            db.close()

    def _legacy_published_recovery(self, directory, key, *, after_bytes=None, ticket_id=None):
        import uuid
        from ub_execute.context_bundle.storage import BundleStore

        root = Path(directory) / "repo"
        root.mkdir()
        self._git_root(root)
        (root / "owned.txt").write_bytes(b"before")
        database = root / "context.sqlite3"
        marker = Path(directory) / "callback-count.txt"
        self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
        store = BundleStore(database)
        journal = store.capture_operation(key)
        if after_bytes is None:
            after_sha = journal.before_artifact_sha256
        else:
            after_sha = store.put_artifact(after_bytes, "application/octet-stream")
        if ticket_id is None:
            _, device, inode = journal.host_lease_id.split(":", 2)
            ticket_id = f"{uuid.uuid4().hex}:{device}:{inode}"
        store.recover_capture(
            key, expected_state="callback_running", old_lease_id=journal.host_lease_id,
            recovery_lease_id=ticket_id, after_sha=after_sha, patch_unavailable=True,
        )
        return root, database, marker, store, journal, ticket_id

    def test_git_recovery_reuses_unchanged_callback_failure_without_gap_event(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter, capture_logical_edit, reconcile_capture

        class CountingPolicy(_TestGitCapturePolicy):
            def __init__(self):
                self.file_admissions = 0

            def admit_file(self, path, content):
                self.file_admissions += 1
                return True

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"unchanged workspace")
            key = "unchanged-callback-failure-without-gap-event"
            policy = CountingPolicy()
            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), lambda: {"principal_id": "operator", "issuer": "local"},
                exclusion_policy=policy,
            )
            store = BundleStore(Path(directory) / "context.sqlite3")

            def fail_without_edit():
                raise RuntimeError("expected callback failure")

            with self.assertRaisesRegex(RuntimeError, "expected callback failure"):
                capture_logical_edit(
                    store, adapter, packet=b"safe recovery packet", edit=fail_without_edit,
                    idempotency_key=key, expected_parent_sha256=None,
                )
            first = store.capture_operation(key)
            self.assertEqual("incomplete", first.state.value)
            self.assertEqual("callback_error", store.capture_observations(key)[0]["category"])
            self.assertEqual([], store.events("workspace"))

            result = reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual("observed_gap", result.status)
            observations = store.capture_observations(key)
            self.assertEqual(["callback_error", "observed_gap"], [item["category"] for item in observations])
            self.assertEqual([], store.events("workspace"))
            self.assertIsNone(store.read_head("workspace"))
            attempt = store.capture_recovery_attempts(key)[0]
            self.assertEqual("closed_published", attempt["phase"])
            self.assertIsNone(attempt["published_event_sha256"])
            self.assertIsNone(store.capture_pending_recovery(key))

            file_admissions = policy.file_admissions
            retry = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("already_recorded", retry.status)
            self.assertEqual(file_admissions, policy.file_admissions)
            self.assertEqual(observations, store.capture_observations(key))

    def test_recovery_inventory_drift_is_rejected_before_current_file_reads(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            (root / "extra.txt").write_bytes(b"unselected")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-inventory-drift"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            journal = store.capture_operation(key)
            artifacts_before = self._artifact_contents(store)
            observations_before = store.capture_observations(key)
            events_before = store.events("workspace")
            head_before = store.read_head("workspace")

            class TrackingPolicy(_TestGitCapturePolicy):
                def __init__(self): self.file_reads = []
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_file(self, path, content):
                    self.file_reads.append(path)
                    return True

            policy = TrackingPolicy()
            adapter = GitWorkingTreeCaptureAdapter(
                root, ("extra.txt", "owned.txt"), self._actor, exclusion_policy=policy,
            )
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual([], policy.file_reads)
            self.assertEqual(journal, store.capture_operation(key))
            self.assertEqual(artifacts_before, self._artifact_contents(store))
            self.assertEqual(observations_before, store.capture_observations(key))
            self.assertEqual(events_before, store.events("workspace"))
            self.assertEqual(head_before, store.read_head("workspace"))
            self.assertEqual("called\n", marker.read_text())

    def test_recovery_retries_cleanup_after_cleanup_intent_database_failure(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-cleanup-intent-database-retry"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            journal = store.capture_operation(key)
            observations_before = store.capture_observations(key)
            events_before = store.events("workspace")
            head_before = store.read_head("workspace")
            artifacts_before = self._artifact_contents(store)

            class Policy(_TestGitCapturePolicy):
                def __init__(self): self.packet_calls = self.file_calls = self.path_calls = 0
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_paths(self, paths): self.path_calls += 1; return True
                def admit_packet(self, packet): self.packet_calls += 1; return True
                def admit_file(self, path, content): self.file_calls += 1; return True

            class FailFirstSnapshot(GitWorkingTreeCaptureAdapter):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, **kwargs)
                    self.snapshot_calls = 0
                def snapshot_for_policy(self, expected_identity):
                    self.snapshot_calls += 1
                    if self.snapshot_calls == 1:
                        raise RuntimeError("injected post-acquisition snapshot failure")
                    return super().snapshot_for_policy(expected_identity)

            policy = Policy()
            adapter = FailFirstSnapshot(root, ("owned.txt",), self._actor, exclusion_policy=policy)
            original_cleanup = store.mark_capture_recovery_release_pending
            failure_once = {"enabled": True}
            def fail_cleanup_intent_once(key_arg, attempt, adapter_arg=None):
                if failure_once["enabled"]:
                    failure_once["enabled"] = False
                    raise sqlite3.OperationalError("injected cleanup-intent failure")
                return original_cleanup(key_arg, attempt, adapter_arg)
            store.mark_capture_recovery_release_pending = fail_cleanup_intent_once

            first = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("recovery_required", first.status)
            attempt = store.capture_recovery_attempts(key)[0]
            self.assertEqual("acquired", attempt["phase"])
            self.assertTrue(adapter.recovery_lease_valid(
                attempt["ticket_id"], attempt["generation"], attempt["owner_nonce"],
            ))
            with self.assertRaises(ConcurrentWriteError):
                adapter.acquire_recovery_lease(
                    attempt["ticket_id"], attempt["generation"], "different-owner-nonce",
                )
            self.assertTrue(adapter.recovery_lease_valid(
                attempt["ticket_id"], attempt["generation"], attempt["owner_nonce"],
            ))
            after_failure_counts = (
                store.capture_operation(key), store.capture_observations(key),
                store.events("workspace"), store.read_head("workspace"),
                self._artifact_contents(store),
            )
            self.assertEqual((journal, observations_before, events_before, head_before, artifacts_before), after_failure_counts)
            self.assertEqual("called\n", marker.read_text())

            # A fresh adapter may perform the ordinary packet preflight, but it
            # cannot adopt the held ticket or inspect source files.
            fresh_policy = Policy()
            class CountingFreshAdapter(GitWorkingTreeCaptureAdapter):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, **kwargs)
                    self.snapshot_calls = 0
                def snapshot_for_policy(self, expected_identity):
                    self.snapshot_calls += 1
                    return super().snapshot_for_policy(expected_identity)
            fresh = CountingFreshAdapter(root, ("owned.txt",), self._actor, exclusion_policy=fresh_policy)
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, fresh, idempotency_key=key)
            self.assertEqual(0, fresh_policy.file_calls)
            self.assertGreaterEqual(fresh_policy.packet_calls, 1)
            self.assertEqual(0, fresh.snapshot_calls)
            self.assertEqual("acquired", store.capture_recovery_attempts(key)[0]["phase"])
            self.assertTrue(adapter.recovery_lease_valid(
                attempt["ticket_id"], attempt["generation"], attempt["owner_nonce"],
            ))
            self.assertEqual(after_failure_counts, (
                store.capture_operation(key), store.capture_observations(key),
                store.events("workspace"), store.read_head("workspace"),
                self._artifact_contents(store),
            ))

            # The same adapter resumes exact cleanup without another source read.
            packet_calls = policy.packet_calls
            path_calls = policy.path_calls
            result = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("recovery_required", result.status)
            closed = store.capture_recovery_attempts(key)[0]
            self.assertEqual((attempt["generation"], attempt["ticket_id"], attempt["owner_nonce"]),
                             (closed["generation"], closed["ticket_id"], closed["owner_nonce"]))
            self.assertEqual("closed_prepublication", closed["phase"])
            self.assertFalse(adapter.edit_lease_valid(attempt["ticket_id"]))
            self.assertEqual(packet_calls, policy.packet_calls)
            self.assertEqual(path_calls, policy.path_calls)
            self.assertEqual(1, adapter.snapshot_calls)
            self.assertEqual(after_failure_counts, (
                store.capture_operation(key), store.capture_observations(key),
                store.events("workspace"), store.read_head("workspace"),
                self._artifact_contents(store),
            ))
            self.assertEqual("called\n", marker.read_text())

            # A new attempt can proceed after exact cleanup and cannot replay the callback.
            next_policy = Policy()
            next_adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=next_policy,
            )
            recovered = reconcile_capture(store, next_adapter, idempotency_key=key)
            self.assertEqual("unknown_after_restart", recovered.status)
            attempts = store.capture_recovery_attempts(key)
            self.assertEqual([1, 2], [item["generation"] for item in attempts])
            self.assertEqual("called\n", marker.read_text())

    def test_active_same_adapter_recovery_cannot_be_reclassified_as_cleanup_ready(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyDenied, CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-active-call-not-cleanup-ready"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            entered = threading.Event()
            resume = threading.Event()

            class Policy(_TestGitCapturePolicy):
                def __init__(self): self.packet_calls = self.file_calls = 0
                deny_packet = False
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_packet(self, packet):
                    self.packet_calls += 1
                    return not self.deny_packet
                def admit_file(self, path, content): self.file_calls += 1; return True

            class PausedSnapshot(GitWorkingTreeCaptureAdapter):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, **kwargs)
                    self.snapshot_calls = 0
                def snapshot_for_policy(self, expected_identity):
                    self.snapshot_calls += 1
                    entered.set()
                    if not resume.wait(5):
                        raise TimeoutError("The active recovery fixture did not resume.")
                    return super().snapshot_for_policy(expected_identity)

            policy = Policy()
            adapter = PausedSnapshot(root, ("owned.txt",), self._actor, exclusion_policy=policy)
            outcomes = []
            def recover_first():
                try:
                    outcomes.append(reconcile_capture(store, adapter, idempotency_key=key))
                except BaseException as exc:
                    outcomes.append(exc)
            first_call = threading.Thread(target=recover_first)
            first_call.start()
            self.assertTrue(entered.wait(5))
            attempt = store.capture_recovery_attempts(key)[0]
            self.assertEqual("acquired", attempt["phase"])
            self.assertTrue(adapter.recovery_lease_valid(
                attempt["ticket_id"], attempt["generation"], attempt["owner_nonce"],
            ))
            counts_before = (
                store.capture_observations(key), store.events("workspace"),
                store.read_head("workspace"), self._artifact_contents(store),
                policy.file_calls, adapter.snapshot_calls,
            )

            policy.deny_packet = True
            with self.assertRaises(CapturePolicyDenied):
                reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual("acquired", store.capture_recovery_attempts(key)[0]["phase"])
            self.assertTrue(adapter.recovery_lease_valid(
                attempt["ticket_id"], attempt["generation"], attempt["owner_nonce"],
            ))
            self.assertEqual(counts_before, (
                store.capture_observations(key), store.events("workspace"),
                store.read_head("workspace"), self._artifact_contents(store),
                policy.file_calls, adapter.snapshot_calls,
            ))

            policy.deny_packet = False
            attempt_before = store.capture_recovery_attempts(key)
            try:
                with self.assertRaises(ConcurrentWriteError):
                    store.mark_capture_recovery_release_pending(key, attempt, adapter)
                self.assertEqual(attempt_before, store.capture_recovery_attempts(key))
                self.assertTrue(adapter.recovery_lease_valid(
                    attempt["ticket_id"], attempt["generation"], attempt["owner_nonce"],
                ))
                self.assertEqual(counts_before, (
                    store.capture_observations(key), store.events("workspace"),
                    store.read_head("workspace"), self._artifact_contents(store),
                    policy.file_calls, adapter.snapshot_calls,
                ))
            finally:
                resume.set()
                first_call.join(5)
            self.assertFalse(first_call.is_alive())
            self.assertEqual(1, len(outcomes))
            self.assertFalse(isinstance(outcomes[0], BaseException), repr(outcomes[0]))
            self.assertEqual("unknown_after_restart", outcomes[0].status)
            self.assertEqual("closed_published", store.capture_recovery_attempts(key)[0]["phase"])
            self.assertEqual("called\n", marker.read_text())

    def test_recovery_rechecks_inventory_after_acquiring_exact_ticket(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            (root / "extra.txt").write_bytes(b"unselected")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-inventory-changes-after-acquisition"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            journal = store.capture_operation(key)
            observations_before = store.capture_observations(key)
            events_before = store.events("workspace")
            head_before = store.read_head("workspace")
            artifacts_before = self._artifact_contents(store)

            class Policy(_TestGitCapturePolicy):
                def __init__(self): self.path_calls = self.packet_calls = self.file_calls = 0
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_paths(self, paths): self.path_calls += 1; return True
                def admit_packet(self, packet): self.packet_calls += 1; return True
                def admit_file(self, path, content): self.file_calls += 1; return True

            class InventoryChangesOnAcquire(GitWorkingTreeCaptureAdapter):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, **kwargs)
                    self.snapshot_calls = 0
                    self.acquire_calls = 0
                    self.admissions_at_acquire = None
                def acquire_recovery_lease(self, ticket_id, generation, owner_nonce):
                    result = super().acquire_recovery_lease(ticket_id, generation, owner_nonce)
                    self.acquire_calls += 1
                    self.admissions_at_acquire = (
                        policy.packet_calls, policy.path_calls, policy.file_calls,
                    )
                    self.paths = ("extra.txt", "owned.txt")
                    return result
                def snapshot_for_policy(self, expected_identity):
                    self.snapshot_calls += 1
                    return super().snapshot_for_policy(expected_identity)

            policy = Policy()
            adapter = InventoryChangesOnAcquire(
                root, ("owned.txt",), self._actor, exclusion_policy=policy,
            )
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual(1, adapter.acquire_calls)
            self.assertEqual(0, adapter.snapshot_calls)
            self.assertEqual(0, policy.file_calls)
            self.assertIsNotNone(adapter.admissions_at_acquire)
            self.assertEqual(
                adapter.admissions_at_acquire,
                (policy.packet_calls, policy.path_calls, policy.file_calls),
            )
            attempt = store.capture_recovery_attempts(key)[0]
            self.assertEqual("closed_prepublication", attempt["phase"])
            self.assertFalse(adapter.edit_lease_valid(attempt["ticket_id"]))
            self.assertEqual(journal, store.capture_operation(key))
            self.assertEqual(observations_before, store.capture_observations(key))
            self.assertEqual(events_before, store.events("workspace"))
            self.assertEqual(head_before, store.read_head("workspace"))
            self.assertEqual(artifacts_before, self._artifact_contents(store))
            self.assertEqual("called\n", marker.read_text())

    def test_prepublication_release_failure_keeps_exact_ticket_and_allows_next_generation(self):
        from ub_execute.context_bundle.capture import CapturePolicyDenied, CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-prepublication-ticket"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            journal_before = store.capture_operation(key)
            artifacts_before = self._artifact_contents(store)

            class Policy(_TestGitCapturePolicy):
                packet_calls = 0
                deny_on_second = True
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_packet(self, packet):
                    self.packet_calls += 1
                    return not (self.deny_on_second and self.packet_calls == 2)

            class HoldingReleaseAdapter(GitWorkingTreeCaptureAdapter):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, **kwargs)
                    self.hold_release = True
                def release_edit_lease(self, lease_id):
                    if self.hold_release and lease_id in self._leases:
                        return False
                    return super().release_edit_lease(lease_id)

            policy = Policy()
            adapter = HoldingReleaseAdapter(root, ("owned.txt",), self._actor, exclusion_policy=policy)
            with self.assertRaises(CapturePolicyDenied):
                reconcile_capture(store, adapter, idempotency_key=key)

            attempts = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(attempts))
            first = attempts[0]
            self.assertEqual(1, first["generation"])
            self.assertEqual("release_pending", first["phase"])
            self.assertTrue(adapter.edit_lease_valid(first["ticket_id"]))
            self.assertEqual(
                first,
                store.reserve_capture_recovery_attempt(
                    key, origin_sha256=first["origin_sha256"],
                    inventory_sha256=first["inventory_sha256"],
                ),
            )
            wrong_origin = "f" * 64 if first["origin_sha256"] != "f" * 64 else "e" * 64
            self._execute_sql(
                database,
                f"UPDATE bundle_capture_recovery_attempt SET origin_sha256='{wrong_origin}' "
                f"WHERE operation_key='{key}' AND generation={first['generation']}",
            )
            corrupted_attempts = store.capture_recovery_attempts(key)
            with self.assertRaises(ConcurrentWriteError):
                store.reserve_capture_recovery_attempt(
                    key, origin_sha256=first["origin_sha256"],
                    inventory_sha256=first["inventory_sha256"],
                )
            self.assertEqual(corrupted_attempts, store.capture_recovery_attempts(key))
            self._execute_sql(
                database,
                f"UPDATE bundle_capture_recovery_attempt SET origin_sha256='{first['origin_sha256']}' "
                f"WHERE operation_key='{key}' AND generation={first['generation']}",
            )
            self.assertEqual(journal_before, store.capture_operation(key))
            self.assertEqual(artifacts_before, self._artifact_contents(store))
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))

            competing = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=policy)
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, competing, idempotency_key=key)
            self.assertEqual(first, store.capture_recovery_attempts(key)[0])
            self.assertTrue(adapter.edit_lease_valid(first["ticket_id"]))

            adapter.hold_release = False
            result = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("recovery_required", result.status)
            closed = store.capture_recovery_attempts(key)
            self.assertEqual("closed_prepublication", closed[0]["phase"])
            self.assertEqual(journal_before, store.capture_operation(key))
            self.assertEqual(artifacts_before, self._artifact_contents(store))
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))
            probe = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=policy)
            probe_lease = probe.acquire_edit_lease("prepublication-release-probe")
            self.assertTrue(probe.release_edit_lease(probe_lease))

            policy.packet_calls = 0
            policy.deny_on_second = False
            result = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("unknown_after_restart", result.status)
            generations = store.capture_recovery_attempts(key)
            self.assertEqual([1, 2], [item["generation"] for item in generations])
            self.assertNotEqual(generations[0]["ticket_id"], generations[1]["ticket_id"])
            self.assertEqual(1, len(store.capture_observations(key)))
            self.assertEqual(1, len(store.events("workspace")))
            self.assertEqual("called\n", marker.read_text())

    def test_published_legacy_recovery_without_ticket_uses_exact_original_resource(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture,
        )
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "legacy-recovery-missing-ticket"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            journal = store.capture_operation(key)
            store.recover_capture(
                key, expected_state="callback_running", old_lease_id=journal.host_lease_id,
                recovery_lease_id=journal.host_lease_id, after_sha=journal.before_artifact_sha256,
                patch_unavailable=True,
            )
            self._execute_sql(
                database,
                "UPDATE bundle_capture_lease SET recovery_lease_id=NULL WHERE idempotency_key='legacy-recovery-missing-ticket'",
            )
            before_events = store.events("workspace")
            before_observations = store.capture_observations(key)
            policy_reads = []

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_file(self, path, content):
                    policy_reads.append((path, content))
                    return True

            recovering = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            live_lease = recovering.acquire_edit_lease("legacy-owner-still-holds-original-resource")
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, recovering, idempotency_key=key)
            attempt = store.capture_recovery_attempts(key)[0]
            self.assertEqual(1, attempt["generation"])
            self.assertNotEqual(journal.host_lease_id, attempt["ticket_id"])
            self.assertEqual("reserved", attempt["phase"])
            self.assertFalse(recovering.recovery_lease_valid(
                attempt["ticket_id"], attempt["generation"], attempt["owner_nonce"],
            ))
            self.assertEqual(("release_pending", None), store.capture_pending_recovery(key))
            self.assertTrue(recovering.edit_lease_valid(live_lease))
            self.assertEqual([], policy_reads)
            self.assertEqual(before_events, store.events("workspace"))
            self.assertEqual(before_observations, store.capture_observations(key))
            self.assertEqual("called\n", marker.read_text())

            self.assertTrue(recovering.edit_lease_valid(live_lease))
            self.assertTrue(recovering.release_edit_lease(live_lease))
            completed = reconcile_capture(store, recovering, idempotency_key=key)
            self.assertEqual("unknown_after_restart", completed.status)
            self.assertEqual("reconciled", store.capture_operation(key).state.value)
            self.assertEqual("closed_published", store.capture_recovery_attempts(key)[0]["phase"])
            self.assertEqual(before_events, store.events("workspace"))
            self.assertEqual(before_observations, store.capture_observations(key))
            self.assertEqual([], policy_reads)
            self.assertEqual("called\n", marker.read_text())

    def test_verified_known_legacy_recovery_ticket_closes_without_new_observation(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture

        with tempfile.TemporaryDirectory() as directory:
            key = "legacy-recovery-known-ticket"
            root, database, marker, store, journal, ticket = self._legacy_published_recovery(
                directory, key, after_bytes=b"observed recovered bytes",
            )
            before_events = store.events("workspace")
            before_observations = store.capture_observations(key)
            before_head = store.read_head("workspace")
            policy_reads = []

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_file(self, path, content):
                    policy_reads.append((path, content))
                    return True

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            recovered = reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual("unknown_after_restart", recovered.status)
            attempts = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(attempts))
            self.assertEqual(0, attempts[0]["generation"])
            self.assertEqual(ticket, attempts[0]["ticket_id"])
            self.assertEqual("closed_published", attempts[0]["phase"])
            self.assertEqual("reconciled", store.capture_operation(key).state.value)
            self.assertEqual(before_events, store.events("workspace"))
            self.assertEqual(before_observations, store.capture_observations(key))
            self.assertEqual(before_head, store.read_head("workspace"))
            self.assertEqual([], policy_reads)
            self.assertEqual("called\n", marker.read_text())

            retry = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("already_recorded", retry.status)
            self.assertEqual(before_events, store.events("workspace"))
            self.assertEqual(before_observations, store.capture_observations(key))
            self.assertEqual(before_head, store.read_head("workspace"))
            self.assertEqual(1, len(store.capture_recovery_attempts(key)))

    def test_legacy_original_edit_ticket_is_not_reclassified_by_same_adapter(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, capture_logical_edit, reconcile_capture,
        )
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "legacy-recovery-original-edit-ticket"

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )

            def interrupted_edit():
                marker.write_text("called\n")
                raise KeyboardInterrupt()

            with self.assertRaises(KeyboardInterrupt):
                capture_logical_edit(
                    BundleStore(database), adapter, packet=b"legacy packet", edit=interrupted_edit,
                    idempotency_key=key, expected_parent_sha256=None,
                )
            store = BundleStore(database)
            journal = store.capture_operation(key)
            self.assertTrue(adapter.edit_lease_valid(journal.host_lease_id))
            store.recover_capture(
                key, expected_state="callback_running", old_lease_id=journal.host_lease_id,
                recovery_lease_id=journal.host_lease_id, after_sha=journal.before_artifact_sha256,
                patch_unavailable=True,
            )
            before_events = store.events("workspace")
            before_observations = store.capture_observations(key)
            before_journal = store.capture_operation(key)

            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, adapter, idempotency_key=key)

            self.assertTrue(adapter.edit_lease_valid(journal.host_lease_id))
            self.assertEqual(before_journal, store.capture_operation(key))
            self.assertEqual((), store.capture_recovery_attempts(key))
            self.assertEqual(before_events, store.events("workspace"))
            self.assertEqual(before_observations, store.capture_observations(key))
            self.assertEqual("called\n", marker.read_text())

    def test_legacy_import_rejects_wrong_resource_and_unverified_publication(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import DigestMismatchError
        import uuid

        for defect in ("wrong_resource", "missing_observation", "corrupt_event"):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as directory:
                key = "legacy-recovery-invalid-" + defect
                root, database, marker, store, journal, ticket = self._legacy_published_recovery(
                    directory, key, after_bytes=b"observed recovered bytes",
                )
                journal_before = store.capture_operation(key)
                if defect == "wrong_resource":
                    label, device, inode = ticket.split(":", 2)
                    replacement = f"{uuid.uuid4().hex}:{int(device) + 1}:{inode}"
                    self._execute_sql(
                        database,
                        f"UPDATE bundle_capture_lease SET recovery_lease_id='{replacement}' WHERE idempotency_key='{key}'",
                    )
                elif defect == "missing_observation":
                    self._execute_sql(
                        database,
                        "DROP TRIGGER bundle_capture_observations_no_delete",
                    )
                    self._execute_sql(
                        database,
                        f"DELETE FROM bundle_capture_observations WHERE operation_key='{key}'",
                    )
                else:
                    self._execute_sql(
                        database,
                        "DROP TRIGGER bundle_events_no_update",
                    )
                    self._execute_sql(
                        database,
                        f"UPDATE bundle_events SET payload='{{}}' WHERE stream='workspace' "
                        f"AND idempotency_key='capture-recovery:{key}:1'",
                    )
                lease_before = store.capture_pending_recovery(key)
                class Policy(_TestGitCapturePolicy):
                    def __init__(self): self.file_calls = []
                    def admit_file(self, path, content):
                        self.file_calls.append((path, content))
                        return True

                policy = Policy()
                adapter = GitWorkingTreeCaptureAdapter(
                    root, ("owned.txt",), self._actor, exclusion_policy=policy,
                )
                observation_rows = self._query_sql(
                    database,
                    "SELECT sequence FROM bundle_capture_observations WHERE operation_key=? ORDER BY sequence",
                    (key,),
                )
                event_rows = self._query_sql(
                    database,
                    "SELECT revision,event_type,payload,idempotency_key,event_sha256,parent_sha256 "
                    "FROM bundle_events WHERE stream='workspace' ORDER BY revision",
                )

                with self.assertRaises(DigestMismatchError):
                    reconcile_capture(store, adapter, idempotency_key=key)

                self.assertEqual((), store.capture_recovery_attempts(key))
                self.assertEqual(journal_before, store.capture_operation(key))
                self.assertEqual(
                    observation_rows,
                    self._query_sql(
                        database,
                        "SELECT sequence FROM bundle_capture_observations WHERE operation_key=? ORDER BY sequence",
                        (key,),
                    ),
                )
                self.assertEqual(lease_before, store.capture_pending_recovery(key))
                self.assertEqual(
                    event_rows,
                    self._query_sql(
                        database,
                        "SELECT revision,event_type,payload,idempotency_key,event_sha256,parent_sha256 "
                        "FROM bundle_events WHERE stream='workspace' ORDER BY revision",
                    ),
                )
                self.assertEqual([], policy.file_calls)
                self.assertEqual("called\n", marker.read_text())

    def test_legacy_recovery_rejects_each_malformed_resource_component(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        malformed = (":1:2", "ticket::2", "ticket:1:", "ticket:not-a-device:2", "ticket:1:not-an-inode")
        for index, resource in enumerate(malformed):
            with self.subTest(resource=resource), tempfile.TemporaryDirectory() as directory:
                key = f"legacy-recovery-malformed-resource-{index}"
                root, database, marker, store, journal, _ticket = self._legacy_published_recovery(
                    directory, key, after_bytes=b"observed recovered bytes",
                )
                db = sqlite3.connect(database)
                try:
                    db.execute(
                        "UPDATE bundle_capture_lease SET recovery_lease_id=? WHERE idempotency_key=?",
                        (resource, key),
                    )
                    db.commit()
                finally:
                    db.close()
                before_operation = store.capture_operation(key)
                before_lease = store.capture_pending_recovery(key)
                before_attempts = store.capture_recovery_attempts(key)
                before_observations = store.capture_observations(key)
                before_events = store.events("workspace")
                before_head = store.read_head("workspace")
                policy_reads = []

                class Policy(_TestGitCapturePolicy):
                    def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                    def admit_file(self, path, content):
                        policy_reads.append((path, content))
                        return True

                adapter = GitWorkingTreeCaptureAdapter(
                    root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
                )
                with self.assertRaises(ConcurrentWriteError):
                    reconcile_capture(store, adapter, idempotency_key=key)

                self.assertEqual(before_operation, store.capture_operation(key))
                self.assertEqual(before_lease, store.capture_pending_recovery(key))
                self.assertEqual(before_attempts, store.capture_recovery_attempts(key))
                self.assertEqual(before_observations, store.capture_observations(key))
                self.assertEqual(before_events, store.events("workspace"))
                self.assertEqual(before_head, store.read_head("workspace"))
                self.assertEqual([], policy_reads)
                self.assertEqual("called\n", marker.read_text())

    def test_acquisition_database_failure_restores_reserved_ticket_owner(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-acquire-database-failure"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            self._execute_sql(
                database,
                "CREATE TRIGGER fail_recovery_acquisition BEFORE UPDATE OF phase ON bundle_capture_recovery_attempt "
                "WHEN NEW.phase='acquired' BEGIN SELECT RAISE(IGNORE); END",
            )
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, adapter, idempotency_key=key)
            reserved = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(reserved))
            ticket = reserved[0]
            self.assertEqual("reserved", ticket["phase"])
            self.assertEqual(0, ticket["attempt_row_version"])
            self.assertTrue(adapter.recovery_lease_valid(
                ticket["ticket_id"], ticket["generation"], ticket["owner_nonce"],
            ))
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))
            self.assertEqual("called\n", marker.read_text())

            self._execute_sql(database, "DROP TRIGGER fail_recovery_acquisition")
            self._execute_sql(
                database,
                "CREATE TRIGGER ignore_prepublication_close BEFORE UPDATE OF phase ON bundle_capture_recovery_attempt "
                "WHEN NEW.phase='closed_prepublication' BEGIN SELECT RAISE(IGNORE); END",
            )
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, adapter, idempotency_key=key)
            after_cleanup = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(after_cleanup))
            self.assertEqual("release_pending", after_cleanup[0]["phase"])
            self.assertFalse(adapter.recovery_lease_valid(
                after_cleanup[0]["ticket_id"], after_cleanup[0]["generation"], after_cleanup[0]["owner_nonce"],
            ))
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))
            self.assertEqual("called\n", marker.read_text())

            self._execute_sql(database, "DROP TRIGGER ignore_prepublication_close")
            self.assertTrue(store.release_capture_recovery_attempt(
                key, after_cleanup[0], adapter, published=False,
            ))
            self.assertEqual("closed_prepublication", store.capture_recovery_attempts(key)[0]["phase"])
            completed = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("unknown_after_restart", completed.status)
            attempts = store.capture_recovery_attempts(key)
            self.assertEqual(2, len(attempts))
            self.assertEqual("closed_published", attempts[-1]["phase"])
            self.assertEqual(1, len(store.capture_observations(key)))
            self.assertEqual(1, len(store.events("workspace")))
            self.assertEqual("called\n", marker.read_text())

    def test_recovery_publication_zero_row_update_rolls_back_and_retries_exact_ticket(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-publication-zero-row"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            journal_before = store.capture_operation(key)
            self._execute_sql(
                database,
                "CREATE TRIGGER ignore_recovery_publication BEFORE UPDATE ON bundle_capture_recovery_attempt "
                "WHEN OLD.phase='acquired' AND NEW.phase='release_pending' BEGIN SELECT RAISE(IGNORE); END",
            )
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, adapter, idempotency_key=key)

            acquired = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(acquired))
            self.assertEqual("acquired", acquired[0]["phase"])
            self.assertTrue(adapter.recovery_lease_valid(
                acquired[0]["ticket_id"], acquired[0]["generation"], acquired[0]["owner_nonce"],
            ))
            self.assertEqual(journal_before, store.capture_operation(key))
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))
            self.assertIsNone(store.read_head("workspace"))
            self.assertEqual("called\n", marker.read_text())

            self._execute_sql(database, "DROP TRIGGER ignore_recovery_publication")
            self.assertTrue(adapter.recovery_lease_cleanup_ready(
                acquired[0]["ticket_id"], acquired[0]["generation"], acquired[0]["owner_nonce"],
            ))
            pending = store.mark_capture_recovery_release_pending(key, acquired[0], adapter)
            self.assertTrue(store.release_capture_recovery_attempt(
                key, pending, adapter, published=False,
            ))
            self.assertEqual("closed_prepublication", store.capture_recovery_attempts(key)[0]["phase"])
            result = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("unknown_after_restart", result.status)
            attempts = store.capture_recovery_attempts(key)
            self.assertEqual(2, len(attempts))
            self.assertEqual("closed_prepublication", attempts[0]["phase"])
            self.assertEqual("closed_published", attempts[1]["phase"])
            self.assertEqual(1, len(store.capture_observations(key)))
            self.assertEqual(1, len(store.events("workspace")))
            self.assertEqual("called\n", marker.read_text())

    def test_recovery_does_not_recreate_missing_logical_fence_for_callback_running(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "callback-running-without-logical-fence"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            journal_before = store.capture_operation(key)
            self.assertEqual("callback_running", journal_before.state.value)
            store.release_capture_lease(key)
            self.assertIsNone(store.capture_pending_recovery(key))
            artifacts_before = self._artifact_contents(store)

            class Policy(_TestGitCapturePolicy):
                def __init__(self): self.file_reads = []
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_file(self, path, content):
                    self.file_reads.append((path, content))
                    return True

            policy = Policy()
            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=policy,
            )
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual(journal_before, store.capture_operation(key))
            self.assertIsNone(store.capture_pending_recovery(key))
            self.assertEqual((), store.capture_recovery_attempts(key))
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))
            self.assertIsNone(store.read_head("workspace"))
            self.assertEqual(artifacts_before, self._artifact_contents(store))
            self.assertEqual([], policy.file_reads)
            self.assertEqual("called\n", marker.read_text())

    def test_legacy_import_rejects_missing_capture_operation_without_partial_rows(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "missing-legacy-operation.sqlite3")
            with self.assertRaisesRegex(
                ConcurrentWriteError, r"The capture operation is unavailable for identity validation\."
            ):
                store.import_legacy_capture_recovery_attempt(
                    "missing-legacy-operation", origin_sha256="a" * 64, inventory_sha256="b" * 64,
                )
            self.assertIsNone(store.capture_operation("missing-legacy-operation"))
            self.assertIsNone(store.capture_pending_recovery("missing-legacy-operation"))
            self.assertEqual((), store.capture_recovery_attempts("missing-legacy-operation"))
            self.assertEqual([], self._query_sql(
                store.path,
                "SELECT * FROM bundle_capture_observations WHERE operation_key=?",
                ("missing-legacy-operation",),
            ))

    def test_recovery_reraises_process_interrupt_after_attempt_cleanup(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-process-interruption"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def __init__(self): self.file_reads = []
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_file(self, path, content):
                    self.file_reads.append((path, content))
                    return True

            policy = Policy()

            class InterruptedSnapshot(GitWorkingTreeCaptureAdapter):
                def snapshot_for_policy(self, expected_identity):
                    raise KeyboardInterrupt("synthetic recovery interruption")

            adapter = InterruptedSnapshot(
                root, ("owned.txt",), self._actor, exclusion_policy=policy,
            )
            with self.assertRaisesRegex(KeyboardInterrupt, "synthetic recovery interruption"):
                reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual("callback_running", store.capture_operation(key).state.value)
            attempts = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(attempts))
            self.assertEqual("closed_prepublication", attempts[0]["phase"])
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))
            self.assertIsNone(store.read_head("workspace"))
            self.assertEqual([], policy.file_reads)
            self.assertEqual("called\n", marker.read_text())

    def test_published_recovery_close_rejects_a_row_with_wrong_phase(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "published-recovery-wrong-close-phase"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            self._execute_sql(
                database,
                "CREATE TRIGGER corrupt_retirement_phase AFTER UPDATE OF phase ON bundle_capture_recovery_attempt "
                "WHEN NEW.phase='retirement_proven' BEGIN UPDATE bundle_capture_recovery_attempt "
                "SET phase='reserved' WHERE operation_key=NEW.operation_key AND generation=NEW.generation; END",
            )
            result = reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual("cleanup_pending", result.status)
            operation = store.capture_operation(key)
            self.assertEqual("unknown_after_restart", operation.state.value)
            observations = store.capture_observations(key)
            events = store.events("workspace")
            head = store.read_head("workspace")
            attempts = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(observations))
            self.assertEqual(1, len(events))
            self.assertEqual(events[-1]["event_sha256"], head.digest)
            self.assertEqual("reserved", attempts[0]["phase"])
            self.assertIsNotNone(attempts[0]["published_observation_sequence"])
            self.assertEqual("release_pending", store.capture_pending_recovery(key)[0])
            self.assertFalse(adapter.recovery_lease_valid(
                attempts[0]["ticket_id"], attempts[0]["generation"], attempts[0]["owner_nonce"],
            ))
            self.assertEqual("called\n", marker.read_text())

    def test_retirement_zero_row_update_retries_without_reobserving_or_republishing(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "retirement-zero-row-update"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def __init__(self): self.file_reads = []
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_file(self, path, content):
                    self.file_reads.append((path, content))
                    return True

            policy = Policy()
            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=policy,
            )
            self._execute_sql(
                database,
                "CREATE TRIGGER ignore_recovery_retirement BEFORE UPDATE OF phase ON bundle_capture_recovery_attempt "
                "WHEN NEW.phase='retirement_proven' BEGIN SELECT RAISE(IGNORE); END",
            )
            self._execute_sql(
                database,
                "CREATE TRIGGER ignore_published_close BEFORE UPDATE OF phase ON bundle_capture_recovery_attempt "
                "WHEN NEW.phase='closed_published' BEGIN SELECT RAISE(IGNORE); END",
            )
            first = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("cleanup_pending", first.status)
            attempt = store.capture_recovery_attempts(key)[0]
            self.assertEqual("release_pending", attempt["phase"])
            self.assertIsNotNone(attempt["published_observation_sequence"])
            self.assertFalse(adapter.recovery_lease_valid(
                attempt["ticket_id"], attempt["generation"], attempt["owner_nonce"],
            ))
            journal = store.capture_operation(key)
            observations = store.capture_observations(key)
            events = store.events("workspace")
            head = store.read_head("workspace")
            self.assertEqual(1, len(observations))
            self.assertEqual(1, len(events))
            self.assertEqual("release_pending", store.capture_pending_recovery(key)[0])
            initial_file_reads = tuple(policy.file_reads)
            self.assertEqual(1, len(initial_file_reads))

            self._execute_sql(database, "DROP TRIGGER ignore_recovery_retirement")
            close_retry = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("cleanup_pending", close_retry.status)
            self.assertEqual("unknown_after_restart", store.capture_operation(key).state.value)
            self.assertEqual(observations, store.capture_observations(key))
            self.assertEqual(events, store.events("workspace"))
            self.assertEqual(head, store.read_head("workspace"))
            self.assertEqual(initial_file_reads, tuple(policy.file_reads))
            self._execute_sql(database, "DROP TRIGGER ignore_published_close")
            retry = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("unknown_after_restart", retry.status)
            completed_journal = store.capture_operation(key)
            self.assertEqual("reconciled", completed_journal.state.value)
            self.assertEqual(journal.request_sha256, completed_journal.request_sha256)
            self.assertEqual(journal.after_artifact_sha256, completed_journal.after_artifact_sha256)
            self.assertEqual(observations, store.capture_observations(key))
            self.assertEqual(events, store.events("workspace"))
            self.assertEqual(head, store.read_head("workspace"))
            self.assertEqual("closed_published", store.capture_recovery_attempts(key)[0]["phase"])
            self.assertEqual(initial_file_reads, tuple(policy.file_reads))
            self.assertEqual("called\n", marker.read_text())

    def test_git_cleanup_pending_recovery_reuses_event_and_records_first_cleanup_observation(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, CaptureState, GitWorkingTreeCaptureAdapter,
            capture_logical_edit, reconcile_capture,
        )
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            owned = root / "owned.txt"
            owned.write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            class FirstReleaseFails(GitWorkingTreeCaptureAdapter):
                release_count = 0
                def release_edit_lease(self, lease_id):
                    self.release_count += 1
                    if self.release_count == 1:
                        return False
                    return super().release_edit_lease(lease_id)

            adapter = FirstReleaseFails(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            calls = []

            def edit():
                calls.append("once")
                marker.write_text("called\n")
                owned.write_bytes(b"after")

            committed = capture_logical_edit(
                BundleStore(database), adapter, packet=b"cleanup packet", edit=edit,
                idempotency_key="git-original-cleanup-pending", expected_parent_sha256=None,
            )
            store = BundleStore(database)
            self.assertEqual(CaptureState.CLEANUP_PENDING, committed.state)
            event_before = store.events("workspace")
            head_before = store.read_head("workspace")
            journal_before = store.capture_operation("git-original-cleanup-pending")
            observations_before = store.capture_observations("git-original-cleanup-pending")
            self.assertEqual(1, len(observations_before))
            self.assertEqual("completed", observations_before[0]["category"])

            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, adapter, idempotency_key="git-original-cleanup-pending")
            reserved = store.capture_recovery_attempts("git-original-cleanup-pending")
            self.assertEqual("reserved", reserved[0]["phase"])
            self.assertTrue(adapter.edit_lease_valid(journal_before.host_lease_id))
            self.assertEqual(event_before, store.events("workspace"))
            self.assertEqual(observations_before, store.capture_observations("git-original-cleanup-pending"))

            self.assertTrue(adapter.release_edit_lease(journal_before.host_lease_id))
            result = reconcile_capture(store, adapter, idempotency_key="git-original-cleanup-pending")

            self.assertEqual("committed", result.status)
            self.assertEqual(CaptureState.COMMITTED, store.capture_operation("git-original-cleanup-pending").state)
            self.assertEqual(event_before, store.events("workspace"))
            self.assertEqual(head_before, store.read_head("workspace"))
            observations = store.capture_observations("git-original-cleanup-pending")
            self.assertEqual(2, len(observations))
            self.assertEqual("completed", observations[0]["category"])
            self.assertEqual("cleanup_recovered", observations[1]["category"])
            self.assertEqual(journal_before.after_artifact_sha256, observations[1]["after_artifact_sha256"])
            self.assertEqual(["once"], calls)
            self.assertEqual("called\n", marker.read_text())

    def test_terminal_capture_without_saved_observation_fails_before_workspace_reads(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import DigestMismatchError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "terminal-capture-missing-observation"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            artifact_bytes = self._artifact_contents(store)
            self._execute_sql(
                database,
                "DELETE FROM bundle_capture_observations WHERE operation_key='terminal-capture-missing-observation'",
            )
            self._execute_sql(
                database,
                "UPDATE bundle_capture_operations SET state='unknown_after_restart',after_artifact_sha256=NULL,observation_sequence=0,observation_sha256=NULL WHERE idempotency_key='terminal-capture-missing-observation'",
            )
            journal = store.capture_operation(key)
            self.assertEqual((), store.capture_observations(key))
            policy_calls = []

            class Policy(_TestGitCapturePolicy):
                def identity(self):
                    policy_calls.append("identity")
                    return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_file(self, path, content):
                    policy_calls.append("file")
                    return True

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            with self.assertRaises(DigestMismatchError):
                reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual(journal, store.capture_operation(key))
            self.assertEqual(("active", None), store.capture_pending_recovery(key))
            self.assertEqual(artifact_bytes, self._artifact_contents(store))
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))
            self.assertEqual([], policy_calls)
            self.assertEqual("called\n", marker.read_text())

    def test_failed_acquired_phase_commit_keeps_ticket_for_same_adapter_cleanup(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-acquire-commit-failure"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
            self._execute_sql(
                database,
                "CREATE TRIGGER fail_recovery_acquired BEFORE UPDATE OF phase ON bundle_capture_recovery_attempt "
                "WHEN NEW.phase='acquired' BEGIN SELECT RAISE(ABORT, 'injected acquired commit failure'); END",
            )
            result = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("recovery_required", result.status)
            attempt = store.capture_recovery_attempts(key)[0]
            self.assertEqual("reserved", attempt["phase"])
            self.assertTrue(adapter.recovery_lease_valid(attempt["ticket_id"], attempt["generation"], attempt["owner_nonce"]))
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))
            self.assertEqual("called\n", marker.read_text())

            self._execute_sql(database, "DROP TRIGGER fail_recovery_acquired")
            result = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("recovery_required", result.status)
            attempts = store.capture_recovery_attempts(key)
            self.assertEqual("closed_prepublication", attempts[0]["phase"])
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))

            result = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("unknown_after_restart", result.status)
            self.assertEqual([1, 2], [item["generation"] for item in store.capture_recovery_attempts(key)])
            self.assertEqual(1, len(store.capture_observations(key)))
            self.assertEqual(1, len(store.events("workspace")))
            self.assertEqual("called\n", marker.read_text())

    def test_release_pending_zero_row_update_keeps_the_exact_acquired_ticket(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture,
        )
        from ub_execute.context_bundle.errors import ValidationError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "release-pending-zero-row-update"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            class FailingSnapshot(GitWorkingTreeCaptureAdapter):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, **kwargs)
                    self.fail_snapshot = True
                    self.allow_release = False
                def snapshot_for_policy(self, expected_identity):
                    if self.fail_snapshot:
                        self.fail_snapshot = False
                        raise ValidationError("injected before-publication snapshot failure")
                    return super().snapshot_for_policy(expected_identity)
                def release_recovery_lease(self, ticket_id, generation, owner_nonce):
                    if not self.allow_release:
                        return False
                    return super().release_recovery_lease(ticket_id, generation, owner_nonce)

            adapter = FailingSnapshot(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            self._execute_sql(
                database,
                "CREATE TRIGGER ignore_release_pending BEFORE UPDATE OF phase "
                "ON bundle_capture_recovery_attempt WHEN OLD.phase='acquired' "
                "AND NEW.phase='release_pending' BEGIN SELECT RAISE(IGNORE); END",
            )
            failed = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("recovery_required", failed.status)
            acquired = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(acquired))
            self.assertEqual("acquired", acquired[0]["phase"])
            self.assertTrue(adapter.recovery_lease_valid(
                acquired[0]["ticket_id"], acquired[0]["generation"], acquired[0]["owner_nonce"],
            ))
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))
            self.assertEqual("called\n", marker.read_text())

            self._execute_sql(database, "DROP TRIGGER ignore_release_pending")
            pending = store.mark_capture_recovery_release_pending(key, acquired[0], adapter)
            self.assertEqual("release_pending", pending["phase"])
            self.assertFalse(store.release_capture_recovery_attempt(
                key, pending, adapter, published=False,
            ))
            self.assertEqual("release_pending", store.capture_recovery_attempts(key)[0]["phase"])
            adapter.allow_release = True
            self.assertTrue(store.release_capture_recovery_attempt(
                key, pending, adapter, published=False,
            ))
            self.assertEqual("closed_prepublication", store.capture_recovery_attempts(key)[0]["phase"])

            retried = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("unknown_after_restart", retried.status)
            self.assertEqual([1, 2], [item["generation"] for item in store.capture_recovery_attempts(key)])
            self.assertEqual(1, len(store.capture_observations(key)))
            self.assertEqual(1, len(store.events("workspace")))
            self.assertEqual("called\n", marker.read_text())

    def test_child_death_inside_acquired_transaction_reuses_reserved_ticket(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            ticket_path = Path(directory) / "ticket.txt"
            callback_marker = Path(directory) / "callback-count.txt"
            key = "recovery-process-death-under-writer-gate"
            self._leave_interrupted_git_capture(root, database, key, callback_marker, b"partial after")
            source_path = Path(__file__).resolve().parents[1] / "src"
            environment = {**os.environ, "PYTHONPATH": os.pathsep.join((str(source_path), os.environ["UB_P0_CONTEXT_DEPS"]))}
            child = (
                "import os,sys; from pathlib import Path; "
                "from ub_execute.context_bundle.capture import CapturePolicyIdentity,GitWorkingTreeCaptureAdapter,reconcile_capture; "
                "from ub_execute.context_bundle.storage import BundleStore; "
                "P=type('P',(),{'identity':lambda s:CapturePolicyIdentity('recovery-policy','v1','c'*64),'admit_paths':lambda s,p:True,'admit_packet':lambda s,p:True,'admit_file':lambda s,p,c:True}); "
                "exec(\"def exit_after(self,t,g,n):\\n super(ExitAfterAcquire,self).acquire_recovery_lease(t,g,n)\\n Path(sys.argv[3]).write_text(t)\\n os._exit(79)\\nExitAfterAcquire=type('ExitAfterAcquire',(GitWorkingTreeCaptureAdapter,),{'acquire_recovery_lease':exit_after})\"); "
                "a=ExitAfterAcquire(Path(sys.argv[1]),('owned.txt',),lambda:{'principal_id':'operator','issuer':'local'},exclusion_policy=P()); "
                "reconcile_capture(BundleStore(sys.argv[2]),a,idempotency_key=sys.argv[4])"
            )
            child_result = subprocess.run(
                [sys.executable, "-B", "-c", child, str(root), str(database), str(ticket_path), key],
                env=environment, capture_output=True, text=True,
            )
            self.assertEqual(79, child_result.returncode, child_result.stderr or child_result.stdout)
            store = BundleStore(database)
            attempts = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(attempts))
            self.assertEqual("reserved", attempts[0]["phase"])
            self.assertEqual(attempts[0]["ticket_id"], ticket_path.read_text())
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
            recovered = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("unknown_after_restart", recovered.status)
            final_attempts = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(final_attempts))
            self.assertEqual(attempts[0]["ticket_id"], final_attempts[0]["ticket_id"])
            self.assertEqual("closed_published", final_attempts[0]["phase"])
            self.assertEqual(1, len(store.capture_observations(key)))
            self.assertEqual(1, len(store.events("workspace")))
            self.assertEqual("called\n", callback_marker.read_text())

    def test_recovery_finalize_commit_failure_reuses_published_attempt(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-finalize-commit-failure"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
            self._execute_sql(
                database,
                "CREATE TRIGGER fail_recovery_finalize BEFORE UPDATE OF phase ON bundle_capture_recovery_attempt "
                "WHEN NEW.phase='closed_published' BEGIN SELECT RAISE(ABORT, 'injected finalize failure'); END",
            )
            failed = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("recovery_required", failed.status)
            first = store.capture_recovery_attempts(key)[0]
            self.assertEqual("retirement_proven", first["phase"])
            self.assertIsNotNone(first["published_observation_sequence"])
            self.assertEqual(1, len(store.capture_observations(key)))
            self.assertEqual(1, len(store.events("workspace")))
            event_before = store.events("workspace")
            observations_before = store.capture_observations(key)
            self.assertEqual("called\n", marker.read_text())

            self._execute_sql(database, "DROP TRIGGER fail_recovery_finalize")
            fresh = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor)
            recovered = reconcile_capture(store, fresh, idempotency_key=key)
            self.assertEqual("unknown_after_restart", recovered.status)
            self.assertEqual("closed_published", store.capture_recovery_attempts(key)[0]["phase"])
            self.assertEqual(observations_before, store.capture_observations(key))
            self.assertEqual(event_before, store.events("workspace"))
            self.assertEqual("called\n", marker.read_text())

    def test_live_original_git_lock_blocks_recovery_before_file_reads(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-live-original-owner"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                file_reads = []
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_file(self, path, content):
                    self.file_reads.append(path)
                    return True

            policy = Policy()
            original_owner = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=policy)
            live_lease = original_owner.acquire_edit_lease("still-running-original-edit")
            recovering = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=policy)
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, recovering, idempotency_key=key)
            attempt = store.capture_recovery_attempts(key)[0]
            self.assertEqual("reserved", attempt["phase"])
            self.assertEqual([], policy.file_reads)
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))
            self.assertEqual("called\n", marker.read_text())

            self.assertTrue(original_owner.release_edit_lease(live_lease))
            result = reconcile_capture(store, recovering, idempotency_key=key)
            self.assertEqual("unknown_after_restart", result.status)
            self.assertEqual(1, len(store.capture_observations(key)))
            self.assertEqual(1, len(store.events("workspace")))
            self.assertEqual("called\n", marker.read_text())

    def test_stale_reserved_recovery_caller_cannot_publish_after_takeover(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-stale-reserved-caller"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            reserved = threading.Event()
            resume = threading.Event()
            original_reserve = store.reserve_capture_recovery_attempt
            def paused_reserve(*args, **kwargs):
                attempt = original_reserve(*args, **kwargs)
                reserved.set()
                if not resume.wait(5):
                    raise TimeoutError("The stale caller fixture did not resume.")
                return attempt
            store.reserve_capture_recovery_attempt = paused_reserve
            stale_errors = []

            def stale_call():
                adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
                try:
                    reconcile_capture(store, adapter, idempotency_key=key)
                except Exception as exc:
                    stale_errors.append(exc)

            stale_thread = threading.Thread(target=stale_call)
            stale_thread.start()
            self.assertTrue(reserved.wait(5))
            winner = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
            result = reconcile_capture(BundleStore(database), winner, idempotency_key=key)
            self.assertEqual("unknown_after_restart", result.status)
            resume.set()
            stale_thread.join(5)
            self.assertFalse(stale_thread.is_alive())
            self.assertEqual(1, len(stale_errors))
            self.assertIsInstance(stale_errors[0], ConcurrentWriteError)
            self.assertEqual(1, len(store.capture_observations(key)))
            self.assertEqual(1, len(store.events("workspace")))
            self.assertEqual("called\n", marker.read_text())

    def test_published_cleanup_proof_cannot_finalize_another_adapters_held_lock(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-published-release-race"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            class FalseOnceRelease(GitWorkingTreeCaptureAdapter):
                false_once = True
                def release_recovery_lease(self, ticket_id, generation, owner_nonce):
                    released = super().release_recovery_lease(ticket_id, generation, owner_nonce)
                    if released and self.false_once:
                        self.false_once = False
                        return False
                    return released

            first = FalseOnceRelease(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
            published = reconcile_capture(store, first, idempotency_key=key)
            self.assertEqual("cleanup_pending", published.status)
            original_events = store.events("workspace")
            original_observations = store.capture_observations(key)
            self.assertEqual(1, len(original_events))
            self.assertEqual(1, len(original_observations))
            published_attempt = store.capture_recovery_attempts(key)[0]
            with self.assertRaises(ConcurrentWriteError):
                store.mark_capture_recovery_release_pending(key, published_attempt, first)
            self.assertEqual((published_attempt,), store.capture_recovery_attempts(key))
            self.assertEqual(original_events, store.events("workspace"))
            self.assertEqual(original_observations, store.capture_observations(key))

            first_at_finalize = threading.Event()
            allow_first_finalize = threading.Event()
            second_holds_proof = threading.Event()
            allow_second_proof = threading.Event()
            first_status = []
            second_status = []
            first_store = BundleStore(database)
            original_finish = first_store.finish_capture_reconciliation

            def pause_first_finalize(*args, **kwargs):
                first_at_finalize.set()
                if not allow_first_finalize.wait(5):
                    raise TimeoutError("The first recovery did not resume.")
                return original_finish(*args, **kwargs)

            first_store.finish_capture_reconciliation = pause_first_finalize

            def finish_first():
                adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor)
                first_status.append(reconcile_capture(first_store, adapter, idempotency_key=key).status)

            class PausedProofAdapter(GitWorkingTreeCaptureAdapter):
                def acquire_recovery_lease(self, ticket_id, generation, owner_nonce):
                    result = super().acquire_recovery_lease(ticket_id, generation, owner_nonce)
                    second_holds_proof.set()
                    if not allow_second_proof.wait(5):
                        raise TimeoutError("The second proof owner did not resume.")
                    return result

            def finish_second():
                adapter = PausedProofAdapter(root, ("owned.txt",), self._actor)
                second_status.append(reconcile_capture(BundleStore(database), adapter, idempotency_key=key).status)

            first_thread = threading.Thread(target=finish_first)
            first_thread.start()
            self.assertTrue(first_at_finalize.wait(5))
            second_thread = threading.Thread(target=finish_second)
            second_thread.start()
            self.assertTrue(second_holds_proof.wait(5))
            allow_first_finalize.set()
            time.sleep(0.05)
            self.assertTrue(first_thread.is_alive())
            allow_second_proof.set()
            first_thread.join(5)
            second_thread.join(5)
            self.assertFalse(first_thread.is_alive())
            self.assertFalse(second_thread.is_alive())
            self.assertEqual(["cleanup_pending"], first_status)
            self.assertEqual(["unknown_after_restart"], second_status)
            self.assertEqual("closed_published", store.capture_recovery_attempts(key)[0]["phase"])
            self.assertEqual(original_observations, store.capture_observations(key))
            self.assertEqual(original_events, store.events("workspace"))
            self.assertEqual("called\n", marker.read_text())

    def test_recovery_rejects_missing_mismatched_and_denied_policy_before_storage(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, CapturePolicyDenied, GitWorkingTreeCaptureAdapter, reconcile_capture,
        )
        from ub_execute.context_bundle.storage import BundleStore

        class Policy(_TestGitCapturePolicy):
            def __init__(self, policy_id="recovery-policy", *, paths_allowed=True, file_allowed=True, packet_error=False):
                self.policy_id = policy_id
                self.paths_allowed = paths_allowed
                self.file_allowed = file_allowed
                self.packet_error = packet_error
                self.path_calls = []
                self.file_calls = []
            def identity(self): return CapturePolicyIdentity(self.policy_id, "v1", "c" * 64)
            def admit_paths(self, paths):
                self.path_calls.append(paths)
                return self.paths_allowed
            def admit_packet(self, packet):
                if self.packet_error:
                    raise ValidationError("safe fixture provider error")
                return True
            def admit_file(self, path, content):
                self.file_calls.append((path, content))
                return self.file_allowed

        sentinel = b"DENIED-SYNTHETIC-RECOVERY-CONTENT"
        cases = ("missing", "mismatched", "denied_paths", "denied_file", "no_identity_provider", "invalid_identity", "packet_provider_error")
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            for case in cases:
                with self.subTest(case=case), tempfile.TemporaryDirectory(dir=base) as case_directory:
                    root = Path(case_directory) / "repo"
                    root.mkdir()
                    self._git_root(root)
                    (root / "owned.txt").write_bytes(b"safe before")
                    database = root / "context.sqlite3"
                    marker = Path(case_directory) / "callback-count.txt"
                    key = "recovery-policy-" + case
                    environment = self._leave_interrupted_git_capture(root, database, key, marker, sentinel)
                    store = BundleStore(database)
                    journal_before = store.capture_operation(key)
                    contents_before = self._artifact_contents(store)
                    packet_reads = []
                    original_read = store.read_artifact
                    def track_read(digest):
                        if digest == journal_before.packet_artifact_sha256:
                            packet_reads.append(digest)
                        return original_read(digest)
                    store.read_artifact = track_read
                    self.assertEqual("callback_running", journal_before.state.value)

                    if case == "missing":
                        recovery_policy = None
                    elif case == "mismatched":
                        recovery_policy = Policy("different-policy")
                    elif case == "denied_paths":
                        recovery_policy = Policy(paths_allowed=False)
                    elif case == "packet_provider_error":
                        recovery_policy = Policy(packet_error=True)
                    else:
                        recovery_policy = Policy(file_allowed=False)
                    adapter = GitWorkingTreeCaptureAdapter(
                        root, ("owned.txt",), self._actor, exclusion_policy=recovery_policy,
                    )
                    if case == "no_identity_provider":
                        adapter.capture_policy_identity = None
                    elif case == "invalid_identity":
                        adapter.capture_policy_identity = lambda: {"policy_id": "recovery-policy"}
                    with self.assertRaises(CapturePolicyDenied):
                        reconcile_capture(store, adapter, idempotency_key=key)

                    self.assertEqual(
                        {"policy_id": "recovery-policy", "version": "v1", "policy_sha256": "c" * 64},
                        dict(getattr(journal_before, "capture_policy", {})),
                    )
                    self.assertEqual(journal_before, store.capture_operation(key))
                    self.assertEqual(contents_before, self._artifact_contents(store))
                    self.assertFalse(any(sentinel in content for content in self._artifact_contents(store)))
                    self.assertEqual((), store.capture_observations(key))
                    self.assertEqual([], store.events("workspace"))
                    self.assertEqual("called\n", marker.read_text())
                    if case in {"missing", "mismatched", "denied_paths", "no_identity_provider", "invalid_identity"}:
                        self.assertEqual([], getattr(recovery_policy, "file_calls", []))
                        self.assertEqual([], packet_reads)
                    elif case == "packet_provider_error":
                        self.assertEqual([], recovery_policy.file_calls)
                        self.assertEqual([journal_before.packet_artifact_sha256], packet_reads)
                    else:
                        self.assertEqual([("owned.txt", sentinel)], recovery_policy.file_calls)
                        self.assertEqual([journal_before.packet_artifact_sha256], packet_reads)
                        probe = GitWorkingTreeCaptureAdapter(
                            root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
                        )
                        probe_lease = probe.acquire_edit_lease("policy-denial-release-check")
                        self.assertTrue(probe.release_edit_lease(probe_lease))

    def test_recovery_rejects_malformed_persisted_policy_before_packet_read(self):
        from ub_execute.context_bundle.capture import CapturePolicyDenied, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.storage import BundleStore

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"safe before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "malformed-saved-policy"
            self._leave_interrupted_git_capture(root, database, key, marker, b"safe after")
            store = BundleStore(database)
            malformed = json.dumps({"policy_id": "", "version": "v1", "policy_sha256": "c" * 64})
            db = sqlite3.connect(database)
            try:
                db.execute(
                    "UPDATE bundle_capture_operations SET capture_policy_json=? WHERE idempotency_key=?",
                    (malformed, key),
                )
                db.commit()
            finally:
                db.close()
            before = store.capture_operation(key)
            saved_artifacts = self._artifact_contents(store)
            packet_reads = []
            original_read = store.read_artifact

            def track_packet_read(digest):
                if digest == before.packet_artifact_sha256:
                    packet_reads.append(digest)
                return original_read(digest)

            store.read_artifact = track_packet_read

            class Policy(_TestGitCapturePolicy):
                def identity(self):
                    from ub_execute.context_bundle.capture import CapturePolicyIdentity
                    return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
            with self.assertRaises(CapturePolicyDenied):
                reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual([], packet_reads)
            self.assertEqual(before, store.capture_operation(key))
            self.assertEqual(saved_artifacts, self._artifact_contents(store))
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual([], store.events("workspace"))
            self.assertEqual(("active", None), store.capture_pending_recovery(key))
            probe = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
            lease = probe.acquire_edit_lease("malformed-policy-release-check")
            self.assertTrue(probe.release_edit_lease(lease))

    def test_git_snapshot_rejects_policy_identity_change_before_journaling(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, CapturePolicyDenied, GitWorkingTreeCaptureAdapter, capture_logical_edit
        from ub_execute.context_bundle.storage import BundleStore

        class ChangingPolicy(_TestGitCapturePolicy):
            changed = False

            def identity(self):
                policy_id = "changed-policy" if self.changed else "stable-policy"
                return CapturePolicyIdentity(policy_id, "v1", "d" * 64)

            def admit_file(self, path, content):
                self.changed = True
                return True

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"safe before")
            store = BundleStore(root / "context.sqlite3")
            policy = ChangingPolicy()
            adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=policy)

            with self.assertRaises(CapturePolicyDenied):
                capture_logical_edit(
                    store, adapter, packet={"op": "policy-change"},
                    edit=lambda: self.fail("A changed capture policy must block before the callback."),
                    idempotency_key="changed-policy-snapshot", expected_parent_sha256=None,
                )

            self.assertEqual("safe before", (root / "owned.txt").read_text())
            self.assertIsNone(store.capture_operation("changed-policy-snapshot"))
            self.assertEqual((), self._artifact_contents(store))
            self.assertEqual([], store.events("workspace"))
            probe = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=_TestGitCapturePolicy())
            lease = probe.acquire_edit_lease("changed-policy-release-check")
            self.assertTrue(probe.release_edit_lease(lease))

    def test_recovery_prepublication_failures_release_lock_and_allow_exact_retry(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture,
        )
        from ub_execute.context_bundle.storage import BundleStore

        for failure_point in ("artifact_read", "snapshot", "snapshot_validation", "publication"):
            with self.subTest(failure_point=failure_point), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "repo"
                root.mkdir()
                self._git_root(root)
                (root / "owned.txt").write_bytes(b"safe before")
                database = root / "context.sqlite3"
                marker = Path(directory) / "callback-count.txt"
                key = "recovery-failure-" + failure_point
                self._leave_interrupted_git_capture(root, database, key, marker, b"safe after")
                store = BundleStore(database)
                journal_before = store.capture_operation(key)
                contents_before = self._artifact_contents(store)
                original_read = store.read_artifact

                class TrackingAdapter(GitWorkingTreeCaptureAdapter):
                    def __init__(self, *args, **kwargs):
                        super().__init__(*args, **kwargs)
                        self.last_lease = None
                        self.fail_snapshot = failure_point in {"snapshot", "snapshot_validation"}
                    def acquire_edit_lease(self, operation_id):
                        self.last_lease = super().acquire_edit_lease(operation_id)
                        return self.last_lease
                    def acquire_recovery_lease(self, ticket_id, generation, owner_nonce):
                        self.last_lease = super().acquire_recovery_lease(ticket_id, generation, owner_nonce)
                        return self.last_lease
                    def snapshot_for_policy(self, expected_identity):
                        if self.fail_snapshot:
                            self.fail_snapshot = False
                            if failure_point == "snapshot_validation":
                                raise ValidationError("injected invalid recovery snapshot")
                            raise RuntimeError("injected snapshot failure")
                        return super().snapshot_for_policy(expected_identity)
                    def snapshot(self):
                        if self.fail_snapshot:
                            self.fail_snapshot = False
                            if failure_point == "snapshot_validation":
                                raise ValidationError("injected invalid recovery snapshot")
                            raise RuntimeError("injected snapshot failure")
                        return super().snapshot()

                class Policy(_TestGitCapturePolicy):
                    def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

                adapter = TrackingAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
                trigger = None
                if failure_point == "artifact_read":
                    def fail_before_read(digest):
                        if digest == journal_before.before_artifact_sha256:
                            raise OSError("injected saved artifact read failure")
                        return original_read(digest)
                    store.read_artifact = fail_before_read
                elif failure_point == "publication":
                    self._execute_sql(
                        database,
                        "CREATE TRIGGER fail_recovery_observation BEFORE INSERT ON bundle_capture_observations "
                        "BEGIN SELECT RAISE(ABORT, 'injected recovery publication failure'); END",
                    )
                    trigger = True

                failed = reconcile_capture(store, adapter, idempotency_key=key)
                self.assertEqual("recovery_required", failed.status)
                if failure_point == "artifact_read":
                    self.assertIsNone(adapter.last_lease)
                else:
                    self.assertTrue(adapter.last_lease)
                    self.assertFalse(adapter.edit_lease_valid(adapter.last_lease))
                self.assertEqual(journal_before, store.capture_operation(key))
                if failure_point != "publication":
                    self.assertEqual(contents_before, self._artifact_contents(store))
                self.assertEqual((), store.capture_observations(key))
                self.assertEqual([], store.events("workspace"))
                self.assertEqual(("active", None), store.capture_pending_recovery(key))

                store.read_artifact = original_read
                if trigger:
                    self._execute_sql(database, "DROP TRIGGER fail_recovery_observation")
                retried = reconcile_capture(store, adapter, idempotency_key=key)
                self.assertEqual("unknown_after_restart", retried.status)
                self.assertEqual("called\n", marker.read_text())
                self.assertEqual(1, len(store.capture_observations(key)))
                self.assertEqual(1, len(store.events("workspace")))

    def test_recovery_validation_error_before_observation_is_not_reclassified_as_recovery_required(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ValidationError

        with tempfile.TemporaryDirectory() as directory:
            key = "recovery-reservation-validation-failure"
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            journal_before = store.capture_operation(key)
            observations_before = store.capture_observations(key)
            events_before = store.events("workspace")

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_file(self, path, content):
                    raise AssertionError("reservation validation must precede current-file observation")

            class RejectReservationProbe(GitWorkingTreeCaptureAdapter):
                def recovery_lease_valid(self, ticket_id, generation, owner_nonce):
                    raise ValidationError("injected recovery reservation validation error")

            adapter = RejectReservationProbe(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            with self.assertRaises(ValidationError):
                reconcile_capture(store, adapter, idempotency_key=key)

            attempts = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(attempts))
            self.assertEqual("reserved", attempts[0]["phase"])
            self.assertEqual(journal_before, store.capture_operation(key))
            self.assertEqual(observations_before, store.capture_observations(key))
            self.assertEqual(events_before, store.events("workspace"))
            self.assertIsNone(store.read_head("workspace"))
            self.assertEqual("called\n", marker.read_text())

    def test_recovery_generation_rejects_stale_journal_before_acquire_and_cleanup(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError, ValidationError

        for boundary in ("acquire", "cleanup"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as directory:
                key = "recovery-stale-journal-" + boundary
                root = Path(directory) / "repo"
                root.mkdir()
                self._git_root(root)
                (root / "owned.txt").write_bytes(b"before")
                database = root / "context.sqlite3"
                marker = Path(directory) / "callback-count.txt"
                self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
                store = BundleStore(database)

                class Policy(_TestGitCapturePolicy):
                    def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

                class ProbeAdapter(GitWorkingTreeCaptureAdapter):
                    def __init__(self, *args, **kwargs):
                        super().__init__(*args, **kwargs)
                        self.reject_reservation_probe = True
                        self.acquire_calls = 0
                    def recovery_lease_valid(self, ticket_id, generation, owner_nonce):
                        if self.reject_reservation_probe:
                            self.reject_reservation_probe = False
                            raise ValidationError("injected reservation validation failure")
                        return super().recovery_lease_valid(ticket_id, generation, owner_nonce)
                    def acquire_recovery_lease(self, ticket_id, generation, owner_nonce):
                        self.acquire_calls += 1
                        return super().acquire_recovery_lease(ticket_id, generation, owner_nonce)

                adapter = ProbeAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
                with self.assertRaises(ValidationError):
                    reconcile_capture(store, adapter, idempotency_key=key)
                reserved = store.capture_recovery_attempts(key)[0]
                self.assertEqual("reserved", reserved["phase"])
                operation_before = store.capture_operation(key)
                journal_version_before = self._query_sql(
                    database,
                    "SELECT journal_version FROM bundle_capture_operations WHERE idempotency_key=?",
                    (key,),
                )[0][0]
                observations_before = store.capture_observations(key)
                events_before = store.events("workspace")

                if boundary == "acquire":
                    changed_after = store.put_artifact(b"captured lease loss", "application/octet-stream")
                    store.observe_capture(
                        key, expected_state="callback_running", next_state="incomplete",
                        after_sha=changed_after, category="lease_lost",
                        policy_identity=Policy().identity().__dict__,
                    )
                    operation_after_observation = store.capture_operation(key)
                    journal_version_after = self._query_sql(
                        database,
                        "SELECT journal_version FROM bundle_capture_operations WHERE idempotency_key=?",
                        (key,),
                    )[0][0]
                    observations_after_observation = store.capture_observations(key)
                    with self.assertRaises(ConcurrentWriteError):
                        store.acquire_capture_recovery_attempt(key, reserved, adapter)
                    self.assertEqual(0, adapter.acquire_calls)
                    self.assertEqual(reserved, store.capture_recovery_attempts(key)[0])
                else:
                    acquired = store.acquire_capture_recovery_attempt(key, reserved, adapter)
                    self.assertEqual(1, adapter.acquire_calls)
                    changed_after = store.put_artifact(b"captured lease loss", "application/octet-stream")
                    store.observe_capture(
                        key, expected_state="callback_running", next_state="incomplete",
                        after_sha=changed_after, category="lease_lost",
                        policy_identity=Policy().identity().__dict__,
                    )
                    operation_after_observation = store.capture_operation(key)
                    journal_version_after = self._query_sql(
                        database,
                        "SELECT journal_version FROM bundle_capture_operations WHERE idempotency_key=?",
                        (key,),
                    )[0][0]
                    observations_after_observation = store.capture_observations(key)
                    self.assertTrue(adapter.mark_recovery_cleanup_ready(
                        acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
                    ))
                    with self.assertRaises(ConcurrentWriteError):
                        store.mark_capture_recovery_release_pending(key, acquired, adapter)
                    self.assertEqual(acquired, store.capture_recovery_attempts(key)[0])
                    self.assertTrue(adapter.recovery_lease_valid(
                        acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
                    ))
                    self.assertTrue(adapter.release_recovery_lease(
                        acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
                    ))

                self.assertEqual("incomplete", store.capture_operation(key).state.value)
                self.assertGreater(journal_version_after, journal_version_before)
                self.assertEqual(len(observations_before) + 1, len(observations_after_observation))
                self.assertEqual(observations_after_observation, store.capture_observations(key))
                self.assertEqual(events_before, store.events("workspace"))
                self.assertEqual("called\n", marker.read_text())

    def test_recovery_release_false_report_after_underlying_unlock_keeps_published_fence(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture,
        )
        from ub_execute.context_bundle.storage import BundleStore

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"safe before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "recovery-release-failure"
            self._leave_interrupted_git_capture(root, database, key, marker, b"safe after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            class ReleaseReportedFailed(GitWorkingTreeCaptureAdapter):
                def __init__(self, *args, **kwargs):
                    super().__init__(*args, **kwargs)
                    self.fail_recovery_release_once = True
                    self.recovery_leases = set()
                def acquire_edit_lease(self, operation_id):
                    lease_id = super().acquire_edit_lease(operation_id)
                    if operation_id.startswith("recovery:"):
                        self.recovery_leases.add(lease_id)
                    return lease_id
                def acquire_recovery_lease(self, ticket_id, generation, owner_nonce):
                    lease_id = super().acquire_recovery_lease(ticket_id, generation, owner_nonce)
                    self.recovery_leases.add(lease_id)
                    return lease_id
                def release_edit_lease(self, lease_id):
                    released = super().release_edit_lease(lease_id)
                    if lease_id in self.recovery_leases and self.fail_recovery_release_once:
                        self.fail_recovery_release_once = False
                        return False
                    return released

            adapter = ReleaseReportedFailed(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
            first = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("cleanup_pending", first.status)
            saved = store.capture_operation(key)
            self.assertEqual("unknown_after_restart", saved.state.value)
            self.assertEqual(("release_pending", store.capture_pending_recovery(key)[1]), store.capture_pending_recovery(key))
            saved_events = store.events("workspace")
            saved_observations = store.capture_observations(key)
            self.assertEqual(1, len(saved_events))
            self.assertEqual(1, len(saved_observations))

            # Cleanup reads the exact saved observation; it does not need a new
            # policy admission or workspace snapshot and cannot replay the edit.
            fresh_without_policy = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor)
            second = reconcile_capture(store, fresh_without_policy, idempotency_key=key)
            self.assertEqual("unknown_after_restart", second.status)
            self.assertEqual("reconciled", store.capture_operation(key).state.value)
            self.assertEqual(saved_events, store.events("workspace"))
            self.assertEqual(saved_observations, store.capture_observations(key))
            self.assertEqual("called\n", marker.read_text())

    def test_real_git_lock_stays_held_after_unconfirmed_release(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError
        from ub_execute.context_bundle.storage import BundleStore

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "held-recovery-release"
            self._leave_interrupted_git_capture(root, database, key, marker, b"safe after")
            store = BundleStore(database)

            class HoldingReleaseAdapter(GitWorkingTreeCaptureAdapter):
                hold_release = True
                recovery_leases = set()
                def acquire_edit_lease(self, operation_id):
                    lease_id = super().acquire_edit_lease(operation_id)
                    if operation_id.startswith("recovery:"):
                        self.recovery_leases.add(lease_id)
                    return lease_id
                def acquire_recovery_lease(self, ticket_id, generation, owner_nonce):
                    lease_id = super().acquire_recovery_lease(ticket_id, generation, owner_nonce)
                    self.recovery_leases.add(lease_id)
                    return lease_id
                def release_edit_lease(self, lease_id):
                    if lease_id in self.recovery_leases and self.hold_release:
                        return False
                    return super().release_edit_lease(lease_id)

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = HoldingReleaseAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
            first = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("cleanup_pending", first.status)
            events = store.events("workspace")
            observations = store.capture_observations(key)
            head = store.read_head("workspace")
            self.assertEqual(1, len(events))

            blocked = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("cleanup_pending", blocked.status)
            self.assertEqual(events, store.events("workspace"))
            self.assertEqual(observations, store.capture_observations(key))
            self.assertEqual(head, store.read_head("workspace"))
            self.assertEqual("called\n", marker.read_text())

            competing = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
            with self.assertRaises(ConcurrentWriteError):
                competing.acquire_edit_lease("must-not-pass-held-lock")

            adapter.hold_release = False
            completed = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("unknown_after_restart", completed.status)
            self.assertEqual(events, store.events("workspace"))
            self.assertEqual(observations, store.capture_observations(key))
            self.assertEqual(head, store.read_head("workspace"))
            self.assertEqual("called\n", marker.read_text())
            probe = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), self._actor, exclusion_policy=Policy())
            lease_id = probe.acquire_edit_lease("after-held-lock-release")
            self.assertTrue(probe.release_edit_lease(lease_id))

    def _actor(self):
        return {"principal_id": "host:test", "issuer": "fixture"}

    def test_json_text_uses_exact_utf8_input_limit(self):
        from ub_execute.context_bundle.identity import MAX_JSON_BYTES, parse_json_strict

        exact = '"' + ("x" * (MAX_JSON_BYTES - 2)) + '"'
        self.assertEqual(MAX_JSON_BYTES, len(exact.encode("utf-8")))
        self.assertEqual("x" * (MAX_JSON_BYTES - 2), parse_json_strict(exact))
        with self.assertRaises(ValidationError):
            parse_json_strict(exact[:-1] + 'x"')

    def test_freeze_json_uses_exact_jcs_bytes_and_object_depth(self):
        from ub_execute.context_bundle.identity import (
            MAX_JSON_BYTES, MAX_JSON_DEPTH, canonical_json, freeze_json, parse_json_strict,
        )

        exact_text = '"' * ((MAX_JSON_BYTES - 2) // 2)
        exact_jcs_size = 2 * len(exact_text) + 2
        self.assertEqual(MAX_JSON_BYTES, exact_jcs_size)
        self.assertEqual(exact_text, freeze_json(exact_text))
        with self.assertRaises(ValidationError):
            freeze_json(exact_text + '"')

        nested = None
        for _ in range(MAX_JSON_DEPTH):
            nested = {"x": nested}
        depth = 0
        cursor = nested
        while isinstance(cursor, dict):
            depth += 1
            cursor = cursor["x"]
        self.assertEqual(MAX_JSON_DEPTH, depth)
        freeze_json(nested)
        valid_object = canonical_json(nested)
        self.assertEqual(nested, parse_json_strict(valid_object))
        with self.assertRaises(ValidationError):
            parse_json_strict(b'{"x":' + valid_object + b"}")
        with self.assertRaises(ValidationError):
            freeze_json({"x": nested})

        array = None
        for _ in range(MAX_JSON_DEPTH):
            array = [array]
        self.assertEqual(array, parse_json_strict(canonical_json(array)))
        with self.assertRaises(ValidationError):
            parse_json_strict(b"[" + canonical_json(array) + b"]")

    def test_canonical_json_preflights_oversize_values_before_encoding(self):
        import rfc8785
        from ub_execute.context_bundle.identity import MAX_JSON_BYTES, canonical_json

        number_count = MAX_JSON_BYTES // 2
        object_value = {"": 0, "a": "x" * (MAX_JSON_BYTES - 12)}
        self.assertEqual(MAX_JSON_BYTES + 1, MAX_JSON_BYTES - 1 + 2)
        self.assertEqual(MAX_JSON_BYTES + 1, 2 * number_count + 1)
        self.assertEqual(MAX_JSON_BYTES + 1, len("{\"\":0,\"a\":\"") + (MAX_JSON_BYTES - 12) + 2)

        class EncodingProbe(str):
            encode_calls = 0
            def encode(self, encoding="utf-8", errors="strict"):
                type(self).encode_calls += 1
                return super().encode(encoding, errors)

        cases = (
            ("integer array", lambda: [0] * number_count),
            ("float array", lambda: [0.0] * number_count),
            ("object", lambda: object_value),
        )
        with patch("rfc8785.dumps", wraps=rfc8785.dumps) as serializer:
            for label, make_value in cases:
                with self.subTest(label=label), self.assertRaises(ValidationError):
                    canonical_json(make_value())
            serializer.assert_not_called()

        oversized = EncodingProbe("x" * (MAX_JSON_BYTES + 1))
        with self.assertRaises(ValidationError):
            canonical_json(oversized)
        self.assertEqual(0, EncodingProbe.encode_calls)

        unicode_text = "é" * (MAX_JSON_BYTES // 2 + 1)
        with patch("rfc8785.dumps", wraps=rfc8785.dumps) as serializer:
            with self.assertRaises(ValidationError):
                canonical_json(unicode_text)
            serializer.assert_not_called()

    def test_strict_parser_uses_input_bytes_not_number_estimates(self):
        from ub_execute.context_bundle.identity import MAX_JSON_BYTES, parse_json_strict

        count = 70_000
        raw = ("[" + ",".join("0" for _ in range(count)) + "]").encode("ascii")
        self.assertLess(len(raw), MAX_JSON_BYTES)
        self.assertEqual(count, len(parse_json_strict(raw)))

    def test_classification_source_shape_reaches_typed_public_validator(self):
        from ub_execute.context_bundle.identity import RecordRef, classification_target_sha256_for

        target = RecordRef("AC-1", 1, "acceptance_criterion", 1, "a" * 64)
        for references in ("", "not-a-reference", ("not-a-reference",)):
            with self.subTest(references=references), self.assertRaises(ValidationError):
                classification_target_sha256_for(target, references, "b" * 64, "c" * 64, None)

    def test_zero_no_follow_flag_fails_closed_on_symlink(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            outside = Path(directory) / "outside.txt"
            outside.write_text("outside", encoding="utf-8")
            (root / "link.txt").symlink_to(outside)
            adapter = GitWorkingTreeCaptureAdapter(root, ("link.txt",), self._actor)
            with patch.object(os, "O_NOFOLLOW", 0):
                with self.assertRaises(ValidationError):
                    adapter.snapshot()

    def test_missing_no_follow_capability_rejects_regular_file_before_open(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "regular.txt").write_text("safe", encoding="utf-8")
            adapter = GitWorkingTreeCaptureAdapter(root, ("regular.txt",), self._actor)
            with patch.object(os, "O_NOFOLLOW", 0), patch.object(os, "open", wraps=os.open) as open_file:
                with self.assertRaises(ValidationError):
                    adapter.snapshot()
                open_file.assert_not_called()

    def test_missing_path_does_not_consume_full_capture_byte_budget(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._git_root(root)
            from ub_execute.context_bundle.identity import MAX_CAPTURE_JSON_BYTES
            self.assertEqual(10 * 1024 * 1024, MAX_CAPTURE_JSON_BYTES)
            max_content = GitWorkingTreeCaptureAdapter.MAX_FILE_CONTENT_BYTES
            (root / "a.bin").write_bytes(b"a" * max_content)
            (root / "c.bin").write_bytes(b"")
            adapter = GitWorkingTreeCaptureAdapter(
                root, ("a.bin", "b-missing.bin", "c.bin"), self._actor,
            )
            manifest = json.loads(adapter.snapshot())
            entries = {item["path"]: item for item in manifest["files"]}
            self.assertTrue(entries["a.bin"]["exists"])
            self.assertFalse(entries["b-missing.bin"]["exists"])
            self.assertEqual(b"", base64.b64decode(entries["c.bin"]["content_base64"]))

    def test_limited_reads_never_request_more_than_remaining_allowance(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._git_root(root)
            maximum = GitWorkingTreeCaptureAdapter.MAX_FILE_CONTENT_BYTES
            (root / "a.bin").write_bytes(b"a" * (maximum - 4))
            (root / "b.bin").write_bytes(b"b" * 3)
            adapter = GitWorkingTreeCaptureAdapter(root, ("a.bin", "b.bin"), self._actor)
            original_read = os.read
            first = os.stat(root / "a.bin")
            second = os.stat(root / "b.bin")
            totals = {(first.st_dev, first.st_ino): 0, (second.st_dev, second.st_ino): 0}
            limits = {(first.st_dev, first.st_ino): maximum,
                      (second.st_dev, second.st_ino): maximum - (maximum - 4)}
            requests = []

            def bounded_read(descriptor, requested):
                metadata = os.fstat(descriptor)
                identity = (metadata.st_dev, metadata.st_ino)
                consumed = totals[identity]
                allowed = min(64 * 1024, limits[identity] - consumed)
                requests.append((requested, allowed))
                result = original_read(descriptor, requested)
                totals[identity] = consumed + len(result)
                return result

            with patch("ub_execute.context_bundle.capture.os.read", side_effect=bounded_read):
                adapter.snapshot()
            self.assertTrue(requests)
            self.assertTrue(all(actual <= allowed for actual, allowed in requests), requests[-3:])

    def test_snapshot_file_signature_rejects_same_length_change_during_read(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter
        import time

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._git_root(root)
            target = root / "file.txt"
            target.write_bytes(b"before")
            adapter = GitWorkingTreeCaptureAdapter(root, ("file.txt",), self._actor)
            original_read = os.read
            changed = False

            def change_after_read(descriptor, requested):
                nonlocal changed
                data = original_read(descriptor, requested)
                if not changed and data:
                    changed = True
                    target.write_bytes(b"after!")
                    future = time.time_ns() + 5_000_000_000
                    os.utime(target, ns=(future, future))
                return data

            with patch("ub_execute.context_bundle.capture.os.read", side_effect=change_after_read):
                with self.assertRaises(ValidationError):
                    adapter.snapshot()
            self.assertTrue(changed)

    def test_snapshot_file_signature_rejects_same_inode_change_with_restored_mtime(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._git_root(root)
            target = root / "file.txt"
            target.write_bytes(b"before")
            initial = target.stat()
            adapter = GitWorkingTreeCaptureAdapter(root, ("file.txt",), self._actor)
            original_read = os.read
            changed = False

            def change_after_read(descriptor, requested):
                nonlocal changed
                data = original_read(descriptor, requested)
                if not changed and data:
                    changed = True
                    target.write_bytes(b"after!")
                    os.utime(target, ns=(initial.st_atime_ns, initial.st_mtime_ns))
                    current = target.stat()
                    self.assertEqual((initial.st_dev, initial.st_ino, initial.st_size),
                                     (current.st_dev, current.st_ino, current.st_size))
                    self.assertEqual(initial.st_mtime_ns, current.st_mtime_ns)
                return data

            with patch("ub_execute.context_bundle.capture.os.read", side_effect=change_after_read):
                with self.assertRaises(ValidationError):
                    adapter.snapshot()
            self.assertTrue(changed)

    def test_snapshot_parser_returns_validation_errors_for_bad_file_shapes(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import canonical_json

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._git_root(root)
            (root / "file.txt").write_text("data", encoding="utf-8")
            adapter = GitWorkingTreeCaptureAdapter(root, ("file.txt",), self._actor)
            original = adapter.snapshot()
            value = json.loads(original)
            value["files"] = None
            with self.assertRaises(ValidationError):
                adapter.patch_bytes(canonical_json(value), original)
            value = json.loads(original)
            value["files"] = [None]
            with self.assertRaises(ValidationError):
                adapter.patch_bytes(canonical_json(value), original)

    def test_nested_git_patch_rebuilds_after_snapshot(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter, capture_logical_edit
        from ub_execute.context_bundle.storage import BundleStore

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            nested = root / "nested" / "inner"
            nested.mkdir(parents=True)
            first = nested / "first.txt"
            second = nested / "second.txt"
            first.write_bytes(b"before first\n")
            second.write_bytes(b"before second\n")
            adapter = GitWorkingTreeCaptureAdapter(
                root, ("nested/inner/first.txt", "nested/inner/second.txt"), self._actor,
                exclusion_policy=_TestGitCapturePolicy(),
            )
            store = BundleStore(root / "context.sqlite3")

            def edit():
                first.write_bytes(b"after first\n")
                second.write_bytes(b"after second\n")

            journal = capture_logical_edit(
                store, adapter, packet={"operation": "two nested edits"}, edit=edit,
                idempotency_key="nested-patch", expected_parent_sha256=None,
            )
            before = json.loads(store.read_artifact(journal.before_artifact_sha256))
            after = json.loads(store.read_artifact(journal.after_artifact_sha256))
            patch_bytes = store.read_artifact(journal.outcome["patch_artifact_sha256"])
            apply_root = Path(directory) / "apply"
            apply_root.mkdir()
            self._git_root(apply_root)
            for item in before["files"]:
                target = apply_root / item["path"]
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(base64.b64decode(item["content_base64"], validate=True))
                target.chmod(0o755 if item["executable"] else 0o644)
            patch_path = Path(directory) / "captured.patch"
            patch_path.write_bytes(patch_bytes)
            subprocess.run(["git", "apply", "--check", str(patch_path)], cwd=apply_root, check=True)
            subprocess.run(["git", "apply", str(patch_path)], cwd=apply_root, check=True)
            for item in after["files"]:
                target = apply_root / item["path"]
                self.assertEqual(base64.b64decode(item["content_base64"], validate=True), target.read_bytes())
                self.assertEqual(item["executable"], bool(target.stat().st_mode & 0o111))

    def test_capture_reconcile_reports_saved_after_artifact_without_republishing(self):
        from ub_execute.context_bundle.capture import WorkspaceCaptureAdapter, capture_logical_edit, reconcile_capture
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.storage import BundleStore

        class Adapter(_TestWorkspaceCaptureAdapter):

            def admit_packet(self, packet):

                from ub_execute.context_bundle.capture import CapturePolicyIdentity

                return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            data = b"before"
            leases = set()
            def admitted_actor(self): return {"principal_id": "host:test", "issuer": "fixture"}
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id):
                lease = "lease:" + operation_id
                self.leases.add(lease)
                return lease
            def edit_lease_valid(self, lease_id): return lease_id in self.leases
            def release_edit_lease(self, lease_id): self.leases.discard(lease_id)

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "state.sqlite3")
            adapter = Adapter()
            def fail_after_edit():
                adapter.data = b"after"
                raise ValidationError("safe fixture failure")
            with self.assertRaises(ValidationError):
                capture_logical_edit(
                    store, adapter, packet={"edit": "one"}, edit=fail_after_edit,
                    idempotency_key="reconcile-twice", expected_parent_sha256=None,
                )
            first = reconcile_capture(store, adapter, idempotency_key="reconcile-twice")
            events_before = store.events("workspace")
            second = reconcile_capture(store, adapter, idempotency_key="reconcile-twice")
            self.assertEqual("already_recorded", second.status)
            self.assertEqual(first.observed_artifact_sha256, second.observed_artifact_sha256)
            self.assertEqual(events_before, store.events("workspace"))

    def test_capture_begin_recovery_persists_unknown_outcome_when_release_fails(self):
        from ub_execute.context_bundle.capture import CaptureState, WorkspaceCaptureAdapter, capture_logical_edit, reconcile_capture
        from ub_execute.context_bundle.storage import BundleStore

        class Adapter(_TestWorkspaceCaptureAdapter):

            def admit_packet(self, packet):

                from ub_execute.context_bundle.capture import CapturePolicyIdentity

                return CapturePolicyIdentity('test-host-policy', 'v1', 'a' * 64)

            def lease_resource_matches(self, old_lease_id, recovery_lease_id):
                return True
            data = b"before"
            calls = []
            def admitted_actor(self): return {"principal_id": "host:test", "issuer": "fixture"}
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id): return "lease:" + operation_id
            def edit_lease_valid(self, lease_id): return True
            def release_edit_lease(self, lease_id): return False

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "state.sqlite3")
            adapter = Adapter()
            original = store.set_capture_state
            def interrupt_before_callback(key, state, after, outcome):
                if state == "callback_running":
                    raise KeyboardInterrupt("stop before callback")
                return original(key, state, after, outcome)
            store.set_capture_state = interrupt_before_callback
            with self.assertRaises(KeyboardInterrupt):
                capture_logical_edit(
                    store, adapter, packet={"edit": "not run"},
                    edit=lambda: adapter.calls.append("called"),
                    idempotency_key="begin-release-failure", expected_parent_sha256=None,
                )
            self.assertEqual(CaptureState.BEGUN, store.capture_operation("begin-release-failure").state)
            store.set_capture_state = original
            result = reconcile_capture(store, adapter, idempotency_key="begin-release-failure")
            journal = store.capture_operation("begin-release-failure")
            self.assertEqual("cleanup_pending", result.status)
            self.assertEqual(CaptureState.UNKNOWN_AFTER_RESTART, journal.state)
            self.assertEqual("unknown_after_restart", journal.outcome["category"])
            self.assertEqual([], adapter.calls)
            events = store.events("workspace")
            self.assertEqual(1, len(events))
            self.assertEqual("workspace_capture_gap", events[0]["event_type"])
            self.assertEqual("begin-release-failure", events[0]["payload"]["capture_key"])

    def test_capture_begin_transaction_failure_prevents_callback_and_lease_creation(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, WorkspaceCaptureAdapter, capture_logical_edit

        class Adapter(_TestWorkspaceCaptureAdapter):
            TEST_POLICY = _TestWorkspaceCaptureAdapter._PolicyIdentity("failure-fixture", "v1", "a" * 64)
            def admit_packet(self, packet):
                return CapturePolicyIdentity("failure-fixture", "v1", "a" * 64)
            def admitted_actor(self): return {"principal_id": "fixture", "issuer": "test"}
            def snapshot(self): return b"before"
            def acquire_edit_lease(self, operation_id): return "lease:" + operation_id
            def edit_lease_valid(self, lease_id): return True
            def release_edit_lease(self, lease_id): return True
            def lease_resource_matches(self, old_lease_id, recovery_lease_id): return True

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "begin-failure.sqlite3")
            db = sqlite3.connect(store.path)
            try:
                db.execute(
                    "CREATE TRIGGER injected_begin_failure BEFORE INSERT ON bundle_capture_operations "
                    "BEGIN SELECT RAISE(ABORT, 'injected begin failure'); END"
                )
            finally:
                db.close()
            called = []
            with self.assertRaises(sqlite3.IntegrityError):
                capture_logical_edit(
                    store, Adapter(), packet=b"packet", edit=lambda: called.append("called"),
                    idempotency_key="begin-transaction-failure", expected_parent_sha256=None,
                )
            self.assertEqual([], called)
            self.assertIsNone(store.capture_operation("begin-transaction-failure"))
            self.assertIsNone(store.capture_pending_recovery("begin-transaction-failure"))
            self.assertEqual([], store.events("workspace"))
            db = sqlite3.connect(store.path)
            try:
                self.assertGreaterEqual(db.execute("SELECT COUNT(*) FROM bundle_artifacts").fetchone()[0], 2)
            finally:
                db.close()

    def test_capture_observation_and_recovery_failures_roll_back_all_pointers(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, WorkspaceCaptureAdapter, reconcile_capture

        class Adapter(_TestWorkspaceCaptureAdapter):
            TEST_POLICY = _TestWorkspaceCaptureAdapter._PolicyIdentity("failure-fixture", "v1", "a" * 64)
            released = []
            def admit_packet(self, packet):
                return CapturePolicyIdentity("failure-fixture", "v1", "a" * 64)
            def admitted_actor(self): return {"principal_id": "fixture", "issuer": "test"}
            def snapshot(self): return b"partial-after"
            def acquire_edit_lease(self, operation_id): return "lease:" + operation_id
            def edit_lease_valid(self, lease_id): return True
            def release_edit_lease(self, lease_id): self.released.append(lease_id); return True
            def lease_resource_matches(self, old_lease_id, recovery_lease_id): return True

        with tempfile.TemporaryDirectory() as directory:
            store = BundleStore(Path(directory) / "observation-failure.sqlite3")
            before = store.put_artifact(b"before")
            packet = store.put_artifact(b"packet")
            after = store.put_artifact(b"partial-after")
            store.begin_capture(
                "observation-failure", {
                    "request": "observation-failure",
                    "capture_policy": {
                        "policy_id": "failure-fixture", "version": "v1",
                        "policy_sha256": "a" * 64,
                    },
                }, before, packet,
                None, "lease:observation-failure", {"principal_id": "fixture", "issuer": "test"},
            )
            store.set_capture_state("observation-failure", "callback_running", None, {})
            db = sqlite3.connect(store.path)
            try:
                db.execute(
                    "CREATE TRIGGER injected_observation_failure BEFORE INSERT ON bundle_capture_observations "
                    "BEGIN SELECT RAISE(ABORT, 'injected observation failure'); END"
                )
            finally:
                db.close()
            with self.assertRaises(sqlite3.IntegrityError):
                store.observe_capture(
                    "observation-failure", expected_state="callback_running", next_state="incomplete",
                    after_sha=after, category="callback_error", patch_unavailable="adapter_unavailable",
                    policy_identity={"policy": "failure-fixture"},
                )
            operation = store.capture_operation("observation-failure")
            self.assertEqual("callback_running", operation.state.value)
            self.assertIsNone(operation.after_artifact_sha256)
            self.assertEqual((), store.capture_observations("observation-failure"))
            self.assertEqual(("active", None), store.capture_pending_recovery("observation-failure"))

            db = sqlite3.connect(store.path)
            try:
                db.execute("DROP TRIGGER injected_observation_failure")
                db.commit()
            finally:
                db.close()
            store.observe_capture(
                "observation-failure", expected_state="callback_running", next_state="incomplete",
                after_sha=after, category="callback_error", patch_unavailable="adapter_unavailable",
                policy_identity={"policy": "failure-fixture"},
            )
            self.assertEqual(1, len(store.capture_observations("observation-failure")))
            db = sqlite3.connect(store.path)
            try:
                db.execute(
                    "CREATE TRIGGER injected_recovery_failure BEFORE UPDATE OF observation_sequence "
                    "ON bundle_capture_operations "
                    "BEGIN SELECT RAISE(ABORT, 'injected recovery failure'); END"
                )
            finally:
                db.close()
            adapter = Adapter()
            store.release_capture_lease("observation-failure")
            result = reconcile_capture(store, adapter, idempotency_key="observation-failure")
            self.assertEqual("recovery_required", result.status)
            operation = store.capture_operation("observation-failure")
            self.assertEqual("incomplete", operation.state.value)
            self.assertEqual(1, len(store.capture_observations("observation-failure")))
            self.assertIsNone(store.capture_pending_recovery("observation-failure"))
            self.assertEqual(["lease:recovery:observation-failure"], adapter.released)
            self.assertEqual([], store.events("workspace"))
            self.assertIsNone(store.read_head("workspace"))

    def test_capture_publication_and_post_release_cleanup_transactions_are_atomic(self):
        with tempfile.TemporaryDirectory() as directory:
            self.store = BundleStore(Path(directory) / "publication-failure.sqlite3")
            before = self.store.put_artifact(b"before")
            packet = self.store.put_artifact(b"packet")
            after = self.store.put_artifact(b"after")
            actor = {"principal_id": "fixture", "issuer": "test"}
            self.store.begin_capture(
                "publication-failure", {"capture_policy": {}}, before, packet,
                None, "lease:publication-failure", actor,
            )
            self.store.set_capture_state("publication-failure", "callback_running", None, {})
            outcome = {"category": "completed", "workspace_artifact_sha256": after}
            self.store.set_capture_state("publication-failure", "outcome_observed", after, outcome)
            db = sqlite3.connect(self.store.path)
            try:
                db.execute(
                    "CREATE TRIGGER injected_event_failure BEFORE INSERT ON bundle_events "
                    "BEGIN SELECT RAISE(ABORT, 'injected event failure'); END"
                )
            finally:
                db.close()
            with self.assertRaises(sqlite3.IntegrityError):
                self.store.commit_capture("publication-failure", after, outcome)
            operation = self.store.capture_operation("publication-failure")
            self.assertEqual("outcome_observed", operation.state.value)
            self.assertEqual((), self.store.capture_observations("publication-failure"))
            self.assertEqual([], self.store.events("workspace"))
            self.assertIsNone(self.store.read_head("workspace"))
            self.assertEqual(("active", None), self.store.capture_pending_recovery("publication-failure"))

            db = sqlite3.connect(self.store.path)
            try:
                db.execute("DROP TRIGGER injected_event_failure")
                db.execute(
                    "CREATE TRIGGER injected_cleanup_failure BEFORE DELETE ON bundle_capture_lease "
                    "BEGIN SELECT RAISE(ABORT, 'injected cleanup failure'); END"
                )
                db.commit()
            finally:
                db.close()
            self.store.commit_capture("publication-failure", after, outcome)
            committed_head = self.store.read_head("workspace")
            committed_events = self.store.events("workspace")
            self.assertEqual(1, len(committed_events))
            with self.assertRaises(sqlite3.IntegrityError):
                self.store.finish_capture_cleanup("publication-failure")
            self.assertEqual("cleanup_pending", self.store.capture_operation("publication-failure").state.value)
            self.assertEqual(("release_pending", None), self.store.capture_pending_recovery("publication-failure"))
            self.assertEqual(committed_head, self.store.read_head("workspace"))
            self.assertEqual(committed_events, self.store.events("workspace"))
            db = sqlite3.connect(self.store.path)
            try:
                db.execute("DROP TRIGGER injected_cleanup_failure")
                db.commit()
            finally:
                db.close()
            self.store.finish_capture_cleanup("publication-failure")
            self.assertEqual("committed", self.store.capture_operation("publication-failure").state.value)
            self.assertEqual(committed_head, self.store.read_head("workspace"))
            self.assertEqual(committed_events, self.store.events("workspace"))

    def test_capture_request_rejects_extra_and_blank_actor_fields(self):
        from ub_execute.context_bundle.capture import CaptureRequest
        from ub_execute.context_bundle.errors import ValidationError

        for actor in (
            {"principal_id": "p", "issuer": "i", "extra": "x"},
            {"principal_id": "", "issuer": "i"},
            {"principal_id": "p", "issuer": "  "},
        ):
            with self.subTest(actor=actor), self.assertRaises(ValidationError):
                CaptureRequest("actor-case", actor, "a" * 64, None)

    def test_capture_rejects_a_partially_missing_host_lease_adapter(self):
        from ub_execute.context_bundle.capture import capture_logical_edit
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.storage import BundleStore

        class PartialAdapter:
            def __init__(self, missing):
                self.missing = missing
                self.acquired = False
                self.leases = set()
                self.data = b"before"
            def __getattribute__(self, name):
                if name == object.__getattribute__(self, "missing"):
                    raise AttributeError(name)
                return object.__getattribute__(self, name)
            def admitted_actor(self): return {"principal_id": "host:test", "issuer": "fixture"}
            def snapshot(self): return self.data
            def acquire_edit_lease(self, operation_id):
                self.acquired = True
                self.leases.add(operation_id)
                return operation_id
            def edit_lease_valid(self, lease_id): return lease_id in self.leases
            def release_edit_lease(self, lease_id): self.leases.discard(lease_id)

        for missing in ("acquire_edit_lease", "edit_lease_valid", "release_edit_lease"):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as directory:
                adapter = PartialAdapter(missing)
                store = BundleStore(Path(directory) / "state.sqlite3")
                with self.assertRaises(ValidationError):
                    capture_logical_edit(
                        store, adapter, packet={"edit": "none"}, edit=lambda: self.fail("must not run"),
                        idempotency_key="missing-" + missing, expected_parent_sha256=None,
                    )
                self.assertFalse(adapter.acquired)
                self.assertEqual(set(), adapter.leases)
                self.assertIsNone(store.capture_operation("missing-" + missing))

    def test_git_capture_exclusion_denial_creates_no_artifact_or_journal(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, capture_logical_edit

        class DenySentinelPolicy(_TestGitCapturePolicy):
            def __init__(self, sentinel): self.sentinel = sentinel
            def admit_packet(self, packet): return self.sentinel.encode() not in packet
            def admit_file(self, path, content): return self.sentinel.encode() not in content

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            file = root / "owned.txt"
            file.write_bytes(b"clean")
            store = BundleStore(root / "profile.sqlite3")
            actor = lambda: {"principal_id": "operator", "issuer": "local-host"}
            denied_packet_adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), actor, exclusion_policy=DenySentinelPolicy("PACKET_SECRET"),
            )
            with self.assertRaises(ValidationError):
                capture_logical_edit(store, denied_packet_adapter, packet={"secret": "PACKET_SECRET"},
                    edit=lambda: self.fail("packet denial must precede callback"),
                    idempotency_key="denied-packet", expected_parent_sha256=None)
            self.assertIsNone(store.capture_operation("denied-packet"))
            denied_file_adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), actor, exclusion_policy=DenySentinelPolicy("FILE_SECRET"),
            )
            file.write_bytes(b"FILE_SECRET")
            with self.assertRaises(ValidationError):
                capture_logical_edit(store, denied_file_adapter, packet={"safe": True},
                    edit=lambda: self.fail("file denial must precede callback"),
                    idempotency_key="denied-file", expected_parent_sha256=None)
            self.assertIsNone(store.capture_operation("denied-file"))
            probe = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), actor, exclusion_policy=_TestGitCapturePolicy())
            probe_lease = probe.acquire_edit_lease("after-denied-file")
            self.assertTrue(probe.release_edit_lease(probe_lease))
            class DenyPathPolicy(_TestGitCapturePolicy):
                def admit_paths(self, requested): return False

            denied_path_adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), actor, exclusion_policy=DenyPathPolicy(),
            )
            with patch("ub_execute.context_bundle.capture.os.open", wraps=os.open) as open_spy:
                with self.assertRaises(ValidationError):
                    capture_logical_edit(store, denied_path_adapter, packet={"safe": True},
                        edit=lambda: self.fail("path denial must precede file access"),
                        idempotency_key="denied-path", expected_parent_sha256=None)
                open_spy.assert_not_called()
            self.assertIsNone(store.capture_operation("denied-path"))
            db = sqlite3.connect(store.path)
            try:
                self.assertEqual(0, db.execute("SELECT count(*) FROM bundle_artifacts").fetchone()[0])
                self.assertEqual(0, db.execute("SELECT count(*) FROM bundle_capture_observations").fetchone()[0])
            finally:
                db.close()
            self.assertEqual([], store.events("workspace"))

    def test_packet_mapping_and_bytes_share_raw_digest_and_retry_without_new_event(self):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter, capture_logical_edit

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "owned.txt").write_bytes(b"before")
            store = BundleStore(root / "profile.sqlite3")
            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), lambda: {"principal_id": "operator", "issuer": "local-host"},
                exclusion_policy=_TestGitCapturePolicy(),
            )
            packet = {"id": "packet-raw", "change": "one edit"}
            packet_bytes = canonical_json(packet)
            first = capture_logical_edit(store, adapter, packet=packet,
                edit=lambda: (root / "owned.txt").write_bytes(b"after"),
                idempotency_key="packet-raw", expected_parent_sha256=None)
            self.assertEqual(sha256_bytes(packet_bytes), first.packet_artifact_sha256)
            self.assertEqual(packet_bytes, store.read_artifact(first.packet_artifact_sha256))
            count = len(store.events("workspace"))
            retry = capture_logical_edit(store, adapter, packet=packet_bytes,
                edit=lambda: self.fail("exact retry cannot replay the edit"),
                idempotency_key="packet-raw", expected_parent_sha256=None)
            self.assertEqual(first.committed_event_sha256, retry.committed_event_sha256)
            self.assertEqual(count, len(store.events("workspace")))

    def test_git_capture_reconciles_after_real_process_exit_with_locked_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            child = '''
import sys
from pathlib import Path
from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, capture_logical_edit
from ub_execute.context_bundle.storage import BundleStore
class Policy:
    def identity(self): return CapturePolicyIdentity("fixture", "v1", "c"*64)
    def admit_paths(self, paths): return True
    def admit_packet(self, packet): return True
    def admit_file(self, path, content): return True
root, database = Path(sys.argv[1]), Path(sys.argv[2])
adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), lambda:{"principal_id":"operator","issuer":"local"}, exclusion_policy=Policy())
store = BundleStore(database)
def edit():
    (root / "owned.txt").write_bytes(b"after partial edit")
    raise KeyboardInterrupt()
try:
    capture_logical_edit(store, adapter, packet=b"packet", edit=edit, idempotency_key="subprocess-crash", expected_parent_sha256=None)
except KeyboardInterrupt:
    pass
'''
            source_path = Path(__file__).resolve().parents[1] / "src"
            environment = {**os.environ, "PYTHONPATH": os.pathsep.join((str(source_path), os.environ["UB_P0_CONTEXT_DEPS"]))}
            subprocess.run([sys.executable, "-B", "-c", child, str(root), str(database)], check=True, env=environment)
            recovery = '''
import base64, json, sys
from pathlib import Path
from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
from ub_execute.context_bundle.storage import BundleStore
class Policy:
    def identity(self): return CapturePolicyIdentity("fixture", "v1", "c"*64)
    def admit_paths(self, paths): return True
    def admit_packet(self, packet): return True
    def admit_file(self, path, content): return True
root, database = Path(sys.argv[1]), Path(sys.argv[2])
adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), lambda:{"principal_id":"operator","issuer":"local"}, exclusion_policy=Policy())
store = BundleStore(database)
result = reconcile_capture(store, adapter, idempotency_key="subprocess-crash")
again = reconcile_capture(store, adapter, idempotency_key="subprocess-crash")
operation = store.capture_operation("subprocess-crash")
snapshot = json.loads(store.read_artifact(operation.after_artifact_sha256))
after = base64.b64decode(snapshot["files"][0]["content_base64"]).decode()
print(json.dumps({"status":result.status,"again":again.status,"state":operation.state.value,"events":len(store.events("workspace")),"observations":len(store.capture_observations("subprocess-crash")),"after":after}))
'''
            result = subprocess.run([sys.executable, "-B", "-c", recovery, str(root), str(database)],
                                    check=True, capture_output=True, text=True, env=environment)
            outcome = json.loads(result.stdout)
            self.assertEqual("unknown_after_restart", outcome["status"])
            self.assertEqual("already_recorded", outcome["again"])
            self.assertEqual("reconciled", outcome["state"])
            self.assertEqual(1, outcome["events"])
            self.assertEqual(1, outcome["observations"])
            self.assertEqual("after partial edit", outcome["after"])

    def test_git_capture_active_process_lock_blocks_fresh_process_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            ready = root / "callback-ready"
            finish = root / "allow-callback-finish"
            probe_opened = root / "probe-opened-file"
            source_path = Path(__file__).resolve().parents[1] / "src"
            environment = {**os.environ, "PYTHONPATH": os.pathsep.join((str(source_path), os.environ["UB_P0_CONTEXT_DEPS"]))}
            child = '''
import sys, time
from pathlib import Path
from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, capture_logical_edit
from ub_execute.context_bundle.storage import BundleStore
class Policy:
    def identity(self): return CapturePolicyIdentity("active-lock", "v1", "d"*64)
    def admit_paths(self, paths): return True
    def admit_packet(self, packet): return True
    def admit_file(self, path, content): return True
root, database, ready, finish = map(Path, sys.argv[1:])
adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), lambda:{"principal_id":"operator","issuer":"local"}, exclusion_policy=Policy())
store = BundleStore(database)
def edit():
    ready.write_text("running")
    while not finish.exists(): time.sleep(0.01)
    (root / "owned.txt").write_bytes(b"after")
capture_logical_edit(store, adapter, packet=b"packet", edit=edit, idempotency_key="active-owner", expected_parent_sha256=None)
'''
            child_process = subprocess.Popen(
                [sys.executable, "-B", "-c", child, str(root), str(database), str(ready), str(finish)],
                env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.monotonic() + 15
                while not ready.exists() and child_process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), "the child did not enter its captured callback")
                store = BundleStore(database)
                before = store.capture_operation("active-owner")
                self.assertEqual("callback_running", before.state.value)
                probe = '''
import sys
from pathlib import Path
from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
from ub_execute.context_bundle.errors import ConcurrentWriteError
from ub_execute.context_bundle.storage import BundleStore
class Policy:
    def __init__(self, marker): self.marker = Path(marker)
    def identity(self): return CapturePolicyIdentity("active-lock", "v1", "d"*64)
    def admit_paths(self, paths): return True
    def admit_packet(self, packet): return True
    def admit_file(self, path, content): self.marker.write_text("opened"); return True
root, database, marker = map(Path, sys.argv[1:])
adapter = GitWorkingTreeCaptureAdapter(root, ("owned.txt",), lambda:{"principal_id":"operator","issuer":"local"}, exclusion_policy=Policy(marker))
try:
    reconcile_capture(BundleStore(database), adapter, idempotency_key="active-owner")
except ConcurrentWriteError:
    print("blocked")
else:
    raise SystemExit("recovery crossed a live host lock")
'''
                result = subprocess.run(
                    [sys.executable, "-B", "-c", probe, str(root), str(database), str(probe_opened)],
                    env=environment, check=True, capture_output=True, text=True,
                )
                self.assertEqual("blocked", result.stdout.strip())
                self.assertFalse(probe_opened.exists())
                after_probe = store.capture_operation("active-owner")
                self.assertEqual(before, after_probe)
                self.assertEqual((), store.capture_observations("active-owner"))
                self.assertEqual([], store.events("workspace"))
                finish.write_text("continue")
                stdout, stderr = child_process.communicate(timeout=15)
                self.assertEqual(0, child_process.returncode, stderr or stdout)
                self.assertEqual("committed", store.capture_operation("active-owner").state.value)
                self.assertEqual(1, len(store.events("workspace")))
            finally:
                if child_process.poll() is None:
                    finish.write_text("continue")
                    child_process.communicate(timeout=15)


class RecoveryLeaseAdapterContractTests(unittest.TestCase):
    def _capture_fixtures(self):
        return P0CaptureIdentityPublicTests()

    def _git_root(self, path):
        return self._capture_fixtures()._git_root(path)

    def _actor(self):
        return self._capture_fixtures()._actor()

    def _artifact_contents(self, store):
        return self._capture_fixtures()._artifact_contents(store)

    def _leave_interrupted_git_capture(self, root, database, key, marker, content):
        return self._capture_fixtures()._leave_interrupted_git_capture(root, database, key, marker, content)

    def _legacy_published_recovery(self, directory, key, *, after_bytes=None, ticket_id=None):
        return self._capture_fixtures()._legacy_published_recovery(
            directory, key, after_bytes=after_bytes, ticket_id=ticket_id,
        )

    def _rewrite_workspace_event(self, database, event_key, *, event_type=None, payload=None):
        return self._capture_fixtures()._rewrite_workspace_event(
            database, event_key, event_type=event_type, payload=payload,
        )

    def _execute_sql(self, database, statement):
        return self._capture_fixtures()._execute_sql(database, statement)

    def _query_sql(self, database, statement, parameters=()):
        return self._capture_fixtures()._query_sql(database, statement, parameters)

    @staticmethod
    def _ticket(adapter):
        edit_lease = adapter.acquire_edit_lease("prepare recovery ticket")
        _, device, inode = edit_lease.rsplit(":", 2)
        if not adapter.release_edit_lease(edit_lease):
            raise AssertionError("The setup edit lease did not release.")
        return f"{'0' * 32}:{device}:{inode}"

    def _adapter(self, root):
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter

        return GitWorkingTreeCaptureAdapter(
            root, ("lease-probe.txt",), lambda: {"principal_id": "operator", "issuer": "local"},
        )

    def _reserved_interrupted_capture(self, directory, key, *, before=b"before", after=b"before"):
        from ub_execute.context_bundle.capture import (
            _capture_inventory_sha256, _capture_origin_sha256, _parse_snapshot,
        )

        root = Path(directory) / "repo"
        root.mkdir()
        self._git_root(root)
        (root / "owned.txt").write_bytes(before)
        database = root / "context.sqlite3"
        marker = Path(directory) / "callback-count.txt"
        self._leave_interrupted_git_capture(root, database, key, marker, after)
        store = BundleStore(database)
        journal = store.capture_operation(key)
        snapshot = _parse_snapshot(store.read_artifact(journal.before_artifact_sha256), None)
        inventory = tuple(snapshot["selected_paths"])
        inventory_sha = _capture_inventory_sha256(key, inventory)
        origin_sha = _capture_origin_sha256(journal, inventory_sha)
        attempt = store.reserve_capture_recovery_attempt(
            key, origin_sha256=origin_sha, inventory_sha256=inventory_sha,
        )
        return root, database, marker, store, journal, attempt, origin_sha, inventory_sha

    def test_recovery_ticket_and_owner_inputs_fail_before_lock_open(self):
        import uuid
        from ub_execute.context_bundle.capture import GitWorkingTreeCaptureAdapter
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            adapter = self._adapter(root)
            ticket = self._ticket(adapter)
            _label, device, inode = ticket.split(":", 2)
            valid_label = uuid.uuid4().hex
            invalid_tickets = (
                "bad-label:0:1",
                f"{valid_label}:-1:{inode}",
                f"{valid_label}:{device}:0",
            )
            with patch("ub_execute.context_bundle.capture.os.open", wraps=os.open) as open_lock:
                for invalid in invalid_tickets:
                    with self.subTest(ticket=invalid), self.assertRaises(ConcurrentWriteError):
                        adapter.acquire_recovery_lease(invalid, 1, "owner")
                for generation, nonce in ((-1, "owner"), (True, "owner"), (1.0, "owner"), (1, ""), (1, None)):
                    with self.subTest(generation=generation, nonce=nonce), self.assertRaises(ConcurrentWriteError):
                        adapter.acquire_recovery_lease(ticket, generation, nonce)
                self.assertEqual(0, open_lock.call_count)

            # A zero device is valid ticket syntax and reaches the OS resource fence.
            # It fails here because this ticket does not name the actual Git lock.
            with patch("ub_execute.context_bundle.capture.os.open", wraps=os.open) as open_lock:
                with self.assertRaises(ConcurrentWriteError):
                    adapter.acquire_recovery_lease(f"{valid_label}:0:{inode}", 1, "owner")
                self.assertEqual(1, open_lock.call_count)

            # Inode one is also valid syntax, even when it is not this lock's inode.
            with patch("ub_execute.context_bundle.capture.os.open", wraps=os.open) as open_lock:
                with self.assertRaises(ConcurrentWriteError):
                    adapter.acquire_recovery_lease(f"{valid_label}:{device}:1", 1, "owner")
                self.assertEqual(1, open_lock.call_count)

    def test_policy_bound_snapshot_requires_a_host_policy_before_snapshot(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "selected.txt").write_bytes(b"selected source")
            adapter = GitWorkingTreeCaptureAdapter(root, ("selected.txt",), lambda: {"principal_id": "p", "issuer": "i"})
            expected = CapturePolicyIdentity("saved-policy", "v1", "a" * 64)
            with self.assertRaisesRegex(
                ValidationError, r"Git capture requires a host-composed exclusion policy\."
            ):
                adapter.snapshot_for_policy(expected)

    def test_recovery_owner_restore_requires_one_exact_live_active_ticket(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            owner = self._adapter(root)
            ticket = self._ticket(owner)
            self.assertFalse(owner.recovery_lease_restore_owner(ticket, 1, "absent"))
            self.assertEqual(ticket, owner.acquire_recovery_lease(ticket, 4, "owner-four"))
            self.assertFalse(owner.recovery_lease_restore_owner(ticket, 5, "wrong-generation"))
            self.assertTrue(owner.recovery_lease_valid(ticket, 4, "owner-four"))

            lock_path = root / ".git" / "spec-relay-capture.lock"
            saved_lock = root / ".git" / "spec-relay-capture.lock.saved"
            lock_path.rename(saved_lock)
            lock_path.touch()
            try:
                self.assertFalse(owner.recovery_lease_restore_owner(ticket, 4, "changed-path"))
                self.assertFalse(owner.edit_lease_valid(ticket))
            finally:
                lock_path.unlink()
                saved_lock.rename(lock_path)
            self.assertTrue(owner.recovery_lease_valid(ticket, 4, "owner-four"))
            self.assertTrue(owner.recovery_lease_restore_owner(ticket, 4, "restored-owner"))
            self.assertFalse(owner.recovery_lease_valid(ticket, 4, "owner-four"))
            self.assertTrue(owner.recovery_lease_valid(ticket, 4, "restored-owner"))
            self.assertTrue(owner.mark_recovery_cleanup_ready(ticket, 4, "restored-owner"))
            self.assertFalse(owner.recovery_lease_restore_owner(ticket, 4, "late-owner"))
            self.assertTrue(owner.recovery_lease_cleanup_ready(ticket, 4, "restored-owner"))
            with self.assertRaises(ConcurrentWriteError):
                self._adapter(root).acquire_edit_lease("owner-retains-lock")
            self.assertTrue(owner.release_recovery_lease(ticket, 4, "restored-owner"))

    def test_edit_lease_release_failure_keeps_the_real_lock_and_retry_path(self):
        import fcntl

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            owner = self._adapter(root)
            ticket = self._ticket(owner)
            owner.acquire_recovery_lease(ticket, 2, "owner-two")
            self.assertFalse(owner.release_edit_lease(ticket))
            self.assertTrue(owner.recovery_lease_valid(ticket, 2, "owner-two"))
            self.assertTrue(owner.mark_recovery_cleanup_ready(ticket, 2, "owner-two"))

            real_flock = __import__("fcntl").flock
            def fail_unlock(fd, operation):
                if operation == fcntl.LOCK_UN:
                    raise OSError("injected unlock failure")
                return real_flock(fd, operation)

            with patch("ub_execute.context_bundle.capture.fcntl.flock", side_effect=fail_unlock):
                self.assertFalse(owner.release_recovery_lease(ticket, 2, "owner-two"))
            self.assertTrue(owner.edit_lease_valid(ticket))
            contender = self._adapter(root)
            with self.assertRaises(ConcurrentWriteError):
                contender.acquire_edit_lease("lock-remains-held")
            self.assertTrue(owner.release_edit_lease(ticket))
            self.assertFalse(owner.edit_lease_valid(ticket))
            released = contender.acquire_edit_lease("lock-is-free-after-retry")
            self.assertTrue(contender.release_edit_lease(released))

    def test_recovery_lock_resource_fence_rejects_each_single_os_mismatch(self):
        import stat
        from types import SimpleNamespace
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            base = self._adapter(root)
            ticket = self._ticket(base)
            _label, device_text, inode_text = ticket.split(":", 2)
            device, inode = int(device_text), int(inode_text)
            import ub_execute.context_bundle.capture as capture_module
            real_fstat, real_lstat = os.fstat, os.lstat

            cases = (
                ("opened-device", "fstat", SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=device + 1, st_ino=inode)),
                ("opened-inode", "fstat", SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=device, st_ino=inode + 1)),
                ("opened-kind", "fstat", SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_dev=device, st_ino=inode)),
                ("named-device", "lstat", SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=device + 1, st_ino=inode)),
                ("named-inode", "lstat", SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=device, st_ino=inode + 1)),
            )
            for index, (name, source, changed) in enumerate(cases, 1):
                with self.subTest(boundary=name):
                    adapter = self._adapter(root)
                    ticket_for_case = f"{'a' * 32}:{device}:{inode}"
                    if source == "fstat":
                        with patch.object(capture_module.os, "fstat", return_value=changed):
                            with self.assertRaises(ConcurrentWriteError):
                                adapter.acquire_recovery_lease(ticket_for_case, index, f"owner-{index}")
                    else:
                        with patch.object(capture_module.os, "lstat", return_value=changed):
                            with self.assertRaises(ConcurrentWriteError):
                                adapter.acquire_recovery_lease(ticket_for_case, index, f"owner-{index}")
                    self.assertFalse(adapter.recovery_lease_valid(ticket_for_case, index, f"owner-{index}"))
                    if source == "fstat":
                        self.assertEqual(real_fstat, os.fstat)
                    else:
                        self.assertEqual(real_lstat, os.lstat)

    def test_legacy_reconcile_rejects_each_changed_journal_origin_on_reread(self):
        from dataclasses import replace
        from ub_execute.context_bundle.capture import (
            CaptureJournal, CapturePolicyIdentity, CaptureState, reconcile_capture,
        )
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        actor = {"principal_id": "host:legacy", "issuer": "test"}
        policy = CapturePolicyIdentity("legacy-policy", "v1", "a" * 64)
        original = CaptureJournal(
            "legacy-origin", "b" * 64, CaptureState.INCOMPLETE, "c" * 64, "d" * 64,
            None, None, {}, actor, "old-lease:1:2", None, policy.__dict__,
        )
        changes = {
            "idempotency_key": "other-key",
            "request_sha256": "e" * 64,
            "before_artifact_sha256": "f" * 64,
            "packet_artifact_sha256": "9" * 64,
            "expected_parent_sha256": "8" * 64,
            "actor": {"principal_id": "host:other", "issuer": "test"},
            "host_lease_id": "other-lease:1:3",
            "capture_policy": {"policy_id": "other-policy", "version": "v1", "policy_sha256": "7" * 64},
        }

        class Adapter(_TestWorkspaceCaptureAdapter):
            def __init__(self): self.snapshots = self.releases = self.resource_checks = 0
            def admitted_actor(self): return actor
            def admit_packet(self, packet): return policy
            def acquire_edit_lease(self, operation_id): return "recovery-lease:1:2"
            def lease_resource_matches(self, old, new):
                self.resource_checks += 1
                return True
            def release_edit_lease(self, lease_id):
                self.releases += 1
                return True
            def snapshot(self):
                self.snapshots += 1
                return b"must not read this workspace"

        for field_name, changed_value in changes.items():
            with self.subTest(field=field_name):
                class ChangedReadStore:
                    def __init__(self): self.reads = 0; self.artifact_reads = self.writes = 0
                    def capture_operation(self, key):
                        self.reads += 1
                        return original if self.reads == 1 else replace(original, **{field_name: changed_value})
                    def capture_pending_recovery(self, key): return None
                    def read_artifact(self, digest):
                        self.artifact_reads += 1
                        return b"before"
                    def put_artifact(self, content, media):
                        self.writes += 1
                        return hashlib.sha256(content).hexdigest()

                store, adapter = ChangedReadStore(), Adapter()
                with self.assertRaises(ConcurrentWriteError):
                    reconcile_capture(store, adapter, idempotency_key=original.idempotency_key)
                self.assertEqual(2, store.reads)
                self.assertEqual(0, store.artifact_reads)
                self.assertEqual(0, store.writes)
                self.assertEqual(0, adapter.snapshots)
                self.assertEqual(1, adapter.releases)
                self.assertEqual(1, adapter.resource_checks)

    def test_legacy_committed_reread_releases_without_taking_a_snapshot(self):
        from ub_execute.context_bundle.capture import (
            CaptureJournal, CapturePolicyIdentity, CaptureState, reconcile_capture,
        )

        actor = {"principal_id": "host:legacy", "issuer": "test"}
        policy = CapturePolicyIdentity("legacy-policy", "v1", "a" * 64)
        initial = CaptureJournal(
            "legacy-committed-reread", "b" * 64, CaptureState.INCOMPLETE, "c" * 64, "d" * 64,
            None, None, {}, actor, "old-lease:1:2", None, policy.__dict__,
        )
        committed = replace(initial, state=CaptureState.COMMITTED, after_artifact_sha256="e" * 64)

        class Store:
            def __init__(self): self.reads = self.artifact_reads = self.writes = self.finish_calls = 0
            def capture_operation(self, key):
                self.reads += 1
                return initial if self.reads == 1 else committed
            def capture_pending_recovery(self, key): return None
            def read_artifact(self, digest): self.artifact_reads += 1; return b"before"
            def put_artifact(self, content, media):
                self.writes += 1
                return hashlib.sha256(content).hexdigest()

        class Adapter(_TestWorkspaceCaptureAdapter):
            def __init__(self): self.snapshots = self.releases = 0
            def admitted_actor(self): return actor
            def admit_packet(self, packet): return policy
            def acquire_edit_lease(self, operation_id): return "recovery-lease:1:2"
            def lease_resource_matches(self, old, new): return True
            def release_edit_lease(self, lease_id): self.releases += 1; return True
            def snapshot(self): self.snapshots += 1; return b"unexpected"

        store, adapter = Store(), Adapter()
        result = reconcile_capture(store, adapter, idempotency_key=initial.idempotency_key)
        self.assertEqual("already_recorded", result.status)
        self.assertEqual("e" * 64, result.observed_artifact_sha256)
        self.assertEqual(2, store.reads)
        self.assertEqual(0, store.artifact_reads)
        self.assertEqual(0, store.writes)
        self.assertEqual(0, adapter.snapshots)
        self.assertEqual(1, adapter.releases)

    def test_published_legacy_attempt_import_preserves_exact_history(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture

        with tempfile.TemporaryDirectory() as directory:
            key = "legacy-import-exact-history"
            root, _database, marker, store, journal, ticket = self._legacy_published_recovery(
                directory, key, after_bytes=b"saved partial bytes",
            )
            before_attempts = store.capture_recovery_attempts(key)
            before_observations = store.capture_observations(key)
            before_events = store.events("workspace")
            before_head = store.read_head("workspace")
            policy_calls = []

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_paths(self, paths):
                    policy_calls.append(("paths", paths))
                    return True
                def admit_packet(self, packet):
                    policy_calls.append(("packet", packet))
                    return True
                def admit_file(self, path, content):
                    policy_calls.append(("file", path))
                    return True

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._capture_fixtures()._actor, exclusion_policy=Policy(),
            )
            result = reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual("unknown_after_restart", result.status)
            attempts = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(attempts))
            self.assertEqual(0, attempts[0]["generation"])
            self.assertEqual(ticket, attempts[0]["ticket_id"])
            self.assertEqual("closed_published", attempts[0]["phase"])
            self.assertEqual("reconciled", store.capture_operation(key).state.value)
            self.assertEqual(before_observations, store.capture_observations(key))
            self.assertEqual(before_events, store.events("workspace"))
            self.assertEqual(before_head, store.read_head("workspace"))
            self.assertEqual([], policy_calls)
            self.assertEqual(before_attempts, ())
            self.assertEqual("called\n", marker.read_text())
            retry = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("already_recorded", retry.status)
            self.assertEqual(attempts, store.capture_recovery_attempts(key))
            self.assertEqual(before_events, store.events("workspace"))
            self.assertEqual(before_observations, store.capture_observations(key))

    def test_legacy_cleanup_pending_import_reuses_original_event_and_observation(self):
        import uuid
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, capture_logical_edit, reconcile_capture

        class Policy(_TestGitCapturePolicy):
            def identity(self): return CapturePolicyIdentity("cleanup-legacy-policy", "v1", "a" * 64)

        class OneFailedReleaseAdapter(GitWorkingTreeCaptureAdapter):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.fail_release = True
                self.original_lease = None
            def acquire_edit_lease(self, operation_id):
                self.original_lease = super().acquire_edit_lease(operation_id)
                return self.original_lease
            def release_edit_lease(self, lease_id):
                if self.fail_release:
                    self.fail_release = False
                    return False
                return super().release_edit_lease(lease_id)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            file_path = root / "owned.txt"
            file_path.write_bytes(b"before")
            database = root / "context.sqlite3"
            key = "legacy-cleanup-pending-exact-history"
            store = BundleStore(database)
            adapter = OneFailedReleaseAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )

            result = capture_logical_edit(
                store, adapter, packet=b"approved bytes", edit=lambda: file_path.write_bytes(b"after"),
                idempotency_key=key, expected_parent_sha256=None,
            )
            journal = store.capture_operation(key)
            self.assertEqual("cleanup_pending", journal.state.value)
            events_before = store.events("workspace")
            observations_before = store.capture_observations(key)
            self.assertEqual(1, len(events_before))
            self.assertEqual(["completed"], [item["category"] for item in observations_before])

            _label, device, inode = adapter.original_lease.rsplit(":", 2)
            recovery_ticket = f"{uuid.uuid4().hex}:{device}:{inode}"
            store.recover_capture(
                key, expected_state="cleanup_pending", old_lease_id=journal.host_lease_id,
                recovery_lease_id=recovery_ticket, after_sha=journal.after_artifact_sha256,
                patch_sha=journal.outcome.get("patch_artifact_sha256"),
                patch_unavailable=journal.outcome.get("patch_unavailable") is True,
            )
            observations_before_import = store.capture_observations(key)
            self.assertEqual(["completed", "cleanup_recovered"], [item["category"] for item in observations_before_import])
            self.assertEqual(events_before, store.events("workspace"))
            self.assertTrue(adapter.release_edit_lease(adapter.original_lease))

            recovered = reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual("committed", recovered.status)
            self.assertEqual("committed", store.capture_operation(key).state.value)
            self.assertEqual(observations_before_import, store.capture_observations(key))
            self.assertEqual(events_before, store.events("workspace"))
            self.assertEqual("closed_published", store.capture_recovery_attempts(key)[0]["phase"])

    def test_unknown_persisted_recovery_phase_fails_closed_without_acquisition(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        class Policy(_TestGitCapturePolicy):
            def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "unknown-persisted-recovery-phase"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class StopAfterReservation:
                def __getattr__(self, name): return getattr(store, name)
                def reserve_capture_recovery_attempt(self, operation_key, *, origin_sha256, inventory_sha256):
                    store.reserve_capture_recovery_attempt(
                        operation_key, origin_sha256=origin_sha256, inventory_sha256=inventory_sha256,
                    )
                    raise OSError("injected interruption after durable reservation")

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            first = reconcile_capture(StopAfterReservation(), adapter, idempotency_key=key)
            self.assertEqual("recovery_required", first.status)
            reserved = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(reserved))
            self.assertEqual("reserved", reserved[0]["phase"])
            self._execute_sql(
                database,
                f"UPDATE bundle_capture_recovery_attempt SET phase='unknown' WHERE operation_key='{key}'",
            )
            corrupted = store.capture_recovery_attempts(key)
            events_before = store.events("workspace")
            observations_before = store.capture_observations(key)
            artifacts_before = self._artifact_contents(store)
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual(corrupted, store.capture_recovery_attempts(key))
            self.assertEqual(events_before, store.events("workspace"))
            self.assertEqual(observations_before, store.capture_observations(key))
            self.assertEqual(artifacts_before, self._artifact_contents(store))
            self.assertEqual("called\n", marker.read_text())

    def test_recovery_origin_reread_rejects_each_changed_saved_field(self):
        from dataclasses import replace
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture,
        )
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        changed_values = {
            "idempotency_key": "other-operation",
            "request_sha256": "f" * 64,
            "before_artifact_sha256": "e" * 64,
            "packet_artifact_sha256": "d" * 64,
            "expected_parent_sha256": "c" * 64,
            "actor": {"principal_id": "other-actor", "issuer": "local"},
            "host_lease_id": "other-lease:1:2",
            "capture_policy": {"policy_id": "other-policy", "version": "v1", "policy_sha256": "b" * 64},
        }

        for field_name, changed_value in changed_values.items():
            with self.subTest(field=field_name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "repo"
                root.mkdir()
                self._git_root(root)
                (root / "owned.txt").write_bytes(b"before")
                database = root / "context.sqlite3"
                marker = Path(directory) / "callback-count.txt"
                key = "origin-reread-" + field_name
                self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
                base_store = BundleStore(database)
                original = base_store.capture_operation(key)

                class ChangedSecondRead:
                    def __init__(self): self.reads = 0
                    def __getattr__(self, name): return getattr(base_store, name)
                    def capture_operation(self, requested_key):
                        self.reads += 1
                        result = base_store.capture_operation(requested_key)
                        if self.reads == 2:
                            return replace(result, **{field_name: changed_value})
                        return result

                class Policy(_TestGitCapturePolicy):
                    def __init__(self): self.path_calls = self.packet_calls = self.file_calls = 0
                    def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                    def admit_paths(self, paths): self.path_calls += 1; return True
                    def admit_packet(self, packet): self.packet_calls += 1; return True
                    def admit_file(self, path, content): self.file_calls += 1; return True

                policy = Policy()
                adapter = GitWorkingTreeCaptureAdapter(
                    root, ("owned.txt",), self._capture_fixtures()._actor, exclusion_policy=policy,
                )
                wrapped = ChangedSecondRead()
                before_observations = base_store.capture_observations(key)
                before_events = base_store.events("workspace")
                before_head = base_store.read_head("workspace")
                before_artifacts = self._artifact_contents(base_store)

                with self.assertRaises(ConcurrentWriteError):
                    reconcile_capture(wrapped, adapter, idempotency_key=key)

                self.assertEqual(2, wrapped.reads)
                self.assertEqual(0, policy.file_calls)
                self.assertEqual(0, len(base_store.capture_observations(key)))
                self.assertEqual(before_observations, base_store.capture_observations(key))
                self.assertEqual(before_events, base_store.events("workspace"))
                self.assertEqual(before_head, base_store.read_head("workspace"))
                self.assertEqual(before_artifacts, self._artifact_contents(base_store))
                self.assertEqual(original, base_store.capture_operation(key))
                self.assertEqual("called\n", marker.read_text())

    def test_persisted_recovery_origin_and_inventory_keep_v1_identity_preimages(self):
        from ub_execute.context_bundle.identity import CanonicalRecord, canonical_record_sha256

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "capture-identity-v1-vector"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            journal = store.capture_operation(key)
            before = json.loads(store.read_artifact(journal.before_artifact_sha256))
            key_sha = hashlib.sha256(key.encode("utf-8")).hexdigest()
            expected_inventory = canonical_record_sha256(CanonicalRecord(
                f"capture-inventory:{key_sha}", 1, "runtime_change", 1,
                {
                    "role": "capture_inventory", "version": 1,
                    "operation_key": key, "paths": before["selected_paths"],
                },
            ))
            expected_origin = canonical_record_sha256(CanonicalRecord(
                f"capture-origin:{key_sha}", 1, "runtime_change", 1,
                {
                    "role": "capture_recovery_origin", "version": 1,
                    "operation_key": journal.idempotency_key,
                    "request_sha256": journal.request_sha256,
                    "before_artifact_sha256": journal.before_artifact_sha256,
                    "packet_artifact_sha256": journal.packet_artifact_sha256,
                    "expected_parent_sha256": journal.expected_parent_sha256,
                    "actor_json": dict(journal.actor),
                    "original_host_lease_id": journal.host_lease_id,
                    "capture_policy_identity": dict(journal.capture_policy),
                    "inventory_sha256": expected_inventory,
                },
            ))

            attempt = store.reserve_capture_recovery_attempt(
                key, origin_sha256=expected_origin, inventory_sha256=expected_inventory,
            )

        self.assertEqual(expected_inventory, attempt["inventory_sha256"])
        self.assertEqual(expected_origin, attempt["origin_sha256"])
        self.assertEqual(1, attempt["generation"])

    def test_legacy_import_uses_the_saved_before_artifact_reference(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter,
        )
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.identity import CanonicalRecord, canonical_record_sha256

        with tempfile.TemporaryDirectory() as directory:
            key = "legacy-import-before-artifact-reference"
            root, database, _marker, store, original, _ticket = self._legacy_published_recovery(
                directory, key, after_bytes=b"observed recovered bytes",
            )
            before_manifest = json.loads(store.read_artifact(original.before_artifact_sha256))
            (root / "other.txt").write_bytes(b"different selected inventory")

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            alternate = GitWorkingTreeCaptureAdapter(
                root, ("other.txt",), self._actor, exclusion_policy=Policy(),
            ).snapshot_for_policy(CapturePolicyIdentity("recovery-policy", "v1", "c" * 64))
            alternate_sha = store.put_artifact(alternate, "application/vnd.spec-relay.snapshot+json")
            self.assertNotEqual(original.before_artifact_sha256, alternate_sha)

            db = sqlite3.connect(database)
            try:
                db.execute(
                    "UPDATE bundle_capture_operations SET request_sha256=? WHERE idempotency_key=?",
                    (alternate_sha, key),
                )
                db.commit()
            finally:
                db.close()

            journal = store.capture_operation(key)
            key_sha = hashlib.sha256(key.encode("utf-8")).hexdigest()
            expected_inventory = canonical_record_sha256(CanonicalRecord(
                f"capture-inventory:{key_sha}", 1, "runtime_change", 1,
                {
                    "role": "capture_inventory", "version": 1,
                    "operation_key": key, "paths": before_manifest["selected_paths"],
                },
            ))
            expected_origin = canonical_record_sha256(CanonicalRecord(
                f"capture-origin:{key_sha}", 1, "runtime_change", 1,
                {
                    "role": "capture_recovery_origin", "version": 1,
                    "operation_key": journal.idempotency_key,
                    "request_sha256": journal.request_sha256,
                    "before_artifact_sha256": journal.before_artifact_sha256,
                    "packet_artifact_sha256": journal.packet_artifact_sha256,
                    "expected_parent_sha256": journal.expected_parent_sha256,
                    "actor_json": dict(journal.actor),
                    "original_host_lease_id": journal.host_lease_id,
                    "capture_policy_identity": dict(journal.capture_policy),
                    "inventory_sha256": expected_inventory,
                },
            ))

            for field in ("origin", "inventory"):
                bad_origin = "e" * 64 if expected_origin != "e" * 64 else "d" * 64
                bad_inventory = "c" * 64 if expected_inventory != "c" * 64 else "b" * 64
                with self.subTest(field=field), self.assertRaises(DigestMismatchError):
                    store.import_legacy_capture_recovery_attempt(
                        key,
                        origin_sha256=bad_origin if field == "origin" else expected_origin,
                        inventory_sha256=bad_inventory if field == "inventory" else expected_inventory,
                    )
                self.assertEqual((), store.capture_recovery_attempts(key))

            imported = store.import_legacy_capture_recovery_attempt(
                key, origin_sha256=expected_origin, inventory_sha256=expected_inventory,
            )
            self.assertEqual(expected_inventory, imported["inventory_sha256"])
            self.assertEqual(expected_origin, imported["origin_sha256"])
            self.assertEqual(0, imported["generation"])
            self.assertEqual(original.before_artifact_sha256, store.capture_operation(key).before_artifact_sha256)

    def test_legacy_saved_patch_is_reused_when_no_observation_rows_exist(self):
        from ub_execute.context_bundle.capture import CaptureJournal, CaptureState, reconcile_capture

        actor = {"principal_id": "legacy-operator", "issuer": "local"}
        after_sha = "a" * 64
        patch_sha = "b" * 64
        cases = (
            ("legacy-patch-fallback", {
                "category": "completed", "workspace_artifact_sha256": after_sha,
                "patch_sha256": patch_sha,
            }, patch_sha, False),
            ("legacy-patch-unavailable-fallback", {
                "category": "completed", "workspace_artifact_sha256": after_sha,
                "patch_unavailable": True,
            }, None, True),
        )
        for key, outcome, expected_patch, expected_unavailable in cases:
            journal = CaptureJournal(
                key, "c" * 64, CaptureState.CLEANUP_PENDING,
                "d" * 64, "e" * 64, after_sha, None,
                outcome, actor, "original-resource:1:2", "f" * 64,
            )

            class LegacyStore:
                def __init__(self):
                    self.recovery = None
                    self.finished = []
                def capture_operation(self, requested_key): return journal
                def capture_pending_recovery(self, requested_key): return None
                def capture_observations(self, requested_key): return ()
                def recover_capture(self, requested_key, **kwargs):
                    self.recovery = (requested_key, kwargs)
                    return "cleanup_pending"
                def finish_capture_cleanup(self, requested_key): self.finished.append(requested_key)

            class Adapter:
                def __init__(self): self.released = []; self.snapshots = 0
                def admitted_actor(self): return actor
                def acquire_edit_lease(self, operation_id): return "recovery-resource:1:2"
                def release_edit_lease(self, lease_id): self.released.append(lease_id); return True
                def lease_resource_matches(self, old, new): return old.rsplit(":", 2)[1:] == new.rsplit(":", 2)[1:]
                def snapshot(self):
                    self.snapshots += 1
                    raise AssertionError("A saved after artifact must not trigger a fresh snapshot.")

            with self.subTest(key=key):
                store, adapter = LegacyStore(), Adapter()
                result = reconcile_capture(store, adapter, idempotency_key=journal.idempotency_key)

                self.assertEqual("committed", result.status)
                self.assertEqual(
                    (journal.idempotency_key, {
                        "expected_state": "cleanup_pending", "old_lease_id": journal.host_lease_id,
                        "recovery_lease_id": "recovery-resource:1:2", "after_sha": after_sha,
                        "patch_sha": expected_patch, "patch_unavailable": expected_unavailable,
                    }),
                    store.recovery,
                )
                self.assertEqual(["recovery-resource:1:2"], adapter.released)
                self.assertEqual(0, adapter.snapshots)
                self.assertEqual([journal.idempotency_key], store.finished)

    def test_saved_patch_uses_the_latest_durable_observation(self):
        from ub_execute.context_bundle.capture import CaptureJournal, CaptureState, reconcile_capture

        actor = {"principal_id": "legacy-operator", "issuer": "local"}
        after_sha = "a" * 64
        observations = (
            {"patch_artifact_sha256": "b" * 64, "patch_unavailable": False},
            {"patch_artifact_sha256": "c" * 64, "patch_unavailable": False},
        )
        journal = CaptureJournal(
            "saved-latest-patch-observation", "c" * 64, CaptureState.CLEANUP_PENDING,
            "d" * 64, "e" * 64, after_sha, None,
            {"category": "completed", "workspace_artifact_sha256": after_sha,
             "patch_artifact_sha256": "f" * 64},
            actor, "original-resource:1:2", "f" * 64,
        )

        class LegacyStore:
            def __init__(self): self.recovery = None
            def capture_operation(self, requested_key): return journal
            def capture_pending_recovery(self, requested_key): return None
            def capture_observations(self, requested_key): return observations
            def recover_capture(self, requested_key, **kwargs):
                self.recovery = (requested_key, kwargs)
                return "cleanup_pending"
            def finish_capture_cleanup(self, requested_key): return None

        class Adapter:
            def __init__(self): self.snapshots = 0
            def admitted_actor(self): return actor
            def acquire_edit_lease(self, operation_id): return "recovery-resource:1:2"
            def release_edit_lease(self, lease_id): return True
            def lease_resource_matches(self, old, new): return old.rsplit(":", 2)[1:] == new.rsplit(":", 2)[1:]
            def snapshot(self):
                self.snapshots += 1
                raise AssertionError("A saved after artifact must not trigger a new snapshot.")

        store, adapter = LegacyStore(), Adapter()
        result = reconcile_capture(store, adapter, idempotency_key=journal.idempotency_key)
        self.assertEqual("committed", result.status)
        self.assertEqual(observations[-1]["patch_artifact_sha256"], store.recovery[1]["patch_sha"])
        self.assertFalse(store.recovery[1]["patch_unavailable"])
        self.assertEqual(0, adapter.snapshots)

    def test_recovery_attempt_reread_rejects_each_changed_origin_reference(self):
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture,
        )
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        changed_values = {
            "operation_key": "other-operation",
            "origin_sha256": "f" * 64,
            "inventory_sha256": "e" * 64,
        }
        for field_name, changed_value in changed_values.items():
            with self.subTest(field=field_name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "repo"
                root.mkdir()
                self._git_root(root)
                (root / "owned.txt").write_bytes(b"before")
                database = root / "context.sqlite3"
                marker = Path(directory) / "callback-count.txt"
                key = "attempt-origin-reread-" + field_name
                self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
                base_store = BundleStore(database)

                class ChangedAttemptStore:
                    def __getattr__(self, name): return getattr(base_store, name)
                    def acquire_capture_recovery_attempt(self, requested_key, expected, adapter):
                        acquired = base_store.acquire_capture_recovery_attempt(requested_key, expected, adapter)
                        return acquired | {field_name: changed_value}

                class Policy(_TestGitCapturePolicy):
                    def __init__(self): self.file_calls = 0
                    def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                    def admit_file(self, path, content): self.file_calls += 1; return True

                policy = Policy()
                adapter = GitWorkingTreeCaptureAdapter(
                    root, ("owned.txt",), self._actor, exclusion_policy=policy,
                )
                observations_before = base_store.capture_observations(key)
                events_before = base_store.events("workspace")
                with self.assertRaises(ConcurrentWriteError):
                    reconcile_capture(ChangedAttemptStore(), adapter, idempotency_key=key)

                durable = base_store.capture_recovery_attempts(key)
                self.assertEqual(1, len(durable))
                self.assertEqual("acquired", durable[0]["phase"])
                self.assertEqual(0, policy.file_calls)
                self.assertEqual(observations_before, base_store.capture_observations(key))
                self.assertEqual(events_before, base_store.events("workspace"))
                self.assertEqual("called\n", marker.read_text())

                # The malformed returned view cannot release or retarget the durable ticket.
                pending = base_store.mark_capture_recovery_release_pending(key, durable[0], adapter)
                self.assertTrue(base_store.release_capture_recovery_attempt(
                    key, pending, adapter, published=False,
                ))
                self.assertEqual("closed_prepublication", base_store.capture_recovery_attempts(key)[0]["phase"])
                self.assertEqual(observations_before, base_store.capture_observations(key))
                self.assertEqual(events_before, base_store.events("workspace"))
                self.assertEqual("called\n", marker.read_text())

    def test_legacy_recovery_rejects_each_single_corrupt_history_pointer(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError, DigestMismatchError, ValidationError

        cases = (
            "active_lease", "original_ticket", "wrong_resource", "missing_observation",
            "bad_sequence", "wrong_after", "missing_event", "bad_event_digest",
            "bad_event_payload", "bad_event_type", "bad_event_parent",
        )
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                key = "legacy-corrupt-" + case
                root, database, marker, store, journal, ticket = self._legacy_published_recovery(
                    directory, key, after_bytes=b"saved changed bytes",
                )
                if case == "active_lease":
                    self._execute_sql(database, "UPDATE bundle_capture_lease SET lease_state='active' WHERE lease_id=1")
                elif case == "original_ticket":
                    db = sqlite3.connect(database)
                    try:
                        db.execute(
                            "UPDATE bundle_capture_lease SET recovery_lease_id=(SELECT host_lease_id "
                            "FROM bundle_capture_operations WHERE idempotency_key=?) WHERE lease_id=1",
                            (key,),
                        )
                        db.commit()
                    finally:
                        db.close()
                elif case == "wrong_resource":
                    device, inode = ticket.rsplit(":", 2)[1:]
                    changed_ticket = f"{'a' * 32}:{device}:{int(inode) + 1}"
                    db = sqlite3.connect(database)
                    try:
                        db.execute("UPDATE bundle_capture_lease SET recovery_lease_id=? WHERE lease_id=1", (changed_ticket,))
                        db.commit()
                    finally:
                        db.close()
                elif case == "missing_observation":
                    db = sqlite3.connect(database)
                    try:
                        db.execute("DROP TRIGGER bundle_capture_observations_no_delete")
                        db.execute("DELETE FROM bundle_capture_observations WHERE operation_key=?", (key,))
                        db.commit()
                    finally:
                        db.close()
                elif case == "bad_sequence":
                    db = sqlite3.connect(database)
                    try:
                        db.execute("DROP TRIGGER bundle_capture_observations_no_update")
                        db.execute(
                            "UPDATE bundle_capture_observations SET sequence=sequence+1 WHERE operation_key=?",
                            (key,),
                        )
                        db.commit()
                    finally:
                        db.close()
                elif case.startswith("bad_event_") or case == "missing_event":
                    db = sqlite3.connect(database)
                    try:
                        if case == "missing_event":
                            db.execute("DROP TRIGGER bundle_events_no_delete")
                            db.execute(
                                "DELETE FROM bundle_events WHERE idempotency_key=?",
                                (f"capture-recovery:{key}:1",),
                            )
                        else:
                            db.execute("DROP TRIGGER bundle_events_no_update")
                            fields = {
                                "bad_event_digest": ("event_sha256", "f" * 64),
                                "bad_event_payload": ("payload", "{}"),
                                "bad_event_type": ("event_type", "unrelated_event"),
                                "bad_event_parent": ("parent_sha256", "e" * 64),
                            }
                            column, value = fields[case]
                            db.execute(
                                f"UPDATE bundle_events SET {column}=? WHERE idempotency_key=?",
                                (value, f"capture-recovery:{key}:1"),
                            )
                        db.commit()
                    finally:
                        db.close()
                else:
                    db = sqlite3.connect(database)
                    try:
                        db.execute(
                            "UPDATE bundle_capture_operations SET after_artifact_sha256=? WHERE idempotency_key=?",
                            (journal.before_artifact_sha256, key),
                        )
                        db.commit()
                    finally:
                        db.close()

                tables = (
                    "bundle_capture_operations", "bundle_capture_lease", "bundle_capture_recovery_attempt",
                    "bundle_capture_observations", "bundle_events", "bundle_heads",
                )

                def snapshot_rows():
                    connection = sqlite3.connect(database)
                    try:
                        return {
                            name: connection.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall()
                            for name in tables
                        }
                    finally:
                        connection.close()

                corrupted_state = snapshot_rows()
                class Policy(_TestGitCapturePolicy):
                    def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                adapter = GitWorkingTreeCaptureAdapter(
                    root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
                )
                with self.assertRaises((ConcurrentWriteError, DigestMismatchError, ValidationError)):
                    reconcile_capture(store, adapter, idempotency_key=key)
                self.assertEqual(corrupted_state, snapshot_rows())
                self.assertEqual((), store.capture_recovery_attempts(key))
                self.assertEqual("called\n", marker.read_text())

    def test_legacy_recovery_rejects_semantically_wrong_rehashed_event_fields(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import DigestMismatchError

        for field in ("event_type", "payload"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                key = "legacy-rehashed-event-" + field
                root, database, marker, store, _original_journal, _ticket = self._legacy_published_recovery(
                    directory, key, after_bytes=b"saved changed bytes",
                )
                journal = store.capture_operation(key)
                event_key = f"capture-recovery:{key}:1"
                if field == "event_type":
                    self._rewrite_workspace_event(
                        database, event_key, event_type="unrelated_workspace_event",
                    )
                else:
                    event = next(item for item in store.events("workspace") if item["idempotency_key"] == event_key)
                    payload = dict(event["payload"])
                    payload["observed_after_artifact_sha256"] = "f" * 64
                    self._rewrite_workspace_event(database, event_key, payload=payload)
                rows_before = self._query_sql(
                    database,
                    "SELECT revision,event_type,payload,idempotency_key,event_sha256,parent_sha256 "
                    "FROM bundle_events WHERE stream='workspace' ORDER BY revision",
                )

                class Policy(_TestGitCapturePolicy):
                    def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

                adapter = GitWorkingTreeCaptureAdapter(
                    root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
                )
                with self.assertRaises(DigestMismatchError):
                    reconcile_capture(store, adapter, idempotency_key=key)

                self.assertEqual((), store.capture_recovery_attempts(key))
                self.assertEqual(journal, store.capture_operation(key))
                self.assertEqual(rows_before, self._query_sql(
                    database,
                    "SELECT revision,event_type,payload,idempotency_key,event_sha256,parent_sha256 "
                    "FROM bundle_events WHERE stream='workspace' ORDER BY revision",
                ))
                self.assertEqual("called\n", marker.read_text())

    def test_recovery_ignores_unrelated_gap_event_when_finding_exact_publication(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture

        with tempfile.TemporaryDirectory() as directory:
            key = "recovery-gap-event-exact-match"
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            store.append_event(
                "workspace", len(store.events("workspace")), "workspace_capture_gap",
                {"capture_key": "another-operation"}, idempotency_key="another-operation-gap",
            )
            before_count = len(store.events("workspace"))

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            result = reconcile_capture(store, adapter, idempotency_key=key)
            events = store.events("workspace")
            attempt = store.capture_recovery_attempts(key)[0]

            self.assertEqual("unknown_after_restart", result.status)
            self.assertEqual(before_count + 1, len(events))
            self.assertEqual("another-operation-gap", events[0]["idempotency_key"])
            self.assertEqual(f"capture-recovery:{key}:1", events[1]["idempotency_key"])
            self.assertEqual(events[1]["event_sha256"], attempt["published_event_sha256"])
            self.assertEqual(1, len(store.capture_observations(key)))
            self.assertEqual("called\n", marker.read_text())

    def test_recovery_publication_rejects_a_triggered_observation_pointer_reset_atomically(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            key = "recovery-publication-zero-sequence-trigger"
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)
            journal_before = store.capture_operation(key)
            events_before = store.events("workspace")
            head_before = store.read_head("workspace")
            self._execute_sql(
                database,
                "CREATE TRIGGER reset_recovery_sequence_after_state_update "
                "AFTER UPDATE OF state ON bundle_capture_operations "
                "WHEN NEW.idempotency_key='recovery-publication-zero-sequence-trigger' "
                "AND NEW.state='unknown_after_restart' "
                "BEGIN UPDATE bundle_capture_operations SET observation_sequence=0, "
                "observation_sha256=NULL WHERE idempotency_key=NEW.idempotency_key; END",
            )

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual(journal_before, store.capture_operation(key))
            self.assertEqual((), store.capture_observations(key))
            self.assertEqual(events_before, store.events("workspace"))
            self.assertEqual(head_before, store.read_head("workspace"))
            self.assertEqual("closed_prepublication", store.capture_recovery_attempts(key)[0]["phase"])
            self.assertEqual("called\n", marker.read_text())

    def test_recovery_rejects_an_operation_disappearing_between_public_reads(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            key = "recovery-operation-disappears-between-reads"
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            base_store = BundleStore(database)

            class MissingSecondRead:
                def __init__(self): self.read_count = 0
                def __getattr__(self, name): return getattr(base_store, name)
                def capture_operation(self, operation_key):
                    self.read_count += 1
                    if self.read_count == 2:
                        return None
                    return base_store.capture_operation(operation_key)

            class Policy(_TestGitCapturePolicy):
                def __init__(self): self.file_reads = 0
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_file(self, path, content):
                    self.file_reads += 1
                    return True

            wrapped = MissingSecondRead()
            policy = Policy()
            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=policy,
            )
            journal_before = base_store.capture_operation(key)
            artifacts_before = self._artifact_contents(base_store)
            observations_before = base_store.capture_observations(key)
            events_before = base_store.events("workspace")
            head_before = base_store.read_head("workspace")

            with self.assertRaises(ConcurrentWriteError):
                reconcile_capture(wrapped, adapter, idempotency_key=key)

            self.assertEqual(2, wrapped.read_count)
            self.assertEqual(0, policy.file_reads)
            self.assertEqual(journal_before, base_store.capture_operation(key))
            self.assertEqual(artifacts_before, self._artifact_contents(base_store))
            self.assertEqual(observations_before, base_store.capture_observations(key))
            self.assertEqual(events_before, base_store.events("workspace"))
            self.assertEqual(head_before, base_store.read_head("workspace"))
            self.assertEqual("closed_prepublication", base_store.capture_recovery_attempts(key)[0]["phase"])
            self.assertEqual("called\n", marker.read_text())

    def test_saved_after_read_rejects_a_valid_observation_published_after_its_journal_snapshot(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture
        from ub_execute.context_bundle.errors import DigestMismatchError
        from ub_execute.context_bundle.storage import BundleStore

        with tempfile.TemporaryDirectory() as directory:
            key = "recovery-observation-advances-after-journal-read"
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")

            class RacingStore(BundleStore):
                race_status = None
                publish_between_reads = False

                def capture_observations(self, operation_key):
                    if self.publish_between_reads:
                        self.publish_between_reads = False
                        self.race_status = self.recover_capture(
                            operation_key, expected_state="reconciled",
                            old_lease_id=initial.host_lease_id,
                            recovery_lease_id="concurrent-recovery-ticket",
                            after_sha=changed_after, patch_unavailable=True,
                        )
                    return super().capture_observations(operation_key)

            store = RacingStore(database)
            initial = store.capture_operation(key)
            first_after = store.put_artifact(b"first saved recovery bytes", "application/octet-stream")
            store.observe_capture(
                key, expected_state="callback_running", next_state="incomplete",
                after_sha=first_after, category="callback_error", patch_unavailable="adapter_unavailable",
            )
            store.observe_capture(
                key, expected_state="incomplete", next_state="reconciled",
                after_sha=first_after, category="observed_gap", patch_unavailable="adapter_unavailable",
            )
            changed_after = store.put_artifact(b"second concurrent recovery bytes", "application/octet-stream")
            observations_before = store.capture_observations(key)
            events_before = store.events("workspace")
            store.publish_between_reads = True

            class Policy(_TestGitCapturePolicy):
                def identity(self):
                    return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)
                def admit_file(self, path, content):
                    raise AssertionError("stale journal validation must not read current files")

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            with self.assertRaises(DigestMismatchError):
                reconcile_capture(store, adapter, idempotency_key=key)

            self.assertEqual("observed_gap", store.race_status)
            self.assertEqual((), store.capture_recovery_attempts(key))
            operation_after_race = store.capture_operation(key)
            observations_after_race = store.capture_observations(key)
            events_after_race = store.events("workspace")
            self.assertEqual("reconciled", operation_after_race.state.value)
            self.assertEqual(changed_after, operation_after_race.after_artifact_sha256)
            self.assertEqual(len(observations_before) + 1, len(observations_after_race))
            self.assertEqual(changed_after, observations_after_race[-1]["after_artifact_sha256"])
            self.assertEqual(len(events_before) + 1, len(events_after_race))
            self.assertEqual(f"capture-recovery:{key}:3", events_after_race[-1]["idempotency_key"])
            self.assertEqual(("release_pending", "concurrent-recovery-ticket"), store.capture_pending_recovery(key))
            self.assertEqual(operation_after_race, store.capture_operation(key))
            self.assertEqual(observations_after_race, store.capture_observations(key))
            self.assertEqual(events_after_race, store.events("workspace"))
            self.assertEqual("called\n", marker.read_text())

    def test_recovery_lease_reuse_rejects_absent_and_stale_local_handle(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            holder = self._adapter(root)
            edit_lease = holder.acquire_edit_lease("another adapter holds the lock")
            _, device, inode = edit_lease.rsplit(":", 2)
            ticket = f"{'0' * 32}:{device}:{inode}"
            contender = self._adapter(root)

            with self.assertRaises(ConcurrentWriteError):
                contender.acquire_recovery_lease(ticket, 1, "owner-one")
            self.assertFalse(contender.recovery_lease_valid(ticket, 1, "owner-one"))
            self.assertTrue(holder.edit_lease_valid(edit_lease))
            self.assertTrue(holder.release_edit_lease(edit_lease))

            owner = self._adapter(root)
            self.assertEqual(ticket, owner.acquire_recovery_lease(ticket, 1, "owner-one"))
            self.assertTrue(owner.recovery_lease_valid(ticket, 1, "owner-one"))
            lock_path = root / ".git" / "spec-relay-capture.lock"
            saved_lock = root / ".git" / "spec-relay-capture.lock.saved"
            lock_path.rename(saved_lock)
            lock_path.touch()
            try:
                self.assertFalse(owner.edit_lease_valid(ticket))
                with self.assertRaises(ConcurrentWriteError):
                    owner.acquire_recovery_lease(ticket, 1, "owner-one")
                self.assertFalse(owner.edit_lease_valid(ticket))
            finally:
                lock_path.unlink()
                saved_lock.rename(lock_path)
            self.assertTrue(owner.recovery_lease_valid(ticket, 1, "owner-one"))
            self.assertTrue(owner.release_recovery_lease(ticket, 1, "owner-one"))

    def test_recovery_cleanup_ready_reuse_and_owner_checks_preserve_the_lock(self):
        from ub_execute.context_bundle.errors import ConcurrentWriteError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            owner = self._adapter(root)
            if not callable(getattr(owner, "mark_recovery_cleanup_ready", None)):
                self.skipTest("The cleanup-ready API is not present in the preserved baseline.")
            ticket = self._ticket(owner)
            self.assertEqual(ticket, owner.acquire_recovery_lease(ticket, 4, "owner-four"))
            self.assertTrue(owner.mark_recovery_cleanup_ready(ticket, 4, "owner-four"))
            self.assertTrue(owner.recovery_lease_cleanup_ready(ticket, 4, "owner-four"))

            self.assertEqual(ticket, owner.acquire_recovery_lease(ticket, 4, "owner-four"))
            self.assertTrue(owner.recovery_lease_cleanup_ready(ticket, 4, "owner-four"))
            self.assertFalse(owner.mark_recovery_cleanup_ready(ticket, 4, "other-owner"))
            self.assertFalse(owner.release_recovery_lease(ticket, 4, "other-owner"))
            self.assertTrue(owner.recovery_lease_cleanup_ready(ticket, 4, "owner-four"))

            contender = self._adapter(root)
            with self.assertRaises(ConcurrentWriteError):
                contender.acquire_recovery_lease(ticket, 4, "owner-four")
            self.assertTrue(owner.release_recovery_lease(ticket, 4, "owner-four"))
            self.assertFalse(owner.edit_lease_valid(ticket))
            self.assertEqual(ticket, contender.acquire_recovery_lease(ticket, 4, "owner-four"))
            self.assertTrue(contender.recovery_lease_valid(ticket, 4, "owner-four"))
            self.assertTrue(contender.release_recovery_lease(ticket, 4, "owner-four"))

    def test_public_attempt_read_rejects_an_extra_sqlite_row_value(self):
        import sqlite3 as sqlite_module
        from ub_execute.context_bundle.capture import (
            CapturePolicyIdentity, GitWorkingTreeCaptureAdapter, reconcile_capture,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "public-attempt-row-extra-value"
            self._leave_interrupted_git_capture(root, database, key, marker, b"partial after")
            store = BundleStore(database)

            class Policy(_TestGitCapturePolicy):
                def identity(self): return CapturePolicyIdentity("recovery-policy", "v1", "c" * 64)

            adapter = GitWorkingTreeCaptureAdapter(
                root, ("owned.txt",), self._actor, exclusion_policy=Policy(),
            )
            result = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("unknown_after_restart", result.status)
            original_attempts = store.capture_recovery_attempts(key)
            self.assertEqual(1, len(original_attempts))

            expected_columns = (
                "operation_key", "generation", "ticket_id", "origin_sha256", "inventory_sha256",
                "original_journal_version", "operation_journal_version", "owner_nonce", "phase",
                "attempt_row_version", "published_observation_sequence", "published_event_sha256", "updated_at",
            )
            extra_rows = []
            real_connect = sqlite_module.connect

            def add_extra_selected_value(cursor, row):
                columns = tuple(item[0] for item in cursor.description or ())
                if columns == expected_columns:
                    extra_rows.append(columns)
                    return tuple(row) + ("unexpected-extra-column",)
                return tuple(row)

            def connect_with_adversarial_row_factory(*args, **kwargs):
                connection = real_connect(*args, **kwargs)
                connection.row_factory = add_extra_selected_value
                return connection

            with patch("ub_execute.context_bundle.storage.sqlite3.connect", side_effect=connect_with_adversarial_row_factory):
                with self.assertRaises(ValueError):
                    store.capture_recovery_attempts(key)

            self.assertEqual([expected_columns], extra_rows)
            self.assertEqual(original_attempts, store.capture_recovery_attempts(key))
            self.assertEqual(1, len(store.capture_observations(key)))
            self.assertEqual(1, len(store.events("workspace")))
            self.assertEqual("called\n", marker.read_text())

    def test_saved_recovery_patch_uses_latest_observation_and_unavailable_marker(self):
        from ub_execute.context_bundle.capture import CaptureJournal, CaptureState, reconcile_capture

        actor = {"principal_id": "legacy-operator", "issuer": "local"}
        after_sha = "a" * 64
        cases = (
            (
                "latest-patch-wins",
                (
                    {"patch_artifact_sha256": "b" * 64, "patch_unavailable": False},
                    {"patch_artifact_sha256": "c" * 64, "patch_unavailable": False},
                ),
                "c" * 64, False,
            ),
            (
                "latest-unavailable-wins",
                (
                    {"patch_artifact_sha256": "b" * 64, "patch_unavailable": False},
                    {"patch_artifact_sha256": None, "patch_unavailable": True},
                ),
                None, True,
            ),
        )
        for key, observations, expected_patch, expected_unavailable in cases:
            journal = CaptureJournal(
                key, "c" * 64, CaptureState.CLEANUP_PENDING,
                "d" * 64, "e" * 64, after_sha, None,
                {"category": "completed", "workspace_artifact_sha256": after_sha,
                 "patch_artifact_sha256": "d" * 64},
                actor, "original-resource:1:2", "f" * 64,
            )

            class LegacyStore:
                def __init__(self): self.recovery = None
                def capture_operation(self, requested_key): return journal
                def capture_pending_recovery(self, requested_key): return None
                def capture_observations(self, requested_key): return observations
                def recover_capture(self, requested_key, **kwargs):
                    self.recovery = (requested_key, kwargs)
                    return "cleanup_pending"
                def finish_capture_cleanup(self, requested_key): return None

            class Adapter:
                def __init__(self): self.snapshots = 0; self.released = []
                def admitted_actor(self): return actor
                def acquire_edit_lease(self, operation_id): return "recovery-resource:1:2"
                def release_edit_lease(self, lease_id): self.released.append(lease_id); return True
                def lease_resource_matches(self, old, new): return old.rsplit(":", 2)[1:] == new.rsplit(":", 2)[1:]
                def snapshot(self):
                    self.snapshots += 1
                    raise AssertionError("Saved recovery bytes must not trigger a new snapshot.")

            store, adapter = LegacyStore(), Adapter()
            result = reconcile_capture(store, adapter, idempotency_key=key)
            self.assertEqual("committed", result.status)
            self.assertEqual(expected_patch, store.recovery[1]["patch_sha"])
            self.assertEqual(expected_unavailable, store.recovery[1]["patch_unavailable"])
            self.assertEqual(0, adapter.snapshots)

    def test_reserved_attempt_identity_mismatches_fail_before_adapter_acquisition(self):
        from ub_execute.context_bundle.errors import DigestMismatchError

        for field in ("origin_sha256", "inventory_sha256"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                _root, _database, _marker, store, _journal, attempt, _origin, _inventory = (
                    self._reserved_interrupted_capture(directory, f"identity-mismatch-{field}")
                )
                original = attempt[field]
                replacement = "e" * 64 if original != "e" * 64 else "f" * 64
                self._execute_sql(
                    store.path,
                    f"UPDATE bundle_capture_recovery_attempt SET {field}='{replacement}' "
                    f"WHERE operation_key='{attempt['operation_key']}' AND generation={attempt['generation']}",
                )
                corrupted = store.capture_recovery_attempts(attempt["operation_key"])[0]

                class NoAcquisition:
                    calls = 0
                    def acquire_recovery_lease(self, *args): self.calls += 1

                adapter = NoAcquisition()
                with self.assertRaises(DigestMismatchError):
                    store.acquire_capture_recovery_attempt(attempt["operation_key"], corrupted, adapter)
                self.assertEqual(0, adapter.calls)
                self.assertEqual(corrupted, store.capture_recovery_attempts(attempt["operation_key"])[0])

    def test_reservation_rejects_each_wrong_origin_input_without_inserting_attempt(self):
        from ub_execute.context_bundle.capture import CapturePolicyIdentity
        from ub_execute.context_bundle.capture import _capture_inventory_sha256, _capture_origin_sha256, _parse_snapshot

        for field in ("origin_sha256", "inventory_sha256"):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "repo"
                root.mkdir()
                self._git_root(root)
                (root / "owned.txt").write_bytes(b"before")
                database = root / "context.sqlite3"
                marker = Path(directory) / "callback-count.txt"
                key = f"reservation-wrong-{field}"
                self._leave_interrupted_git_capture(root, database, key, marker, b"before")
                store = BundleStore(database)
                journal = store.capture_operation(key)
                snapshot = _parse_snapshot(store.read_artifact(journal.before_artifact_sha256), None)
                inventory = tuple(snapshot["selected_paths"])
                inventory_sha = _capture_inventory_sha256(key, inventory)
                origin_sha = _capture_origin_sha256(journal, inventory_sha)
                wrong = "e" * 64 if (origin_sha if field == "origin_sha256" else inventory_sha) != "e" * 64 else "f" * 64
                supplied_origin = wrong if field == "origin_sha256" else origin_sha
                supplied_inventory = wrong if field == "inventory_sha256" else inventory_sha
                with self.assertRaises(ConcurrentWriteError):
                    store.reserve_capture_recovery_attempt(
                        key, origin_sha256=supplied_origin, inventory_sha256=supplied_inventory,
                    )
                self.assertEqual((), store.capture_recovery_attempts(key))
                self.assertEqual(journal, store.capture_operation(key))

    def test_acquisition_interrupt_after_commit_keeps_the_new_owner(self):
        import inspect
        import sys
        from ub_execute.context_bundle.storage import BundleStore

        with tempfile.TemporaryDirectory() as directory:
            _root, _database, _marker, store, _journal, attempt, _origin, _inventory = (
                self._reserved_interrupted_capture(directory, "acquire-committed-return-interrupt")
            )
            root = Path(directory) / "repo"
            adapter = self._adapter(root)
            before = store.capture_recovery_attempts(attempt["operation_key"])[0]
            trace_state = {"raised": False}
            source, first_line = inspect.getsourcelines(BundleStore.acquire_capture_recovery_attempt)
            return_lines = [
                first_line + index for index, line in enumerate(source)
                if line.strip() == "return result"
            ]
            self.assertEqual(1, len(return_lines))
            return_line = return_lines[0]
            previous_trace = sys.gettrace()
            previous_local_traces = {}

            def interrupt_before_return(frame, event, argument):
                if event == "call":
                    previous_local = previous_trace(frame, event, argument) if previous_trace else None
                else:
                    previous_local = previous_local_traces.get(frame)
                    if previous_local is not None:
                        previous_local = previous_local(frame, event, argument)
                if previous_local is None:
                    previous_local_traces.pop(frame, None)
                else:
                    previous_local_traces[frame] = previous_local
                if (not trace_state["raised"] and event == "line"
                        and frame.f_code.co_name == "acquire_capture_recovery_attempt"
                        and frame.f_lineno == return_line):
                    trace_state["raised"] = True
                    raise KeyboardInterrupt("injected after acquisition commit")
                return interrupt_before_return

            sys.settrace(interrupt_before_return)
            try:
                with self.assertRaisesRegex(KeyboardInterrupt, "after acquisition commit"):
                    store.acquire_capture_recovery_attempt(attempt["operation_key"], before, adapter)
            finally:
                sys.settrace(previous_trace)

            self.assertTrue(trace_state["raised"])
            acquired = store.capture_recovery_attempts(attempt["operation_key"])[0]
            self.assertEqual("acquired", acquired["phase"])
            self.assertEqual(before["attempt_row_version"] + 1, acquired["attempt_row_version"])
            self.assertNotEqual(before["owner_nonce"], acquired["owner_nonce"])
            self.assertTrue(adapter.recovery_lease_valid(
                acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
            ))
            self.assertTrue(adapter.release_recovery_lease(
                acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
            ))

    def test_public_recovery_rejects_wrong_publication_ticket_without_partial_state(self):
        with tempfile.TemporaryDirectory() as directory:
            _root, _database, _marker, store, journal, attempt, _origin, _inventory = (
                self._reserved_interrupted_capture(directory, "wrong-publication-ticket")
            )
            adapter = self._adapter(Path(directory) / "repo")
            acquired = store.acquire_capture_recovery_attempt(attempt["operation_key"], attempt, adapter)
            wrong_ticket = acquired["ticket_id"] + "-wrong"
            operation_before = store.capture_operation(acquired["operation_key"])
            observations_before = store.capture_observations(acquired["operation_key"])
            attempts_before = store.capture_recovery_attempts(acquired["operation_key"])

            with self.assertRaisesRegex(ConcurrentWriteError, "not the acquired ticket for publication"):
                store.recover_capture(
                    acquired["operation_key"], expected_state=journal.state.value,
                    old_lease_id=journal.host_lease_id, recovery_lease_id=wrong_ticket,
                    after_sha=journal.before_artifact_sha256, patch_unavailable=True,
                    recovery_attempt=acquired,
                )

            self.assertEqual(operation_before, store.capture_operation(acquired["operation_key"]))
            self.assertEqual(observations_before, store.capture_observations(acquired["operation_key"]))
            self.assertEqual(attempts_before, store.capture_recovery_attempts(acquired["operation_key"]))
            self.assertTrue(adapter.recovery_lease_valid(
                acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
            ))
            adapter.release_recovery_lease(acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"])

    def test_publication_requires_matching_ticket_phase_and_empty_pointer_before_sql_update(self):
        import sqlite3 as sqlite_module

        with tempfile.TemporaryDirectory() as directory:
            _root, _database, _marker, store, journal, attempt, _origin, _inventory = (
                self._reserved_interrupted_capture(directory, "publication-phase-before-update")
            )
            requested_updates = []
            real_connect = sqlite_module.connect

            def authorizer(action, table, column, database_name, trigger_name):
                if action == sqlite_module.SQLITE_UPDATE and table == "bundle_capture_recovery_attempt":
                    requested_updates.append((table, column))
                return sqlite_module.SQLITE_OK

            def connect_with_public_authorizer(*args, **kwargs):
                connection = real_connect(*args, **kwargs)
                connection.set_authorizer(authorizer)
                return connection

            with patch(
                "ub_execute.context_bundle.storage.sqlite3.connect",
                side_effect=connect_with_public_authorizer,
            ), self.assertRaisesRegex(
                ConcurrentWriteError, "not the acquired ticket for publication"
            ):
                store.recover_capture(
                    attempt["operation_key"], expected_state=journal.state.value,
                    old_lease_id=journal.host_lease_id, recovery_lease_id=attempt["ticket_id"],
                    after_sha=journal.before_artifact_sha256, patch_unavailable=True,
                    recovery_attempt=attempt,
                )

            self.assertEqual([], requested_updates)
            self.assertEqual("callback_running", store.capture_operation(attempt["operation_key"]).state.value)
            self.assertEqual((), store.capture_observations(attempt["operation_key"]))
            self.assertEqual("reserved", store.capture_recovery_attempts(attempt["operation_key"])[0]["phase"])

    def test_changed_after_trigger_rejects_missing_event_and_invalid_no_event_observation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            self._git_root(root)
            (root / "owned.txt").write_bytes(b"before")
            database = root / "context.sqlite3"
            marker = Path(directory) / "callback-count.txt"
            key = "gap-no-event-trigger-changed-after"
            self._leave_interrupted_git_capture(root, database, key, marker, b"before")
            store = BundleStore(database)
            journal = store.capture_operation(key)
            before_sha = journal.before_artifact_sha256
            store.observe_capture(
                key, expected_state="callback_running", next_state="incomplete",
                after_sha=before_sha, category="callback_error", patch_unavailable=True,
            )
            journal = store.capture_operation(key)
            from ub_execute.context_bundle.capture import (
                _capture_inventory_sha256, _capture_origin_sha256, _parse_snapshot,
            )
            manifest = _parse_snapshot(store.read_artifact(before_sha), None)
            inventory = tuple(manifest["selected_paths"])
            inventory_sha = _capture_inventory_sha256(key, inventory)
            origin_sha = _capture_origin_sha256(journal, inventory_sha)
            reserved = store.reserve_capture_recovery_attempt(
                key, origin_sha256=origin_sha, inventory_sha256=inventory_sha,
            )
            adapter = self._adapter(root)
            acquired = store.acquire_capture_recovery_attempt(key, reserved, adapter)
            altered_after_sha = store.put_artifact(b"triggered changed after bytes")
            self._execute_sql(
                database,
                "CREATE TRIGGER alter_after_on_recovery_state AFTER UPDATE OF state "
                "ON bundle_capture_operations WHEN NEW.idempotency_key='" + key + "' BEGIN "
                "UPDATE bundle_capture_operations SET after_artifact_sha256='" + altered_after_sha
                + "' WHERE idempotency_key='" + key + "'; END",
            )
            operation_before = store.capture_operation(key)
            observations_before = store.capture_observations(key)
            attempts_before = store.capture_recovery_attempts(key)

            with self.assertRaises(DigestMismatchError):
                store.recover_capture(
                    key, expected_state="incomplete", old_lease_id=journal.host_lease_id,
                    recovery_lease_id=acquired["ticket_id"], after_sha=before_sha,
                    patch_unavailable=True, recovery_attempt=acquired,
                )

            self.assertEqual(operation_before, store.capture_operation(key))
            self.assertEqual(observations_before, store.capture_observations(key))
            self.assertEqual(attempts_before, store.capture_recovery_attempts(key))
            self.assertEqual([], store.events("workspace"))
            self.assertIsNone(store.read_head("workspace"))
            self.assertTrue(adapter.recovery_lease_valid(
                acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
            ))
            self.assertTrue(adapter.release_recovery_lease(
                acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
            ))

    def test_release_rejects_a_journal_version_advanced_after_release_pending(self):
        with tempfile.TemporaryDirectory() as directory:
            _root, database, _marker, store, _journal, reserved, _origin, _inventory = (
                self._reserved_interrupted_capture(directory, "release-stale-journal-version")
            )
            adapter = self._adapter(Path(directory) / "repo")
            acquired = store.acquire_capture_recovery_attempt(reserved["operation_key"], reserved, adapter)
            self.assertTrue(adapter.mark_recovery_cleanup_ready(
                acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
            ))
            pending = store.mark_capture_recovery_release_pending(
                acquired["operation_key"], acquired, adapter,
            )
            self._execute_sql(
                database,
                "UPDATE bundle_capture_operations SET journal_version=journal_version+1 "
                "WHERE idempotency_key='" + acquired["operation_key"] + "'",
            )
            operation_before = store.capture_operation(acquired["operation_key"])
            attempt_before = store.capture_recovery_attempts(acquired["operation_key"])[0]

            with self.assertRaisesRegex(ConcurrentWriteError, "journal version changed before cleanup"):
                store.release_capture_recovery_attempt(
                    acquired["operation_key"], pending, adapter, published=False,
                )

            self.assertEqual(operation_before, store.capture_operation(acquired["operation_key"]))
            self.assertEqual(attempt_before, store.capture_recovery_attempts(acquired["operation_key"])[0])
            self.assertEqual("release_pending", attempt_before["phase"])
            self.assertTrue(adapter.recovery_lease_valid(
                acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
            ))
            self.assertTrue(adapter.release_recovery_lease(
                acquired["ticket_id"], acquired["generation"], acquired["owner_nonce"],
            ))

    def test_publication_pointer_rejects_malformed_event_identity_before_digest_lookup(self):
        with tempfile.TemporaryDirectory() as directory:
            _root, database, _marker, store, journal, reserved, _origin, _inventory = (
                self._reserved_interrupted_capture(directory, "malformed-published-pointer")
            )
            adapter = self._adapter(Path(directory) / "repo")
            acquired = store.acquire_capture_recovery_attempt(reserved["operation_key"], reserved, adapter)
            store.recover_capture(
                reserved["operation_key"], expected_state=journal.state.value,
                old_lease_id=journal.host_lease_id, recovery_lease_id=acquired["ticket_id"],
                after_sha=journal.before_artifact_sha256, patch_unavailable=True,
                recovery_attempt=acquired,
            )
            published = store.capture_recovery_attempts(reserved["operation_key"])[0]
            self.assertEqual("release_pending", published["phase"])
            self._execute_sql(
                database,
                "UPDATE bundle_capture_recovery_attempt SET published_event_sha256='malformed' "
                "WHERE operation_key='" + reserved["operation_key"] + "' AND generation="
                + str(published["generation"]),
            )
            corrupted = store.capture_recovery_attempts(reserved["operation_key"])[0]

            with self.assertRaisesRegex(ConcurrentWriteError, "no published evidence"):
                store.verify_capture_recovery_publication(reserved["operation_key"], corrupted)

            self.assertEqual(corrupted, store.capture_recovery_attempts(reserved["operation_key"])[0])
            self.assertEqual(1, len(store.events("workspace")))
            self.assertTrue(adapter.recovery_lease_valid(
                published["ticket_id"], published["generation"], published["owner_nonce"],
            ))
            self.assertTrue(adapter.release_recovery_lease(
                published["ticket_id"], published["generation"], published["owner_nonce"],
            ))


class VersionedApplicabilityAndContentSchemaTests(unittest.TestCase):
    def test_direct_applicability_v1_records_each_obligation_without_parent_inheritance(self):
        records = _records()
        records[1]["source_refs"] = ["SRC-1"]
        records[1]["applicability"] = {"equals": {"platform": "ios"}}
        records[2]["applicability"] = {"equals": {"platform": "web"}}
        records[3]["applicability"] = {"equals": {"platform": "web"}}
        records.append({
            "id": "UJ-1", "kind": "user_journey", "revision": 1,
            "scenario_ids": ["SC-1"], "applicability": {"equals": {"tenant": "public"}},
        })

        validation = validate_bundle(records, target_inputs={"platform": "web"})
        manifest = getattr(validation, "direct_applicability", None)
        self.assertIsNotNone(manifest, "P0 must expose direct applicability for its profile consumer.")
        self.assertEqual("direct-applicability-v1", manifest.schema_version)
        self.assertEqual(64, len(manifest.target_snapshot_sha256))
        self.assertEqual(64, len(manifest.digest))
        self.assertEqual(
            ("AC-1", "REQ-1", "SC-1", "UJ-1"),
            manifest.required_record_ids,
        )
        results = manifest.results
        self.assertFalse(results["REQ-1"].value)
        self.assertTrue(results["AC-1"].value)
        self.assertTrue(results["SC-1"].value)
        self.assertIsNone(results["UJ-1"].value)
        self.assertEqual({"equals": {"platform": "ios"}}, dict(results["REQ-1"].predicate))
        self.assertEqual("SRC-1", results["REQ-1"].source_provenance[0].record_id)
        self.assertEqual(("UJ-1",), manifest.blocking_record_ids)

        # The v1 obligation manifest retains its own version and required set.
        self.assertEqual("obligation-manifest-v1", validation.obligations.policy_version)
        self.assertEqual(("AC-1", "REQ-1", "SC-1", "UJ-1"), validation.obligations.required_ids)
        self.assertEqual({"SC-1": True}, dict(validation.obligations.applicability))
        self.assertFalse(validation.freeze_ready)

    def test_record_content_schema_is_separate_from_generic_graph_validity(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        generic = CanonicalRecord("DOM-EMPTY", 1, "domain_concept", 1, {})
        validation = validate_graph_bundle((generic,), (), mode="canonical")
        completeness = getattr(validation, "content_completeness", None)
        self.assertIsNotNone(completeness, "P0 must expose content completeness separately.")
        self.assertEqual("spec-relay-content-v1", completeness.schema_version)
        self.assertFalse(completeness.complete)
        self.assertTrue(any(
            finding.record_id == "DOM-EMPTY" and finding.field == "meaning"
            for finding in completeness.findings
        ))
        self.assertTrue(validation.valid, "Content completeness must not alter graph validity.")
        self.assertTrue(validation.canonicalizable)
        self.assertFalse(validation.freeze_ready)

    def test_record_content_schema_uses_underlying_source_and_anchor_digests(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        source = CanonicalRecord("SRC-SCHEMA", 1, "source", 1, {
            "authority": {
                "source_type": "approved_spec", "decision_status": "draft",
                "approval_refs": [], "applicability": None,
            },
            "locator": "spec.md#source",
            "raw_artifact_ref": {
                "digest": "a" * 64, "media_type": "text/plain", "byte_length": 4,
            },
            "inclusion_reason": "Defines the requested behavior.",
        })
        anchor = CanonicalRecord("ANCHOR-SCHEMA", 1, "repository_anchor", 1, {
            "repository_revision": "b" * 40, "path": "src/example.py",
            "symbol": "run", "digest": "c" * 64, "status": "existing",
        })
        valid = validate_graph_bundle((source, anchor), (), mode="canonical")
        complete = getattr(valid, "content_completeness", None)
        self.assertIsNotNone(complete)
        self.assertTrue(complete.complete)

        bad_source = CanonicalRecord("SRC-BAD-SCHEMA", 1, "source", 1, {
            **dict(source.body),
            "raw_artifact_ref": {
                "digest": "not-a-sha256", "media_type": "text/plain", "byte_length": 4,
            },
        })
        incomplete = validate_graph_bundle((bad_source,), (), mode="canonical").content_completeness
        self.assertTrue(any(
            finding.record_id == "SRC-BAD-SCHEMA" and finding.field == "raw_artifact_ref.digest"
            for finding in incomplete.findings
        ), "A source-byte reference needs its own valid digest.")

    def test_source_authority_content_requires_fields_without_authenticating_labels(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        body = {
            "authority": {"decision_status": "draft"},
            "locator": "spec.md#source",
            "raw_artifact_ref": {
                "digest": "a" * 64, "media_type": "text/plain", "byte_length": 4,
            },
            "inclusion_reason": "Defines the requested behavior.",
        }
        draft = CanonicalRecord("SRC-AUTHORITY-SCHEMA", 1, "source", 1, body)
        draft_validation = validate_graph_bundle((draft,), (), mode="canonical")
        draft_completeness = draft_validation.content_completeness
        self.assertFalse(draft_completeness.complete)
        self.assertTrue({
            "authority.source_type", "authority.approval_refs", "authority.applicability",
        } <= {
            finding.field for finding in draft_completeness.findings
            if finding.record_id == draft.id
        })

        complete_draft = CanonicalRecord("SRC-AUTHORITY-DRAFT", 1, "source", 1, {
            **body,
            "authority": {
                "source_type": "approved_spec",
                "decision_status": "draft",
                "approval_refs": [],
                "applicability": None,
            },
        })
        complete_validation = validate_graph_bundle((complete_draft,), (), mode="canonical")
        self.assertTrue(complete_validation.content_completeness.complete)

        labeled_approval = CanonicalRecord("SRC-AUTHORITY-LABEL", 1, "source", 1, {
            **body,
            "authority": {
                "source_type": "approved_spec",
                "decision_status": "approved",
                "approval_refs": ["approval-record-1"],
                "applicability": {"equals": {"platform": "web"}},
            },
        })
        labeled_validation = validate_graph_bundle((labeled_approval,), (), mode="canonical")
        self.assertTrue(labeled_validation.content_completeness.complete)
        self.assertFalse(labeled_validation.authority_resolved)
        self.assertTrue(any(
            finding.record_id == labeled_approval.id
            for finding in labeled_validation.authority_findings
        ), "Content labels and references must not authenticate source approval.")

    def test_content_shape_families_accept_valid_references_and_reject_bad_links(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        target_ref = CanonicalRecord("LINK-TARGET", 1, "requirement", 1, {}).reference().to_mapping()
        complete = CanonicalRecord("DOM-SHAPE-BOUNDARY", 1, "domain_concept", 1, {
            "meaning": "A defined concept",
            "examples": ["one"],
            "distinctions": [],
            "source_refs": [],
            "parent_digests": [target_ref],
            "links": [{
                "relation_schema_id": "uses-v1", "target": target_ref, "properties": {},
            }],
            "applicability": None,
            "obligation": "required",
            "lifecycle": "draft",
            "validity": "unknown",
            "supersedes": [],
        })
        complete_validation = validate_graph_bundle((complete,), (), mode="canonical")
        self.assertTrue(complete_validation.content_completeness.complete)
        self.assertFalse(complete_validation.freeze_ready)

        malformed_links = (
            {"relation_schema_id": "uses-v1", "target": target_ref, "properties": {}, "extra": True},
            {"relation_schema_id": "uses-v1", "target": target_ref, "properties": []},
            {"relation_schema_id": "uses-v1", "target": {"id": "LINK-TARGET"}, "properties": {}},
        )
        for link in malformed_links:
            with self.subTest(link=link):
                record = CanonicalRecord("DOM-BAD-LINK", 1, "domain_concept", 1, {
                    **dict(complete.body), "links": [link],
                })
                validation = validate_graph_bundle((record,), (), mode="canonical")
                self.assertTrue(validation.valid, validation.findings)
                self.assertIn(
                    (record.id, "links"),
                    {(item.record_id, item.field) for item in validation.content_completeness.findings},
                )

        invalid_reference = CanonicalRecord("DOM-BAD-REF", 1, "domain_concept", 1, {
            **dict(complete.body), "source_refs": [{"id": "SRC-ID", "revision": True}],
        })
        ref_validation = validate_graph_bundle((invalid_reference,), (), mode="canonical")
        self.assertIn(
            (invalid_reference.id, "source_refs"),
            {(item.record_id, item.field) for item in ref_validation.content_completeness.findings},
        )

    def test_reference_schema_accepts_string_compact_and_exact_reference_forms(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        exact = CanonicalRecord("REF-EXACT", 1, "source", 1, {}).reference().to_mapping()
        references = (
            "SRC-LABEL",
            {"id": "SRC-COMPACT", "revision": 2, "digest": "a" * 64, "locator": "spec.md#one"},
            exact,
        )
        for index, reference in enumerate(references):
            with self.subTest(reference=reference):
                record = CanonicalRecord(f"DOM-REF-{index}", 1, "domain_concept", 1, {
                    "meaning": "A concept", "examples": ["sample"], "distinctions": [],
                    "source_refs": [reference],
                })
                completeness = validate_graph_bundle((record,), (), mode="canonical").content_completeness
                self.assertNotIn(
                    (record.id, "source_refs"),
                    {(item.record_id, item.field) for item in completeness.findings},
                )

        compact_parent = CanonicalRecord("DOM-COMPACT-PARENT", 1, "domain_concept", 1, {
            "meaning": "A concept", "examples": ["sample"], "distinctions": [],
            "parent_digests": [{"id": "PARENT", "revision": 1}],
        })
        parent_result = validate_graph_bundle((compact_parent,), (), mode="canonical").content_completeness
        self.assertIn(
            (compact_parent.id, "parent_digests"),
            {(item.record_id, item.field) for item in parent_result.findings},
        )

    def test_compact_reference_optional_fields_have_independent_boundaries(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        references = (
            ({"id": "SRC-ID-ONLY"}, True),
            ({"id": "SRC-REVISION-ZERO", "revision": 0}, False),
            ({"id": "SRC-REVISION", "revision": 2}, True),
            ({"id": "SRC-REVISION-BOOL", "revision": True}, False),
            ({"id": "SRC-DIGEST", "digest": "a" * 64}, True),
            ({"id": "SRC-DIGEST-BAD", "digest": "bad"}, False),
            ({"id": "SRC-LOCATOR", "locator": "spec.md#section"}, True),
            ({"id": "SRC-LOCATOR-BLANK", "locator": " "}, False),
            ({"id": "SRC-EXTRA", "extra": "not declared"}, False),
        )
        for index, (reference, expected_valid) in enumerate(references):
            with self.subTest(reference=reference):
                record = CanonicalRecord(f"DOM-COMPACT-REF-{index}", 1, "domain_concept", 1, {
                    "meaning": "A concept", "examples": ["sample"], "distinctions": [],
                    "source_refs": [reference],
                })
                completeness = validate_graph_bundle((record,), (), mode="canonical").content_completeness
                has_source_ref_finding = any(
                    item.record_id == record.id and item.field == "source_refs"
                    for item in completeness.findings
                )
                self.assertEqual(not expected_valid, has_source_ref_finding)

    def test_content_schema_reports_exact_source_artifact_and_semantic_findings(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        base_source = {
            "authority": {
                "source_type": "approved_spec", "decision_status": "draft",
                "approval_refs": [], "applicability": None,
            },
            "locator": "spec.md#source", "inclusion_reason": "Required source material.",
        }
        artifact_cases = (
            ({"digest": "a" * 64, "media_type": "text/plain", "byte_length": True},
             {"raw_artifact_ref.byte_length"}),
            ({"digest": "a" * 64, "media_type": "text/plain", "byte_length": -1},
             {"raw_artifact_ref.byte_length"}),
            ({"digest": "a" * 64, "media_type": " ", "byte_length": 4},
             {"raw_artifact_ref.media_type"}),
            ({"digest": "bad", "media_type": "text/plain", "byte_length": 4},
             {"raw_artifact_ref.digest"}),
            ({"digest": "a" * 64, "media_type": "text/plain", "byte_length": 4, "extra": 1},
             {"raw_artifact_ref"}),
            ({"media_type": "text/plain", "byte_length": 4}, {
                "raw_artifact_ref", "raw_artifact_ref.digest",
            }),
            ({"digest": "a" * 64}, {
                "raw_artifact_ref", "raw_artifact_ref.media_type", "raw_artifact_ref.byte_length",
            }),
        )
        for index, (artifact_ref, expected_fields) in enumerate(artifact_cases):
            with self.subTest(artifact_ref=artifact_ref):
                record = CanonicalRecord(f"SRC-EXACT-ARTIFACT-{index}", 1, "source", 1, {
                    **base_source, "raw_artifact_ref": artifact_ref,
                })
                result = validate_graph_bundle((record,), (), mode="canonical").content_completeness
                actual = {
                    item.field for item in result.findings if item.record_id == record.id
                }
                self.assertEqual(expected_fields, actual)

        decision = CanonicalRecord("DECISION-EXACT-SHAPES", 1, "decision", 1, {
            "chosen_behavior": "keep the selected behavior",
            "rationale": "The evidence supports this choice.",
            "alternatives": [], "status": "accepted", "source_refs": [],
            "lifecycle": "paused", "validity": "maybe", "obligation": "recommended",
        })
        decision_result = validate_graph_bundle((decision,), (), mode="canonical").content_completeness
        actual = {
            item.field for item in decision_result.findings if item.record_id == decision.id
        }
        self.assertEqual({"source_refs", "lifecycle", "validity", "obligation"}, actual)

    def test_public_bundle_validation_rejects_each_invalid_control_field(self):
        from ub_execute.context_bundle.contracts import validate_bundle
        from ub_execute.context_bundle.errors import ValidationError

        with self.assertRaisesRegex(ValidationError, "explicit draft or canonical"):
            validate_bundle((), mode="implicit")
        with self.assertRaisesRegex(ValidationError, "stage must be planning or execution"):
            validate_bundle((), mode="draft", stage="freeze")
        with self.assertRaisesRegex(ValidationError, "prior manifest identity"):
            validate_bundle((), mode="draft", prior_manifest_sha256="not-a-digest")

    def test_bundle_validation_public_constructor_checks_optional_result_types(self):
        from ub_execute.context_bundle.contracts import BundleValidation, validate_bundle
        from ub_execute.context_bundle.errors import ValidationError

        obligations = validate_bundle((), mode="draft").obligations
        with self.assertRaisesRegex(ValidationError, "Direct applicability must use"):
            BundleValidation((), obligations, direct_applicability=object())
        with self.assertRaisesRegex(ValidationError, "Content completeness must use"):
            BundleValidation((), obligations, content_completeness=object())
        empty_validation = BundleValidation((), obligations)
        self.assertFalse(empty_validation.freeze_ready)
        self.assertTrue(empty_validation.canonicalizable is False)

    def test_source_artifact_and_repository_anchor_shapes_have_exact_boundaries(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        source_body = {
            "authority": {
                "source_type": "approved_spec", "decision_status": "draft",
                "approval_refs": [], "applicability": None,
            },
            "locator": "spec.md#source", "inclusion_reason": "Required source material.",
            "raw_artifact_ref": {
                "digest": "a" * 64, "media_type": "text/plain", "byte_length": 0,
            },
        }
        valid_source = CanonicalRecord("SRC-ZERO-BYTES", 1, "source", 1, source_body)
        valid_result = validate_graph_bundle((valid_source,), (), mode="canonical").content_completeness
        self.assertNotIn((valid_source.id, "raw_artifact_ref"), {
            (item.record_id, item.field) for item in valid_result.findings
        })

        bad_references = (
            {"digest": "a" * 64, "media_type": "text/plain", "byte_length": True},
            {"digest": "a" * 64, "media_type": "text/plain", "byte_length": -1},
            {"digest": "a" * 64, "media_type": " ", "byte_length": 4},
            {"digest": "bad", "media_type": "text/plain", "byte_length": 4},
            {"digest": "a" * 64, "media_type": "text/plain", "byte_length": 4, "extra": 1},
            {"digest": "a" * 64},
        )
        for index, artifact_ref in enumerate(bad_references):
            with self.subTest(artifact_ref=artifact_ref):
                record = CanonicalRecord(f"SRC-BAD-ARTIFACT-{index}", 1, "source", 1, {
                    **source_body, "raw_artifact_ref": artifact_ref,
                })
                completeness = validate_graph_bundle((record,), (), mode="canonical").content_completeness
                self.assertTrue(any(
                    item.record_id == record.id and item.field.startswith("raw_artifact_ref")
                    for item in completeness.findings
                ))

        anchor = CanonicalRecord("ANCHOR-BAD-SHAPE", 1, "repository_anchor", 1, {
            "repository_revision": "b" * 40, "path": "src/example.py",
            "digest": "invalid", "status": "unknown",
        })
        anchor_result = validate_graph_bundle((anchor,), (), mode="canonical").content_completeness
        invalid_anchor_fields = {
            item.field for item in anchor_result.findings if item.record_id == anchor.id
        }
        self.assertIn("digest", invalid_anchor_fields)
        self.assertIn("status", invalid_anchor_fields)

    def test_record_content_schema_constructor_rejects_bad_declarations(self):
        from ub_execute.context_bundle.contracts import RecordContentSchema
        from ub_execute.context_bundle.errors import ValidationError

        valid = RecordContentSchema(
            "example", ("left",), (("left", "text"), ("right", "text")), (("left", "right"),),
        )
        self.assertEqual(
            {
                "kind": "example", "required_fields": ("left",),
                "field_shapes": (("left", "text"), ("right", "text")),
                "alternatives": (("left", "right"),),
            },
            valid.to_mapping(),
        )
        cases = (
            (("field", "field"), (("field", "text"),), (), "unique"),
            (("field",), (("field", "unknown-shape"),), (), "declared shape"),
            (("field",), (("field", "text"),), (("other", "fallback"),), "declared shape"),
            (("field",), (("field", "text"), ("field", "object")), (), "declared shape"),
        )
        for required, shapes, alternatives, message in cases:
            with self.subTest(required=required, shapes=shapes, alternatives=alternatives):
                with self.assertRaisesRegex(ValidationError, message):
                    RecordContentSchema("example", required, shapes, alternatives)
        with self.assertRaisesRegex(ValidationError, "need a kind and required content"):
            RecordContentSchema("example", (), (("field", "text"),))
        with self.assertRaisesRegex(ValidationError, "alternatives must list multiple"):
            RecordContentSchema("example", ("field",), (("field", "text"),), (("field",),))

    def test_unregistered_object_shape_helper_has_bounded_unit_contract(self):
        """Unit-only: no closed V1 schema currently selects the object shape."""
        from ub_execute.context_bundle.contracts import _content_shape_object

        self.assertTrue(_content_shape_object({"key": "value"}))
        self.assertFalse(_content_shape_object({}))
        self.assertFalse(_content_shape_object([]))

    def test_applicability_result_and_manifest_constructor_bindings(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import ApplicabilitySourceProvenance, validate_graph_bundle
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import CanonicalRecord

        source = CanonicalRecord("SRC-CONSTRUCTOR", 1, "source", 1, {"locator": "spec.md#x"})
        requirement = CanonicalRecord("REQ-CONSTRUCTOR", 1, "requirement", 1, {
            "source_refs": [source.id], "criterion_ids": [],
            "applicability": {"equals": {"platform": "web"}},
        })
        validation = validate_graph_bundle(
            (source, requirement), (), mode="canonical", target_inputs={"platform": "web"},
        )
        manifest = validation.direct_applicability
        result = manifest.results[requirement.id]
        with self.assertRaisesRegex(ValidationError, "value must be true, false, or unknown"):
            replace(result, value=1)
        with self.assertRaisesRegex(ValidationError, "positive or unknown"):
            replace(result, record_revision=True)
        with self.assertRaisesRegex(ValidationError, "unique declared source IDs"):
            replace(result, source_provenance=result.source_provenance * 2)
        foreign = ApplicabilitySourceProvenance("OTHER-SOURCE", 1, "source", "a" * 64)
        with self.assertRaisesRegex(ValidationError, "match unique declared source IDs"):
            replace(result, source_provenance=(foreign,))
        with self.assertRaisesRegex(ValidationError, "Every required record"):
            replace(manifest, required_record_ids=(*manifest.required_record_ids, "MISSING"))
        with self.assertRaisesRegex(ValidationError, "projections do not match"):
            replace(manifest, inapplicable_record_ids=(requirement.id,))
        with self.assertRaisesRegex(ValidationError, "digest does not match"):
            replace(manifest, digest="0" * 64)

    def test_content_completeness_constructor_preserves_typed_identity_checks(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import ContentSchemaFinding, validate_graph_bundle
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import CanonicalRecord

        record = CanonicalRecord("DOM-COMPLETENESS-CONSTRUCTOR", 1, "domain_concept", 1, {
            "meaning": "A term", "examples": ["example"], "distinctions": [],
        })
        result = validate_graph_bundle((record,), (), mode="canonical").content_completeness
        with self.assertRaisesRegex(ValidationError, "version is not supported"):
            replace(result, schema_version="future")
        with self.assertRaisesRegex(ValidationError, "record identities need full digests"):
            replace(result, record_digests={record.id: "bad"})
        with self.assertRaisesRegex(ValidationError, "record sets do not match"):
            replace(result, unspecified_record_ids=(record.id,))
        with self.assertRaisesRegex(ValidationError, "typed schema result"):
            replace(result, findings=("not-a-finding",))
        finding = ContentSchemaFinding("invalid_field", "UNKNOWN-RECORD", "meaning")
        with self.assertRaisesRegex(ValidationError, "refer to an identified record"):
            replace(result, findings=(finding,))
        with self.assertRaisesRegex(ValidationError, "digest does not match"):
            replace(result, digest="0" * 64)

    def test_authority_provenance_and_finding_constructor_errors_are_public(self):
        from ub_execute.context_bundle.contracts import ApplicabilitySourceProvenance, ContentSchemaFinding
        from ub_execute.context_bundle.errors import ValidationError

        unknown = ApplicabilitySourceProvenance("SRC-UNKNOWN", None, None, "a" * 64)
        self.assertIsNone(unknown.revision)
        self.assertIsNone(unknown.kind)
        self.assertIsNone(unknown.to_mapping()["revision"])
        invalid_provenance = (
            {"record_id": " ", "revision": 1, "kind": "source", "content_sha256": "a" * 64},
            {"record_id": "SRC", "revision": True, "kind": "source", "content_sha256": "a" * 64},
            {"record_id": "SRC", "revision": 1, "kind": " ", "content_sha256": "a" * 64},
            {"record_id": "SRC", "revision": 1, "kind": "source", "content_sha256": "bad"},
        )
        for values in invalid_provenance:
            with self.subTest(values=values):
                with self.assertRaises(ValidationError):
                    ApplicabilitySourceProvenance(**values)
        self.assertEqual("missing_field", ContentSchemaFinding("missing_field", "R", "field").code)
        for values in (
            ("unknown", "R", "field"),
            ("invalid_field", " ", "field"),
            ("invalid_field", "R", " "),
        ):
            with self.subTest(values=values):
                with self.assertRaises(ValidationError):
                    ContentSchemaFinding(*values)

    def test_user_journey_content_schema_checks_complete_and_incomplete_content(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        complete = CanonicalRecord("UJ-SCHEMA", 1, "user_journey", 1, {
            "actor": "account holder", "goal": "review a payment",
            "preconditions": [], "steps": ["open payment", "review details"],
            "expected_outcomes": ["payment details appear"], "scenario_ids": ["SC-1"],
            "requirement_ids": ["REQ-1"],
        })
        validation = validate_graph_bundle((complete,), (), mode="canonical")
        completeness = validation.content_completeness
        self.assertIn("UJ-SCHEMA", completeness.checked_record_ids)
        self.assertNotIn("UJ-SCHEMA", completeness.unspecified_record_ids)
        self.assertTrue(completeness.complete)

        incomplete = CanonicalRecord("UJ-INCOMPLETE", 1, "user_journey", 1, {
            "actor": "account holder", "scenario_ids": ["SC-1"],
        })
        validation = validate_graph_bundle((incomplete,), (), mode="canonical")
        completeness = validation.content_completeness
        self.assertFalse(completeness.complete)
        self.assertEqual(
            {"goal", "preconditions", "steps", "expected_outcomes", "requirement_ids"},
            {finding.field for finding in completeness.findings if finding.record_id == "UJ-INCOMPLETE"},
        )

    def test_canonical_applicability_binds_exact_record_source_and_target_identities(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        source = CanonicalRecord("SRC-APP", 2, "source", 1, {"locator": "spec.md#one"})
        requirement = CanonicalRecord("REQ-APP", 3, "requirement", 1, {
            "criterion_ids": [], "source_refs": ["SRC-APP"],
            "applicability": {"equals": {"platform": "web"}},
        })
        first = validate_graph_bundle((source, requirement), (), mode="canonical", target_inputs={"platform": "web"})
        manifest = getattr(first, "direct_applicability", None)
        self.assertIsNotNone(manifest, "Canonical validation must expose direct applicability.")
        result = manifest.results["REQ-APP"]
        self.assertTrue(result.value)
        self.assertEqual(requirement.content_sha256, result.record_sha256)
        self.assertEqual(source.content_sha256, result.source_provenance[0].content_sha256)

        other_target = validate_graph_bundle((source, requirement), (), mode="canonical", target_inputs={"platform": "ios"})
        other_manifest = getattr(other_target, "direct_applicability", None)
        self.assertIsNotNone(other_manifest)
        self.assertFalse(other_manifest.results["REQ-APP"].value)
        self.assertNotEqual(manifest.digest, other_manifest.digest)

    def test_content_schema_digest_binds_registry_and_each_record_identity(self):
        from ub_execute.context_bundle.contracts import AUTHORITY_CONTENT_SCHEMA_V1, validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        self.assertEqual(
            ("source_type", "decision_status", "approval_refs", "applicability"),
            AUTHORITY_CONTENT_SCHEMA_V1.required_fields,
        )
        self.assertEqual(
            {
                "source_type": "text", "decision_status": "text",
                "approval_refs": "reference_collection", "applicability": "applicability",
            },
            dict(AUTHORITY_CONTENT_SCHEMA_V1.field_shapes),
        )

        first_record = CanonicalRecord("DOM-SCHEMA", 1, "domain_concept", 1, {
            "meaning": "A defined concept", "examples": ["one"], "distinctions": ["other"],
        })
        second_record = CanonicalRecord("DOM-SCHEMA", 2, "domain_concept", 1, {
            "meaning": "A revised defined concept", "examples": ["one"], "distinctions": ["other"],
        })
        first_validation = validate_graph_bundle((first_record,), (), mode="canonical")
        first = getattr(first_validation, "content_completeness", None)
        self.assertIsNotNone(first, "Canonical validation must expose content completeness.")
        second_validation = validate_graph_bundle((second_record,), (), mode="canonical")
        second = getattr(second_validation, "content_completeness", None)
        self.assertIsNotNone(second)
        self.assertEqual(first.registry_sha256, second.registry_sha256)
        self.assertNotEqual(first.digest, second.digest)
        self.assertNotEqual(first.record_digests["DOM-SCHEMA"], second.record_digests["DOM-SCHEMA"])

    def test_content_schema_rejects_wrong_semantic_shapes_without_changing_graph_validity(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        record = CanonicalRecord("DOM-SHAPE", 1, "domain_concept", 1, {
            "meaning": False, "examples": 42, "distinctions": True,
            "links": "not-a-link-list", "obligation": [],
        })
        validation = validate_graph_bundle((record,), (), mode="canonical")
        self.assertTrue(validation.valid, validation.findings)
        completeness = validation.content_completeness
        self.assertFalse(completeness.complete)
        invalid_fields = {
            finding.field for finding in completeness.findings
            if finding.code == "invalid_field" and finding.record_id == record.id
        }
        self.assertTrue({"meaning", "examples", "distinctions", "links", "obligation"} <= invalid_fields)

    def test_unspecified_kind_reports_common_field_shape_without_graph_failure(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        record = CanonicalRecord("POLICY-COMMON", 1, "policy", 1, {"lifecycle": 7})
        validation = validate_graph_bundle((record,), (), mode="canonical")
        self.assertTrue(validation.valid, validation.findings)
        completeness = validation.content_completeness
        self.assertIn(record.id, completeness.unspecified_record_ids)
        self.assertIn(
            (record.id, "lifecycle"),
            {(finding.record_id, finding.field) for finding in completeness.findings},
        )

    def test_plan_declared_open_question_and_repository_anchor_are_graph_kinds(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        question = CanonicalRecord("QUESTION-1", 1, "open_question", 1, {
            "unresolved_input": "Which tenant owns the route?",
            "affected_record_ids": ["ANCHOR-1"], "owner": "planning",
            "blocked_work": "Route implementation",
        })
        anchor = CanonicalRecord("ANCHOR-1", 1, "repository_anchor", 1, {
            "repository_revision": "b" * 40, "path": "src/example.py",
            "symbol": "run", "digest": "c" * 64, "status": "planned",
        })
        validation = validate_graph_bundle((question, anchor), (), mode="canonical")
        self.assertTrue(validation.valid, validation.findings)
        self.assertTrue(validation.canonicalizable)
        self.assertTrue(validation.content_completeness.complete)

    def test_unrelated_record_kind_remains_invalid_and_has_no_guessed_schema(self):
        validation = validate_bundle([{"id": "UNKNOWN", "kind": "mystery", "revision": 1}])
        self.assertIn("record_kind", {finding.code for finding in validation.findings})
        self.assertIn("UNKNOWN", validation.content_completeness.unspecified_record_ids)
        self.assertFalse(validation.content_completeness.complete)

    def test_content_shape_helpers_enforce_nested_authority_and_artifact_boundaries(self):
        from ub_execute.context_bundle.contracts import (
            _content_artifact_envelope, _content_artifact_fields,
            _content_artifact_reference, _content_shape_authority,
            _content_shape_repository_status,
        )

        authority = {
            "source_type": "approved_spec",
            "decision_status": "draft",
            "approval_refs": [],
            "applicability": None,
        }
        self.assertTrue(_content_shape_authority(authority))
        self.assertFalse(_content_shape_authority(None))
        self.assertFalse(_content_shape_authority({"source_type": "approved_spec"}))

        self.assertTrue(_content_shape_repository_status("existing"))
        self.assertTrue(_content_shape_repository_status("planned"))
        self.assertFalse(_content_shape_repository_status("unknown"))

        artifact = {"digest": "a" * 64, "media_type": "application/octet-stream", "byte_length": 0}
        self.assertTrue(_content_artifact_envelope(artifact))
        self.assertTrue(_content_artifact_fields(artifact))
        self.assertTrue(_content_artifact_reference(artifact))
        self.assertFalse(_content_artifact_envelope({**artifact, "extra": "field"}))
        self.assertFalse(_content_artifact_reference({**artifact, "extra": "field"}))

        bad_fields = (
            {**artifact, "digest": "bad"},
            {**artifact, "media_type": " "},
            {**artifact, "byte_length": True},
            {**artifact, "byte_length": 0.5},
            {**artifact, "byte_length": -1},
        )
        for value in bad_fields:
            with self.subTest(value=value):
                self.assertFalse(_content_artifact_fields(value))
                self.assertFalse(_content_artifact_reference(value))

    def test_profile_link_registry_identity_pins_endpoint_kind_sets(self):
        from ub_execute.context_bundle.contracts import (
            _profile_relation_registry, validate_profile_foundation_v1,
        )

        all_kinds = {
            "source", "domain_concept", "decision", "component", "contract", "workflow",
            "constraint", "requirement", "acceptance_criterion", "user_journey", "scenario",
            "task", "policy", "baseline", "review", "authority", "repository_anchor",
            "open_question",
        }
        registry = _profile_relation_registry()
        existing_relations = {
            "requirement.criterion_ids.v1": ({"requirement"}, {"acceptance_criterion"}),
            "requirement.source_refs.v1": ({"requirement"}, {"source"}),
            "criterion.requirement_ids.v1": ({"acceptance_criterion"}, {"requirement"}),
            "criterion.scenario_ids.v1": ({"acceptance_criterion"}, {"scenario"}),
            "criterion.accountable_task.v1": ({"acceptance_criterion"}, {"task"}),
            "scenario.criterion_ids.v1": ({"scenario"}, {"acceptance_criterion"}),
            "journey.scenario_ids.v1": ({"user_journey"}, {"scenario"}),
            "task.requirement_ids.v1": ({"task"}, {"requirement"}),
            "task.criterion_ids.v1": ({"task"}, {"acceptance_criterion"}),
            "task.depends_on.v1": ({"task"}, {"task"}),
        }
        for relation_id, expected_endpoints in existing_relations.items():
            self.assertEqual(expected_endpoints, registry[relation_id], relation_id)
        self.assertEqual(({"user_journey"}, {"requirement"}),
                         registry["journey.requirement_ids.v1"])
        self.assertEqual((all_kinds, all_kinds), registry["spec-relay-link.supersedes.v1"])
        for kind in all_kinds:
            self.assertEqual(({kind}, all_kinds), registry[f"{kind}.context_refs.v1"], kind)

        result = validate_profile_foundation_v1((), (), mode="canonical", target_inputs={})
        self.assertEqual(
            "ac1a84773443d21b87b8bfb0d7deb230d029a8f5fbbfc198326626109094b090",
            result.strict_links.registry_sha256,
        )

    def test_resolved_manifest_includes_only_true_scenarios(self):
        from ub_execute.context_bundle.contracts import (
            ParentApplicabilityEntryV1, ParentApplicabilityV1,
            resolve_obligation_manifest_v2, validate_profile_foundation_v1,
        )
        from ub_execute.context_bundle.identity import CanonicalRecord, context_identity_sha256

        records = (
            CanonicalRecord("SC-TRUE-PROJECTION", 1, "scenario", 1, {
                "applicability": {"equals": {"platform": "web"}},
            }),
            CanonicalRecord("SC-FALSE-PROJECTION", 1, "scenario", 1, {
                "applicability": {"equals": {"platform": "ios"}},
            }),
            CanonicalRecord("CONCEPT-TRUE-PROJECTION", 1, "domain_concept", 1, {
                "meaning": "A stable concept", "examples": ["example"], "distinctions": [],
            }),
        )
        foundation = validate_profile_foundation_v1(
            records, (), mode="canonical", target_inputs={"platform": "web"},
        )
        rule = {
            "rule_id": "test-direct-scenario-projection-v1",
            "algorithm_version": "1",
            "selected_behavior": "Preserve direct applicability when no parent applies.",
            "unknown_policy": "block",
        }
        parent = ParentApplicabilityV1.create(
            rule_descriptor=rule,
            rule_sha256=context_identity_sha256("parent_applicability_rule", rule),
            foundation=foundation,
            entries=tuple(
                ParentApplicabilityEntryV1(
                    None, record.reference(),
                    foundation.direct_applicability_v2.results[record.id].value,
                )
                for record in records
            ),
            blockers=(),
        )

        manifest = resolve_obligation_manifest_v2(foundation, parent)
        self.assertEqual(("SC-TRUE-PROJECTION",), manifest.applicable_scenario_ids)

    def test_profile_foundation_preserves_canonical_graph_binding(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge

        requirement = CanonicalRecord("REQ-GRAPH-BINDING", 1, "requirement", 1, {
            "observable_outcome": "A supported behavior.",
            "criterion_ids": [],
            "source_refs": ["SRC-GRAPH-BINDING"],
        })
        source = CanonicalRecord("SRC-GRAPH-BINDING", 1, "source", 1, {
            "locator": "spec.md#behavior",
        })
        edge = GraphEdge(
            "requirement.source_refs.v1", requirement.reference(), source.reference(), {},
        )

        empty = validate_profile_foundation_v1((), (), mode="canonical", target_inputs={})
        nonempty = validate_profile_foundation_v1(
            (requirement, source), (edge,), mode="canonical", target_inputs={},
        )
        self.assertEqual(
            empty.generic_validation.obligations.graph_binding_sha256,
            empty.legacy_graph_sha256,
        )
        self.assertEqual(
            nonempty.generic_validation.obligations.graph_binding_sha256,
            nonempty.legacy_graph_sha256,
        )


class ContractSurvivorBoundaryMatrixTests(unittest.TestCase):
    @staticmethod
    def _concept(record_id, applicability=None):
        from ub_execute.context_bundle.identity import CanonicalRecord

        body = {"meaning": "A defined term", "examples": ["one"], "distinctions": []}
        if applicability is not None:
            body["applicability"] = applicability
        return CanonicalRecord(record_id, 1, "domain_concept", 1, body)

    def test_content_schema_constructor_checks_each_text_and_shape_boundary(self):
        from ub_execute.context_bundle.contracts import RecordContentSchema
        from ub_execute.context_bundle.errors import ValidationError

        with self.assertRaisesRegex(ValidationError, "kind and required content"):
            RecordContentSchema(" ", ("field",), (("field", "text"),))
        for shapes in (("field",), (("field",),), (("field", "text", "extra"),)):
            with self.subTest(shapes=shapes), self.assertRaisesRegex(
                ValidationError, "field shapes must use the declared shape names"
            ):
                RecordContentSchema("sample", ("field",), shapes)
        for shape in (
            ((" ", "text"),), (("field", "unknown-shape"),),
            (("field", "text"), ("field", "sequence")),
        ):
            with self.subTest(shape=shape), self.assertRaises(ValidationError):
                RecordContentSchema("sample", ("field",), shape)

        with self.assertRaisesRegex(
            ValidationError, "Record content field shapes must use the declared shape names"
        ):
            RecordContentSchema("sample", ("field",), ((" ", "text"),))

    def test_v1_applicability_result_checks_identity_digest_and_value_fields(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import validate_bundle
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import CanonicalRecord

        records = (CanonicalRecord("REQ-MATRIX", 1, "requirement", 1, {
            "observable_outcome": "A defined outcome", "criterion_ids": [],
            "applicability": {"equals": {"platform": "web"}},
        }),)
        result = validate_bundle(records, mode="canonical", target_inputs={"platform": "web"}, edges=())
        item = result.direct_applicability.results["REQ-MATRIX"]
        invalid = (
            ({"record_id": " "}, "exact obligation record identity"),
            ({"record_kind": "domain_concept"}, "exact obligation record identity"),
            ({"record_revision": 0}, "positive or unknown"),
            ({"record_revision": True}, "positive or unknown"),
            ({"record_sha256": "short"}, "exact record and target digests"),
            ({"target_snapshot_sha256": "short"}, "exact record and target digests"),
            ({"value": 1}, "true, false, or unknown"),
        )
        for changes, message in invalid:
            with self.subTest(changes=changes), self.assertRaisesRegex(ValidationError, message):
                replace(item, **changes)

    def test_v1_applicability_manifest_rejects_each_unbound_member(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import validate_bundle
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import CanonicalRecord

        records = (CanonicalRecord("REQ-MANIFEST-MATRIX", 1, "requirement", 1, {
            "observable_outcome": "A defined outcome", "criterion_ids": [],
        }),)
        manifest = validate_bundle(records, mode="canonical", target_inputs={}, edges=()).direct_applicability
        result = manifest.results["REQ-MANIFEST-MATRIX"]
        invalid = (
            ({"target_snapshot_sha256": "short"}, "full target and content digests"),
            ({"digest": "short"}, "full target and content digests"),
            ({"results": {"bad-key": result}}, "exact record and target"),
            ({"results": {"REQ-MANIFEST-MATRIX": object()}}, "typed result contract"),
            ({"required_record_ids": ("MISSING",)}, "Every required record"),
            ({"blocking_record_ids": ("REQ-MANIFEST-MATRIX",)}, "projections do not match"),
        )
        for changes, message in invalid:
            with self.subTest(changes=changes), self.assertRaisesRegex(ValidationError, message):
                replace(manifest, **changes)

    def test_profile_value_objects_reject_each_bad_identifier_field(self):
        from ub_execute.context_bundle.contracts import (
            ApplicabilitySourceProvenance, DirectApplicabilitySourceProvenanceV2,
            ProfileFindingV1, ProfileLinkFindingV1,
        )
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import CanonicalRecord

        source = CanonicalRecord("SRC-IDENTITY-MATRIX", 1, "source", 1, {}).reference()
        component = CanonicalRecord("COMP-IDENTITY-MATRIX", 1, "component", 1, {}).reference()
        invalid_provenance = (
            ({"record_id": " "}, "stable record ID"),
            ({"revision": 0}, "positive or unknown"),
            ({"revision": True}, "positive or unknown"),
            ({"kind": " "}, "non-empty text or unknown"),
            ({"content_sha256": "short"}, "content digest"),
        )
        valid_provenance = ApplicabilitySourceProvenance("SRC-IDENTITY-MATRIX", 1, "source", "a" * 64)
        for changes, message in invalid_provenance:
            values = {
                "record_id": valid_provenance.record_id, "revision": valid_provenance.revision,
                "kind": valid_provenance.kind, "content_sha256": valid_provenance.content_sha256,
            }
            values.update(changes)
            with self.subTest(changes=changes), self.assertRaisesRegex(ValidationError, message):
                ApplicabilitySourceProvenance(**values)

        for proof_ref, artifact, message in (
            (component, None, "exact source record"),
            (source, object(), "immutable artifact type"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValidationError, message):
                DirectApplicabilitySourceProvenanceV2(proof_ref, artifact)

        for values, message in (
            ((" ", "valid", None), "stage and code"),
            (("valid", " ", None), "stage and code"),
            (("valid", "valid", " "), "record IDs must be non-empty or null"),
        ):
            with self.subTest(values=values), self.assertRaisesRegex(ValidationError, message):
                ProfileFindingV1(*values)

        for values, message in (
            ((" ", "rel", None, None), "code and relation"),
            (("code", " ", None, None), "code and relation"),
            (("code", "rel", " ", None), "IDs must be non-empty or null"),
            (("code", "rel", None, " "), "IDs must be non-empty or null"),
        ):
            with self.subTest(values=values), self.assertRaisesRegex(ValidationError, message):
                ProfileLinkFindingV1(*values)

    def test_content_completeness_checks_registry_record_and_finding_identities(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import (
            ContentSchemaFinding, validate_graph_bundle,
        )
        from ub_execute.context_bundle.errors import ValidationError

        complete = validate_graph_bundle((self._concept("CONTENT-IDENTITY"),), (), mode="canonical")
        result = complete.content_completeness
        invalid = (
            ({"registry_sha256": "short"}, "full registry and result digests"),
            ({"digest": "short"}, "full registry and result digests"),
            ({"record_digests": {" ": "a" * 64}}, "record identities need full digests"),
            ({"record_digests": {"CONTENT-IDENTITY": "short"}}, "record identities need full digests"),
            ({"checked_record_ids": (), "unspecified_record_ids": ()}, "record sets do not match"),
            ({"findings": (ContentSchemaFinding("invalid_field", "UNKNOWN-CONTENT", "meaning"),)},
             "refer to an identified record"),
        )
        for changes, message in invalid:
            with self.subTest(changes=changes), self.assertRaisesRegex(ValidationError, message):
                replace(result, **changes)

    def test_profile_foundation_coverage_hash_ignores_nonsequence_claim_containers(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1

        empty = validate_profile_foundation_v1((), (), mode="canonical", target_inputs={})
        malformed = validate_profile_foundation_v1(
            (), (), mode="canonical", target_inputs={},
            planned_coverage="not-a-sequence", observed_evidence="not-a-sequence",
        )
        self.assertEqual(empty.coverage_inputs_sha256, malformed.coverage_inputs_sha256)

    def test_draft_applicability_keeps_invalid_revisions_unknown_and_source_provenance_exact(self):
        from ub_execute.context_bundle.contracts import validate_bundle

        records = (
            {"id": "SRC-DRAFT-REVISION", "kind": "source", "revision": 1},
            {"id": "REQ-REVISION-ZERO", "kind": "requirement", "revision": 0,
             "criterion_ids": [], "source_refs": ["SRC-DRAFT-REVISION", "SRC-MISSING-REVISION"]},
            {"id": "REQ-REVISION-BOOL", "kind": "requirement", "revision": True,
             "criterion_ids": [], "source_refs": ["SRC-DRAFT-REVISION"]},
            {"id": "REQ-REVISION-ONE", "kind": "requirement", "revision": 1,
             "criterion_ids": [], "source_refs": ["SRC-DRAFT-REVISION"]},
        )
        validation = validate_bundle(records, mode="draft", target_inputs={})
        results = validation.direct_applicability.results
        self.assertIsNone(results["REQ-REVISION-ZERO"].record_revision)
        self.assertIsNone(results["REQ-REVISION-BOOL"].record_revision)
        self.assertEqual(1, results["REQ-REVISION-ONE"].record_revision)
        for record_id in ("REQ-REVISION-ZERO", "REQ-REVISION-BOOL", "REQ-REVISION-ONE"):
            self.assertEqual(("SRC-DRAFT-REVISION",), tuple(
                item.record_id for item in results[record_id].source_provenance
            ))
        self.assertEqual(1, results["REQ-REVISION-ONE"].source_provenance[0].revision)

    def test_content_schema_accepts_zero_artifact_length_and_revision_one(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        source = CanonicalRecord("SRC-ZERO-BYTES", 1, "source", 1, {
            "authority": {
                "source_type": "approved_spec", "decision_status": "draft",
                "approval_refs": [], "applicability": None,
            },
            "locator": "empty.txt", "inclusion_reason": "An empty source is permitted.",
            "raw_artifact_ref": {
                "digest": "a" * 64, "media_type": "text/plain", "byte_length": 0,
            },
        })
        compact = CanonicalRecord("DOM-COMPACT-REVISION-ONE", 1, "domain_concept", 1, {
            "meaning": "A concept", "examples": ["sample"], "distinctions": [],
            "source_refs": [{"id": "SRC-ONE", "revision": 1}],
        })
        result = validate_graph_bundle((source, compact), (), mode="canonical").content_completeness
        self.assertNotIn((source.id, "raw_artifact_ref.byte_length"), {
            (item.record_id, item.field) for item in result.findings
        })
        self.assertNotIn((compact.id, "source_refs"), {
            (item.record_id, item.field) for item in result.findings
        })

    def test_public_content_shapes_reject_nontext_content_and_malformed_references(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        requirement = CanonicalRecord("REQ-NONCONTENT", 1, "requirement", 1, {
            "observable_outcome": 42, "criterion_ids": ["AC-1"],
        })
        malformed_references = CanonicalRecord("DOM-BAD-REFERENCE-ITEM", 1, "domain_concept", 1, {
            "meaning": "A concept", "examples": ["sample"], "distinctions": [],
            "source_refs": [42],
        })
        blank_reference = CanonicalRecord("DOM-BLANK-REFERENCE-ID", 1, "domain_concept", 1, {
            "meaning": "A concept", "examples": ["sample"], "distinctions": [],
            "source_refs": [{"id": " "}],
        })
        result = validate_graph_bundle(
            (requirement, malformed_references, blank_reference),
            (), mode="canonical",
        ).content_completeness
        invalid = {(item.record_id, item.field) for item in result.findings if item.code == "invalid_field"}
        self.assertTrue({
            (requirement.id, "observable_outcome"),
            (malformed_references.id, "source_refs"),
            (blank_reference.id, "source_refs"),
        } <= invalid)

    def test_direct_applicability_v2_orders_keys_by_name_and_skips_non_source_refs(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.identity import CanonicalRecord

        not_source = CanonicalRecord("DOM-NOT-SOURCE", 1, "domain_concept", 1, {
            "meaning": "A concept", "examples": ["sample"], "distinctions": [],
        })
        requirement = CanonicalRecord("REQ-NON-SOURCE-REF", 1, "requirement", 1, {
            "observable_outcome": "A defined result", "criterion_ids": [],
            "source_refs": [not_source.id],
        })
        predicate = CanonicalRecord("REQ-PREDICATE-ORDER", 1, "requirement", 1, {
            "observable_outcome": "A defined result", "criterion_ids": [],
            "applicability": {"equals": {"a": "z", "z": "a"}},
        })
        foundation = validate_profile_foundation_v1(
            (not_source, requirement, predicate), (), mode="canonical", target_inputs={"a": []},
        )
        self.assertEqual((), foundation.direct_applicability_v2.results[
            requirement.id
        ].source_provenance)
        self.assertEqual(
            ("target_input_malformed",),
            foundation.direct_applicability_v2.results[predicate.id].finding_codes,
        )

    def test_profile_findings_sort_by_record_and_link_endpoints(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.contracts import ProfileLinkFindingV1
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge

        component_a = CanonicalRecord("COMP-A-SORT", 1, "component", 1, {
            "responsibility": "A", "inputs": [], "outputs": [], "ownership": "team", "interfaces": [],
        })
        component_b = CanonicalRecord("COMP-B-SORT", 1, "component", 1, {
            "responsibility": "B", "inputs": [], "outputs": [], "ownership": "team", "interfaces": [],
        })
        old = CanonicalRecord("COMP-OLD-SORT", 1, "component", 1, {
            "responsibility": "old", "inputs": [], "outputs": [], "ownership": "team", "interfaces": [],
            "lifecycle": "active",
        })
        reverse_edges = (
            GraphEdge("spec-relay-link.supersedes.v1", component_b.reference(), old.reference(), {}),
            GraphEdge("spec-relay-link.supersedes.v1", component_a.reference(), old.reference(), {}),
        )
        result = validate_profile_foundation_v1(
            (component_b, old, component_a), (), semantic_edges=reverse_edges,
            target_inputs={}, mode="canonical",
        )
        supersedes = tuple(
            item.source_id for item in result.strict_links.findings
            if item.code == "invalid_supersedes"
        )
        self.assertEqual((component_a.id, component_b.id), supersedes)

        target_a = CanonicalRecord("REQ-A-TARGET-SORT", 1, "requirement", 1, {
            "observable_outcome": "A", "criterion_ids": [],
        })
        target_b = CanonicalRecord("REQ-B-TARGET-SORT", 1, "requirement", 1, {
            "observable_outcome": "B", "criterion_ids": [],
        })
        source = CanonicalRecord("TASK-LINK-SOURCE-SORT", 1, "task", 1, {
            "accountable_owner": "team", "criterion_ids": ["REQ-A-TARGET-SORT"],
            "context_refs": [], "scope": "scope", "depends_on": [], "checks": [], "tdd_contract": "tests",
        })
        source_edges = (
            GraphEdge("spec-relay-link.uses_contract.v1", source.reference(), target_b.reference(), {}),
            GraphEdge("spec-relay-link.uses_contract.v1", source.reference(), target_a.reference(), {}),
        )
        targets = validate_profile_foundation_v1(
            (target_b, source, target_a), (), semantic_edges=source_edges,
            target_inputs={}, mode="canonical",
        )
        ordered_targets = tuple(
            item.target_id for item in targets.strict_links.findings
            if item.code in {"wrong_endpoint_kind", "undeclared_field_link"}
        )
        self.assertEqual((target_a.id, target_b.id), ordered_targets)

        finding_b = ProfileLinkFindingV1(
            "wrong_endpoint_kind", "spec-relay-link.implements.v1", "TASK-B", "REQ-TARGET",
        )
        finding_a = ProfileLinkFindingV1(
            "wrong_endpoint_kind", "spec-relay-link.implements.v1", "TASK-A", "REQ-TARGET",
        )
        with self.assertRaisesRegex(ValidationError, "findings must be unique and canonically ordered"):
            replace(targets.strict_links, findings=(finding_b, finding_a))

        target_finding_b = ProfileLinkFindingV1(
            "wrong_endpoint_kind", "spec-relay-link.implements.v1", "TASK-SAME", "REQ-B",
        )
        target_finding_a = ProfileLinkFindingV1(
            "wrong_endpoint_kind", "spec-relay-link.implements.v1", "TASK-SAME", "REQ-A",
        )
        with self.assertRaisesRegex(ValidationError, "findings must be unique and canonically ordered"):
            replace(
                targets.strict_links,
                findings=(target_finding_b, target_finding_a),
            )

    def test_body_link_duplicates_with_same_properties_have_duplicate_finding(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.identity import CanonicalRecord

        target = CanonicalRecord("CONTRACT-BODY-LINK", 1, "contract", 1, {
            "input_shape": "input", "output_shape": "output", "invariants": [],
            "errors": [], "limits": [], "compatibility_rules": [],
        })
        link = {
            "relation_schema_id": "spec-relay-link.uses_contract.v1",
            "target": target.reference().to_mapping(), "properties": {},
        }
        component = CanonicalRecord("COMP-BODY-LINK", 1, "component", 1, {
            "responsibility": "work", "inputs": [], "outputs": [],
            "ownership": "team", "interfaces": [], "links": [link, link],
        })
        result = validate_profile_foundation_v1(
            (component, target), (), mode="canonical", target_inputs={},
        )
        body_link_findings = tuple(
            item.code for item in result.strict_links.findings
            if item.relation_schema_id == "spec-relay-link.uses_contract.v1"
            and item.source_id == component.id and item.target_id == target.id
        )
        self.assertEqual(("duplicate_within_form",), body_link_findings)
        self.assertNotIn("conflicting_within_form", body_link_findings)

    def test_resolved_manifest_single_member_mismatches_keep_specific_errors(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import (
            ParentApplicabilityEntryV1, ParentApplicabilityV1,
            resolve_obligation_manifest_v2, validate_profile_foundation_v1,
        )
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import context_identity_sha256

        record = self._concept("RESOLVED-SURVIVOR")
        foundation = validate_profile_foundation_v1((record,), (), target_inputs={}, mode="canonical")
        rule = {
            "rule_id": "survivor-parent-rule", "algorithm_version": "1",
            "selected_behavior": "retain the direct value when no parent applies",
            "unknown_policy": "block",
        }
        rule_sha = context_identity_sha256("parent_applicability_rule", rule)
        parent = ParentApplicabilityV1.create(
            rule_descriptor=rule, rule_sha256=rule_sha, foundation=foundation,
            entries=(ParentApplicabilityEntryV1(None, record.reference(), True),), blockers=(),
        )
        manifest = resolve_obligation_manifest_v2(foundation, parent)

        with self.assertRaisesRegex(ValidationError, "Resolved required IDs must be unique, ordered"):
            replace(manifest, required_ids=("UNKNOWN",))
        with self.assertRaisesRegex(ValidationError, "Resolved scenario IDs must be unique, ordered"):
            replace(manifest, applicable_scenario_ids=(record.id,))
        with self.assertRaisesRegex(ValidationError, "bind known records to non-empty text"):
            replace(manifest, owners={record.id: " "})
        with self.assertRaisesRegex(ValidationError, "typed check IDs"):
            replace(manifest, evidence_mappings={record.id: (" ",)})

    def test_parent_applicability_rejects_malformed_rule_and_independent_row_shapes(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import (
            ParentApplicabilityEntryV1, ParentApplicabilityV1,
            validate_profile_foundation_v1,
        )
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import RecordRef, context_identity_sha256

        records = (self._concept("PARENT-A"), self._concept("PARENT-B"))
        foundation = validate_profile_foundation_v1(records, (), target_inputs={}, mode="canonical")
        rule = {
            "rule_id": "survivor-parent-rule", "algorithm_version": "1",
            "selected_behavior": "retain the direct value when no parent applies",
            "unknown_policy": "block",
        }
        rule_sha = context_identity_sha256("parent_applicability_rule", rule)
        entries = tuple(ParentApplicabilityEntryV1(None, item.reference(), True) for item in records)
        parent = ParentApplicabilityV1.create(
            rule_descriptor=rule, rule_sha256=rule_sha, foundation=foundation,
            entries=entries, blockers=(),
        )
        with self.assertRaisesRegex(ValidationError, "unsupported shape"):
            replace(parent, rule_descriptor=list(rule))

        blank_rule = {**rule, "rule_id": " "}
        with self.assertRaisesRegex(ValidationError, "rule descriptor is not supported"):
            ParentApplicabilityV1.create(
                rule_descriptor=blank_rule,
                rule_sha256=context_identity_sha256("parent_applicability_rule", blank_rule),
                foundation=foundation, entries=entries, blockers=(),
            )
        unsupported_policy = {**rule, "unknown_policy": "allow"}
        with self.assertRaisesRegex(ValidationError, "rule descriptor is not supported"):
            ParentApplicabilityV1.create(
                rule_descriptor=unsupported_policy,
                rule_sha256=context_identity_sha256("parent_applicability_rule", unsupported_policy),
                foundation=foundation, entries=entries, blockers=(),
            )

        duplicate_ref = records[0].reference()
        duplicate_entries = (
            ParentApplicabilityEntryV1(None, duplicate_ref, True),
            ParentApplicabilityEntryV1(None, duplicate_ref, True),
        )
        with self.assertRaisesRegex(ValidationError, "cover exact foundation records"):
            replace(parent, record_refs=(duplicate_ref, duplicate_ref), entries=duplicate_entries)
        with self.assertRaisesRegex(ValidationError, "canonically ordered"):
            replace(parent, entries=tuple(reversed(parent.entries)))

    def test_parent_resolution_binds_each_foundation_identity_component(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import (
            ParentApplicabilityEntryV1, ParentApplicabilityV1,
            resolve_obligation_manifest_v2, validate_profile_foundation_v1,
        )
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import context_identity_sha256

        record = self._concept("PARENT-BINDING")
        foundation = validate_profile_foundation_v1((record,), (), target_inputs={}, mode="canonical")
        alternate_foundation = validate_profile_foundation_v1(
            (record,), (), target_inputs={}, declared_coverage={"UNBOUND-CRITERION": []},
        )
        self.assertEqual(foundation.record_refs, alternate_foundation.record_refs)
        self.assertEqual(foundation.target_snapshot_sha256, alternate_foundation.target_snapshot_sha256)
        self.assertEqual(foundation.direct_applicability_v2.digest,
                         alternate_foundation.direct_applicability_v2.digest)
        rule = {
            "rule_id": "parent-binding-rule", "algorithm_version": "1",
            "selected_behavior": "retain direct values", "unknown_policy": "block",
        }
        rule_sha = context_identity_sha256("parent_applicability_rule", rule)
        entry = ParentApplicabilityEntryV1(None, record.reference(), True)
        parent = ParentApplicabilityV1.create(
            rule_descriptor=rule, rule_sha256=rule_sha, foundation=foundation,
            entries=(entry,), blockers=(),
        )
        with self.assertRaisesRegex(ValidationError, "exact foundation inputs"):
            resolve_obligation_manifest_v2(alternate_foundation, parent)

        def rebuild_parent(**changes):
            values = {
                "schema_version": parent.schema_version,
                "rule_descriptor": parent.rule_descriptor,
                "rule_sha256": parent.rule_sha256,
                "foundation_sha256": parent.foundation_sha256,
                "direct_applicability_sha256": parent.direct_applicability_sha256,
                "record_refs": parent.record_refs,
                "target_snapshot_sha256": parent.target_snapshot_sha256,
                "entries": parent.entries,
                "blockers": parent.blockers,
            }
            values.update(changes)
            body = {
                "schema_version": values["schema_version"],
                "rule_descriptor": dict(values["rule_descriptor"]),
                "rule_sha256": values["rule_sha256"],
                "foundation_sha256": values["foundation_sha256"],
                "direct_applicability_sha256": values["direct_applicability_sha256"],
                "record_refs": [item.to_mapping() for item in values["record_refs"]],
                "target_snapshot_sha256": values["target_snapshot_sha256"],
                "entries": [item.to_mapping() for item in values["entries"]],
                "blockers": tuple(sorted(set(values["blockers"]))),
            }
            values["digest"] = context_identity_sha256("parent_applicability", body)
            return ParentApplicabilityV1(**values)

        for field, value in (
            ("direct_applicability_sha256", "a" * 64),
            ("target_snapshot_sha256", "b" * 64),
        ):
            malformed = rebuild_parent(**{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(
                ValidationError, "exact foundation inputs"
            ):
                resolve_obligation_manifest_v2(foundation, malformed)

        other_ref = replace(record.reference(), revision=2)
        other_entry = ParentApplicabilityEntryV1(None, other_ref, True)
        malformed_refs = rebuild_parent(record_refs=(other_ref,), entries=(other_entry,))
        with self.assertRaisesRegex(ValidationError, "exact foundation inputs"):
            resolve_obligation_manifest_v2(foundation, malformed_refs)

    def test_sealed_foundation_rejects_a_tampered_noncanonical_generic_view(self):
        from copy import copy
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import (
            ParentApplicabilityEntryV1, ParentApplicabilityV1,
            resolve_obligation_manifest_v2, validate_profile_foundation_v1,
            validate_bundle,
        )
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import context_identity_sha256

        record = self._concept("SEALED-FOUNDATION-GENERIC-MODE")
        foundation = validate_profile_foundation_v1((record,), (), target_inputs={}, mode="canonical")
        rule = {
            "rule_id": "sealed-foundation-mode-rule", "algorithm_version": "1",
            "selected_behavior": "retain direct applicability", "unknown_policy": "block",
        }
        parent = ParentApplicabilityV1.create(
            rule_descriptor=rule,
            rule_sha256=context_identity_sha256("parent_applicability_rule", rule),
            foundation=foundation,
            entries=(ParentApplicabilityEntryV1(None, record.reference(), True),), blockers=(),
        )
        draft_mode = replace(foundation.generic_validation, mode="draft")
        self.assertEqual(foundation.generic_validation.obligations, draft_mode.obligations)
        self.assertEqual((), validate_bundle((), mode="draft").findings)
        tampered = copy(foundation)
        object.__setattr__(tampered, "generic_validation", draft_mode)
        with self.assertRaisesRegex(ValidationError, "canonical generic validation"):
            resolve_obligation_manifest_v2(tampered, parent)

    def test_profile_schema_rejects_nonstring_kind_even_when_it_has_strip(self):
        from ub_execute.context_bundle.contracts import RecordContentSchema
        from ub_execute.context_bundle.errors import ValidationError

        class StringLike:
            def strip(self):
                return "not a string"

        with self.assertRaisesRegex(ValidationError, "kind and required content"):
            RecordContentSchema(StringLike(), ("field",), (("field", "text"),))

    def test_record_content_schema_separates_source_and_repository_anchor_fields(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        source = CanonicalRecord("SRC-BAD-LOCATOR", 1, "source", 1, {
            "authority": {
                "source_type": "approved_spec", "decision_status": "draft",
                "approval_refs": [], "applicability": None,
            },
            "locator": 42,
            "raw_artifact_ref": {"digest": "a" * 64, "media_type": "text/plain", "byte_length": 0},
            "inclusion_reason": "A useful reason.",
        })
        anchor = CanonicalRecord("ANCHOR-INVALID-STATUS", 1, "repository_anchor", 1, {
            "repository_revision": "b" * 40, "path": "src/example.py", "digest": "bad",
            "status": "unknown",
        })
        result = validate_graph_bundle((source, anchor), (), mode="canonical").content_completeness
        fields = {(item.record_id, item.field) for item in result.findings if item.code == "invalid_field"}
        self.assertIn((source.id, "locator"), fields)
        self.assertIn((anchor.id, "digest"), fields)
        self.assertIn((anchor.id, "status"), fields)

    def test_repository_anchor_shape_fields_keep_exact_valid_missing_and_invalid_findings(self):
        from ub_execute.context_bundle.contracts import validate_graph_bundle
        from ub_execute.context_bundle.identity import CanonicalRecord

        def result(record_id, content):
            record = CanonicalRecord(record_id, 1, "repository_anchor", 1, content)
            validation = validate_graph_bundle((record,), (), mode="canonical")
            return validation.content_completeness

        common = {
            "repository_revision": "b" * 40, "path": "src/example.py", "symbol": "run",
        }
        valid = result("ANCHOR-SHAPE-VALID", {
            **common, "digest": "c" * 64, "status": "planned",
        })
        self.assertEqual((), valid.findings)

        missing = result("ANCHOR-SHAPE-MISSING", common)
        self.assertEqual(
            (
                ("missing_field", "digest"),
                ("missing_field", "status"),
            ),
            tuple((item.code, item.field) for item in missing.findings),
        )

        invalid = result("ANCHOR-SHAPE-INVALID", {
            **common, "digest": "bad", "status": "unknown",
        })
        self.assertEqual(
            (
                ("invalid_field", "digest"),
                ("invalid_field", "status"),
            ),
            tuple((item.code, item.field) for item in invalid.findings),
        )

    def test_foundation_blockers_sort_same_code_by_record_id(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.identity import CanonicalRecord

        records = (
            CanonicalRecord("UNSUPPORTED-B", 1, "unsupported-kind", 1, {}),
            CanonicalRecord("UNSUPPORTED-A", 1, "unsupported-kind", 1, {}),
        )
        foundation = validate_profile_foundation_v1(records, (), target_inputs={}, mode="canonical")
        record_kind_ids = tuple(
            item.record_id for item in foundation.blockers
            if item.stage == "generic" and item.code == "record_kind"
        )
        self.assertEqual(("UNSUPPORTED-A", "UNSUPPORTED-B"), record_kind_ids)

    def test_supersedes_rejects_cross_kind_targets_even_when_target_is_superseded(self):
        from ub_execute.context_bundle.contracts import validate_profile_foundation_v1
        from ub_execute.context_bundle.identity import CanonicalRecord, GraphEdge

        component = CanonicalRecord("COMP-CROSS-SUPERSEDES", 1, "component", 1, {
            "responsibility": "new", "inputs": [], "outputs": [],
            "ownership": "team", "interfaces": [],
        })
        contract = CanonicalRecord("CONTRACT-CROSS-SUPERSEDES", 1, "contract", 1, {
            "input_shape": "input", "output_shape": "output", "invariants": [],
            "errors": [], "limits": [], "compatibility_rules": [], "lifecycle": "superseded",
        })
        edge = GraphEdge("spec-relay-link.supersedes.v1", component.reference(), contract.reference(), {})
        result = validate_profile_foundation_v1(
            (component, contract), (), semantic_edges=(edge,), target_inputs={}, mode="canonical",
        )
        self.assertIn("invalid_supersedes", {item.code for item in result.strict_links.findings})

    def test_resolved_manifest_record_references_are_typed_and_canonically_ordered(self):
        from dataclasses import replace
        from ub_execute.context_bundle.contracts import (
            ParentApplicabilityEntryV1, ParentApplicabilityV1,
            resolve_obligation_manifest_v2, validate_profile_foundation_v1,
        )
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.context_bundle.identity import context_identity_sha256

        records = (self._concept("RESOLVED-A"), self._concept("RESOLVED-B"))
        foundation = validate_profile_foundation_v1(records, (), target_inputs={}, mode="canonical")
        rule = {
            "rule_id": "resolved-order-rule", "algorithm_version": "1",
            "selected_behavior": "keep direct applicability", "unknown_policy": "block",
        }
        parent = ParentApplicabilityV1.create(
            rule_descriptor=rule,
            rule_sha256=context_identity_sha256("parent_applicability_rule", rule),
            foundation=foundation,
            entries=tuple(ParentApplicabilityEntryV1(None, item.reference(), True) for item in records),
            blockers=(),
        )
        manifest = resolve_obligation_manifest_v2(foundation, parent)
        with self.assertRaisesRegex(ValidationError, "exact references"):
            replace(manifest, record_refs=(None,))
        with self.assertRaisesRegex(ValidationError, "unique and canonically ordered"):
            replace(manifest, record_refs=tuple(reversed(manifest.record_refs)))

    def test_draft_revision_shape_keeps_positive_integer_boundary(self):
        from ub_execute.context_bundle.contracts import validate_bundle

        records = tuple({
            "id": f"DOM-DRAFT-REV-{index}", "kind": "domain_concept", "revision": value,
            "meaning": "A concept", "examples": ["sample"], "distinctions": [],
        } for index, value in enumerate((1, 0, True)))
        result = validate_bundle(records, mode="draft").content_completeness
        invalid = {(item.record_id, item.field) for item in result.findings if item.code == "invalid_field"}
        self.assertNotIn((records[0]["id"], "revision"), invalid)
        self.assertIn((records[1]["id"], "revision"), invalid)
        self.assertIn((records[2]["id"], "revision"), invalid)
