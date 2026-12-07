import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_bundle_core as _context_test_bootstrap  # noqa: F401

from ub_execute.cli import main
from ub_execute.mcp import serve
from ub_execute.runtime import Runtime
from ub_execute.store import WorkflowError
from ub_execute.tools import catalog


ROOT = Path(__file__).parent


class PublicContextBundleTest(unittest.TestCase):
    def test_observed_delivery_fails_closed_without_a_host(self):
        from ub_execute.context_bundle.errors import AuthorityError
        from ub_execute.tools import call
        page = {"stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                "packet_sha256": "b" * 64, "page_index": 0, "page_bytes": 1024,
                "target": {}, "operation_id": "read", "receipt": {}}
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Runtime(temporary)
            with self.assertRaises(AuthorityError):
                call(runtime, "context_observe_page", {"request": {"run_id": "run", "page": page}})

    def test_observed_page_closes_channel_if_read_lease_release_fails(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from ub_execute.context_bundle.errors import AuthorityError
        from ub_execute.context_bundle.identity import canonical_json, sha256_bytes
        from ub_execute.context_bundle.public_observer import observe_page
        closed = []
        authority = SimpleNamespace(close_channel=lambda digest: closed.append(digest))
        identity = {"page": "identity"}
        request = {"run_id": "run", "page": {"stream": "plan", "task_id": "task", "revision_sha256": "a" * 64,
                   "packet_sha256": "b" * 64, "page_index": 0, "page_bytes": 1024, "target": {},
                   "operation_id": "read", "receipt": {}}}
        @contextmanager
        def lease(*args):
            yield object()
            raise AuthorityError("Read lease release failed.")
        with patch.multiple("ub_execute.context_bundle.public_observer", _authority=lambda runtime: authority,
                            _read_lease=lease, _check_read_lease=lambda *args: None,
                            _observe_page=lambda *args: {"identity": identity, "witness": {}}):
            with self.assertRaises(AuthorityError):
                observe_page(object(), request)
        self.assertEqual([sha256_bytes(canonical_json(identity))], closed)

    def test_thread_bound_source_delivery_fences_recipient_at_commit(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from ub_execute.context_bundle.authority import VerifiedPrincipal
        from ub_execute.context_bundle.delivery_witness import HostBoundDeliveryWitnessVerifier
        from ub_execute.context_bundle.errors import AuthorityError
        from ub_execute.context_bundle.identity import canonical_json, sha256_bytes
        from ub_execute.context_bundle.public_source_delivery import deliver
        principal = VerifiedPrincipal("agent", "host")
        state = SimpleNamespace(held=False, current=True, committed=0)
        lease = SimpleNamespace(guarantee="through_commit", thread_id="thread", current=lambda: state.current)
        class Adapter:
            @contextmanager
            def delivery_verification_lease(self, witness, identity):
                lease.identity_sha256 = sha256_bytes(canonical_json(identity))
                state.held = True
                try:
                    yield lease
                finally:
                    state.held = False
            check_delivery_verification_lease = staticmethod(HostBoundDeliveryWitnessVerifier.check_delivery_verification_lease)
            def verify_delivery(self, witness, identity):
                if not state.held:
                    raise AssertionError("The source witness needs the recipient lease.")
                return principal
        def commit(*args, precommit_check, **kwargs):
            self.assertTrue(state.held)
            precommit_check()
            state.committed += 1
            return SimpleNamespace(grant=SimpleNamespace(principal_id="agent"), event=SimpleNamespace(event_sha256="a" * 64),
                                   head=SimpleNamespace(revision=1), replayed=False)
        verifier = SimpleNamespace(commit_transition=commit)
        runtime = SimpleNamespace(context_delivery_verifier=Adapter(), context_planning_authority_policy="policy")
        source = SimpleNamespace(id="source", reference=lambda: SimpleNamespace(to_mapping=lambda: {"id": "source"}))
        packet = SimpleNamespace(task_id="task")
        request = {"run_id": "run", "stream": "plan", "task_id": "task", "revision_sha256": "b" * 64,
                   "packet_sha256": "c" * 64, "page_bytes": 1024, "source_id": "source", "target": {},
                   "operation_id": "op", "receipt": {"operation_sha256": "signed"},
                   "witness": {"version": 2, "thread_id": "thread"}}
        with patch.multiple("ub_execute.context_bundle.public_source_delivery",
            _budget=lambda *args: object(), _base=lambda *args: (verifier, principal, {}, "page-stream", object(),
                                                                  packet, object(), object()),
            _source_records=lambda *args: {"source": source}, _artifact=lambda *args: (object(), {"digest": "d" * 64}),
            _target=lambda value: SimpleNamespace(policy_sha256="policy"), _check_target=lambda *args: None,
            authority_operation_sha256=lambda *args: "signed"):
            self.assertEqual(1, deliver(runtime, request)["revision"])
            self.assertFalse(state.held)
            state.current = False
            with self.assertRaises(AuthorityError):
                deliver(runtime, request)
            self.assertEqual(1, state.committed)
            self.assertFalse(state.held)

    def test_thread_bound_delivery_holds_recipient_lease_through_commit(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from ub_execute.context_bundle.authority import VerifiedPrincipal
        from ub_execute.context_bundle.delivery_witness import HostBoundDeliveryWitnessVerifier
        from ub_execute.context_bundle.errors import AuthorityError
        from ub_execute.context_bundle.public_delivery import deliver

        principal = VerifiedPrincipal("agent", "host")
        state = SimpleNamespace(held=False, current=True, committed=0)
        lease = SimpleNamespace(guarantee="through_commit", thread_id="thread", current=lambda: state.current)

        class Adapter:
            @contextmanager
            def delivery_verification_lease(self, witness, identity):
                from ub_execute.context_bundle.identity import canonical_json, sha256_bytes
                lease.identity_sha256 = sha256_bytes(canonical_json(identity))
                state.held = True
                try:
                    yield lease
                finally:
                    state.held = False

            check_delivery_verification_lease = staticmethod(HostBoundDeliveryWitnessVerifier.check_delivery_verification_lease)
            def verify_delivery(self, witness, identity):
                self_outer.assertTrue(state.held)
                self_outer.assertEqual("thread", witness["thread_id"])
                return principal

        self_outer = self
        provider = SimpleNamespace(**{name: lambda *args, **kwargs: None for name in
            ("acquire_operation_lease", "check_operation_lease", "release_operation_lease", "recover_operation_lease")})
        def commit(*args, precommit_check, **kwargs):
            self.assertTrue(state.held)
            precommit_check()
            state.committed += 1
            return SimpleNamespace(grant=SimpleNamespace(principal_id="agent"), event=SimpleNamespace(event_sha256="a" * 64),
                                   head=SimpleNamespace(revision=1), replayed=False)
        verifier = SimpleNamespace(_host_verifier=provider, commit_transition=commit)
        runtime = SimpleNamespace(context_delivery_verifier=Adapter())
        packet = SimpleNamespace(task_id="task", plan_sha256="b" * 64, plan_revision=1, packet_sha256="c" * 64)
        page = SimpleNamespace(index=0, content_sha256="d" * 64)
        request = {"run_id": "run", "stream": "plan", "task_id": "task", "revision_sha256": "b" * 64,
                   "packet_sha256": "c" * 64, "page_bytes": 1024, "page_index": 0, "target": {},
                   "operation_id": "op", "receipt": {"operation_sha256": "signed"},
                   "witness": {"version": 2, "thread_id": "thread"}}

        def target(*args):
            request["witness"]["thread_id"] = "changed-after-snapshot"
            return object()

        with patch.multiple("ub_execute.context_bundle.public_delivery",
            _base=lambda *args: (verifier, principal, {}, "stream", object(), packet, object(), object()),
            continue_task_briefing=lambda *args, **kwargs: page, _target=target,
            _check_target=lambda *args: None, _page_refs=lambda value: (),
            authority_operation_sha256=lambda *args: "signed"):
            self.assertEqual(1, deliver(runtime, request)["revision"])
            self.assertFalse(state.held)
            state.current = False
            request["witness"]["thread_id"] = "thread"
            with self.assertRaises(AuthorityError):
                deliver(runtime, request)
            self.assertEqual(1, state.committed)
            self.assertFalse(state.held)
            state.current = True
            request["witness"]["thread_id"] = "thread"
            def replay(*args, **kwargs):
                state.current = False
                return SimpleNamespace(grant=SimpleNamespace(principal_id="agent"),
                                       event=SimpleNamespace(event_sha256="a" * 64),
                                       head=SimpleNamespace(revision=1), replayed=True)
            verifier.commit_transition = replay
            with self.assertRaises(AuthorityError):
                deliver(runtime, request)
            self.assertFalse(state.held)

    def test_delivery_witness_rechecks_expiry_after_signature_verification(self):
        import base64
        from ub_execute.context_bundle.delivery_witness import SignedHostDeliveryWitnessVerifier
        from ub_execute.context_bundle.errors import AuthorityError

        class SignatureVerifier:
            def verify(self, message, signature):
                return True

        times = iter((100, 106))
        verifier = SignedHostDeliveryWitnessVerifier(SignatureVerifier(), max_age_seconds=30,
                                                     clock=lambda: next(times))
        identity = {"principal_id": "agent-1", "issuer": "host-1"}
        witness = {"version": 1, "witness_id": "witness-1", "identity": identity,
                   "issued_at": 99, "expires_at": 105,
                   "signature": base64.b64encode(b"s" * 64).decode()}
        with self.assertRaisesRegex(AuthorityError, "expired during"):
            verifier.verify_delivery(witness, identity)

    def test_planning_authority_reloads_without_retrieval_and_fails_closed(self):
        from ub_execute.context_bundle.host_config import _compose_planning_authority
        from ub_execute.context_bundle.errors import AuthorityError, ValidationError

        class Verifier:
            def __init__(self):
                self._store = object()
                self.calls = 0
                self.revoked = False

            def load_verified_authority_index(self, *, policy_sha256):
                if self.revoked:
                    raise AuthorityError("Authority is unavailable.")
                self.calls += 1
                return (policy_sha256, self.calls)

        context = {"raw_source_artifacts": [], "target_snapshot_sha256": "a" * 64,
                   "check_catalog_sha256": "b" * 64, "proposed_changes": {},
                   "preparatory_parent_revision": 0, "preparatory_state_head_sha256": None}
        config = {"policy_sha256": "c" * 64, "classification_contexts": {"SRC-1": context}}
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Runtime(temporary)
            verifier = Verifier()
            with patch.object(runtime, "_context_planning_store", return_value=verifier):
                _compose_planning_authority(runtime, config)
                first = runtime._context_planning_inputs()
                second = runtime._context_planning_inputs()
                self.assertNotEqual(first["authority_index"], second["authority_index"])
                self.assertIs(first["artifact_store"], verifier._store)
                self.assertIn("SRC-1", first["classification_contexts"])
                self.assertIsNone(runtime.context_retriever)
                verifier.revoked = True
                with self.assertRaises(AuthorityError):
                    runtime._context_planning_inputs()
            with self.assertRaises(ValidationError):
                _compose_planning_authority(runtime, {**config, "policy_sha256": "not-a-digest"})

    def test_planning_authority_reloads_source_approval_and_revocation(self):
        import test_bundle_core_authority as core_authority
        from ub_execute.context_bundle.authority import AuthorityTarget
        from ub_execute.context_bundle.contracts import CheckCatalog, validate_graph_bundle
        from ub_execute.context_bundle.host_config import _compose_planning_authority
        from ub_execute.context_bundle.identity import (CanonicalRecord, ClassificationContext, RawSourceIdentity,
            classification_target_sha256_for, graph_binding_sha256, json_value, target_snapshot_sha256)
        from ub_execute.context_bundle.planning import reconstruct_planning_snapshot

        fixture = core_authority.AtomicAuthorityTransitionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        raw = b"Reviewed source content."
        digest = fixture.store.put_artifact(raw, "text/plain")
        source = CanonicalRecord("SRC-RELOAD", 1, "source", 1, {
            "raw_artifact_ref": {"digest": digest, "media_type": "text/plain", "byte_length": len(raw)},
            "authority": {"decision_status": "draft"}, "locator": "spec.md",
        })
        review = CanonicalRecord("REV-RELOAD", 1, "review", 1, {"title": "Independent review"})
        catalog = CheckCatalog(())
        context = ClassificationContext((RawSourceIdentity(source.reference(), digest, "text/plain", len(raw)),),
            target_snapshot_sha256({}), catalog.content_sha256, {}, 0, None)
        graph = graph_binding_sha256((source,), ())
        policy = "c" * 64
        classification = classification_target_sha256_for(source.reference(), (), graph, policy, None, context)
        target = AuthorityTarget("source_approval", "workflow:reload", source.reference(), (), review.reference(),
            classification, graph, None, "d" * 64, policy, ("source:approve",), 0, None,
            "delegation-1", 7, context)
        payload = {"source_ref": source.reference().to_mapping(), "raw_source_sha256": digest,
            "classification_target_sha256": classification, "policy_sha256": policy,
            "scope": "source:approve", "independent_review_ref": review.reference().to_mapping()}
        fixture._commit(fixture._receipt(target, "reload-receipt"), target,
                        idempotency_key="reload-approval", event_type="source_approved", payload=payload)
        runtime = Runtime(fixture.store.path.parent, context_planning_validation_inputs={"check_catalog": catalog})
        with patch.object(runtime, "_context_planning_store", return_value=fixture.authority):
            _compose_planning_authority(runtime, {"policy_sha256": policy,
                                        "classification_contexts": {source.id: context.to_mapping()}})
            result = validate_graph_bundle((source,), (), mode="canonical", target_inputs={},
                                           **runtime._context_planning_inputs())
            self.assertTrue(result.authority_resolved)
            draft = {"format": "spec-relay-authoring-draft-example-v1", "planning_revision": 1,
                     "records": [{"id": source.id, "revision": source.revision, "kind": source.kind,
                                  "schema_version": source.schema_version, "body": json_value(source.body)}]}
            compiled = runtime.context_authoring_compile(draft)
            restored = reconstruct_planning_snapshot(compiled["snapshot"], **runtime._context_planning_inputs())
            self.assertEqual(restored.review_content_sha256, compiled["snapshot"]["review_content_sha256"])
            self.assertFalse(compiled["freeze_ready"])
            fixture.authority.revoke("reload-receipt")
            reloaded = validate_graph_bundle((source,), (), mode="canonical", target_inputs={},
                                             **runtime._context_planning_inputs())
            self.assertFalse(reloaded.authority_resolved)

    def test_authoring_projection_reports_missing_information_and_no_authority(self):
        draft = {
            "format": "spec-relay-authoring-draft-example-v1",
            "sources": [{"id": "SRC-1", "kind": "repository_observation", "path": "src/a.py",
                         "revision": "abc", "sha256": "a" * 64}],
            "requirements": [{"id": "REQ-1", "text": "Keep output stable.",
                              "source_ids": ["SRC-1"], "criteria": ["AC-1"]}],
            "acceptance_criteria": [{"id": "AC-1", "requirement": "REQ-1", "expected": "Output matches."}],
            "tasks": [{"id": "TASK-1", "requirement_ids": ["REQ-1"], "criterion_ids": ["AC-1"],
                       "scope": ["src/a.py"], "dependencies": [], "check": "python -m unittest",
                       "constraints": ["Preserve output."]}],
        }
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Runtime(temporary)
            request = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                       "params": {"name": "context_authoring_inspect", "arguments": {"bundle": draft}}}
            source = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                                 + "\n" + json.dumps(request) + "\n")
            sink = io.StringIO()
            serve(runtime, source, sink)
            response = json.loads(sink.getvalue().splitlines()[1])["result"]
            self.assertFalse(response["isError"])
            projection = response["structuredContent"]
            self.assertFalse(projection["freeze_ready"])
            self.assertFalse(projection["authority_resolved"])
            by_id = {item["id"]: item for item in projection["records"]}
            self.assertEqual(by_id["SRC-1"]["authority"]["decision_status"], "observed")
            self.assertEqual(by_id["SRC-1"]["source_content_sha256"], "a" * 64)
            self.assertEqual(by_id["REQ-1"]["criterion_ids"], ["AC-1"])
            self.assertEqual(by_id["TASK-1"]["constraints"], ["Preserve output."])
            self.assertNotIn("action", by_id["AC-1"])
            self.assertIn({"record_id": "AC-1", "field": "action"}, projection["missing_fields"])
            validation = runtime.context_bundle_validate({"records": projection["records"]})
            self.assertFalse(validation["freeze_ready"])
            self.assertIn("source_authority_unverified", {item["code"] for item in validation["findings"]})

    def test_authoring_projection_rejects_duplicate_ids(self):
        from ub_execute.context_bundle.authoring import inspect_authoring_draft
        from ub_execute.context_bundle.errors import ValidationError
        draft = {"format": "spec-relay-authoring-draft-example-v1", "sources": [{"id": "SAME"}],
                 "requirements": [{"id": "SAME"}], "acceptance_criteria": [], "tasks": []}
        with self.assertRaisesRegex(ValidationError, "unique"):
            inspect_authoring_draft(draft)

    def test_authoring_projection_preserves_explicit_scenarios(self):
        from ub_execute.context_bundle.authoring import inspect_authoring_draft
        draft = {
            "format": "spec-relay-authoring-draft-example-v1", "sources": [], "requirements": [],
            "acceptance_criteria": [{"id": "AC-1", "action": "Run the check.", "expected": "It passes.",
                                     "scenario_ids": ["SC-1"], "accountable_task": "TASK-1"}],
            "scenarios": [{"id": "SC-1", "steps": ["Run the check."], "assertions": ["It passes."],
                           "criterion_ids": ["AC-1"]}], "tasks": [],
        }
        result = inspect_authoring_draft(draft)
        by_id = {item["id"]: item for item in result["records"]}
        self.assertEqual(by_id["AC-1"]["accountable_task"], "TASK-1")
        self.assertEqual(by_id["SC-1"]["criterion_ids"], ["AC-1"])
        self.assertEqual(result["missing_fields"], [])
        self.assertFalse(result["freeze_ready"])

    def test_authoring_projection_accepts_record_example_without_approving_it(self):
        from ub_execute.context_bundle.authoring import inspect_authoring_draft
        from ub_execute.context_bundle.errors import ValidationError
        path = ROOT.parent / "docs/examples/context-bundle/queue-standard-draft.json"
        draft = json.loads(path.read_text())
        projection = inspect_authoring_draft(draft)
        self.assertEqual(len(projection["records"]), len(draft["records"]))
        self.assertFalse(projection["authority_resolved"])
        self.assertFalse(projection["freeze_ready"])
        by_id = {record["id"]: record for record in projection["records"]}
        self.assertEqual(by_id["REQ-QUEUE-01"]["criterion_ids"], ["AC-QUEUE-01"])
        self.assertEqual(by_id["SRC-QUEUE"]["authority"]["decision_status"], "proposed")
        bad = {**draft, "records": [{**draft["records"][0], "body": {"id": "OTHER"}}]}
        with self.assertRaisesRegex(ValidationError, "identity"):
            inspect_authoring_draft(bad)
        with tempfile.TemporaryDirectory() as temporary:
            result = Runtime(temporary).context_bundle_validate({"records": projection["records"]})
        self.assertFalse(result["freeze_ready"])

    def test_authoring_compiler_builds_pinned_edges_and_reports_unassessed_gates(self):
        from ub_execute.context_bundle.authoring import compile_authoring_draft
        from ub_execute.context_bundle.errors import ValidationError
        path = ROOT.parent / "docs/examples/context-bundle/queue-standard-draft.json"
        draft = json.loads(path.read_text())
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Runtime(temporary)
            request = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                       "params": {"name": "context_authoring_compile", "arguments": {"bundle": draft}}}
            source = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                                 + "\n" + json.dumps(request) + "\n")
            sink = io.StringIO()
            serve(runtime, source, sink)
            response = json.loads(sink.getvalue().splitlines()[1])["result"]
        self.assertFalse(response["isError"])
        result = response["structuredContent"]
        self.assertFalse(result["freeze_ready"])
        self.assertFalse(result["authority_resolved"])
        self.assertTrue(result["readiness"]["structural_validity"]["ready"])
        self.assertFalse(result["readiness"]["source_authority"]["ready"])
        self.assertFalse(result["readiness"]["review_coverage"]["ready"])
        self.assertIsNone(result["readiness"]["execution_evidence"]["ready"])
        self.assertEqual(len(result["snapshot"]["records"]), 17)
        self.assertGreater(len(result["snapshot"]["legacy_edges"]), 0)
        self.assertEqual(result, compile_authoring_draft(draft))
        later = compile_authoring_draft({**draft, "planning_revision": 1})
        self.assertEqual(later["snapshot"]["revision"], 1)
        with self.assertRaisesRegex(ValidationError, "revision"):
            compile_authoring_draft({**draft, "planning_revision": True})
        changed = json.loads(json.dumps(draft))
        requirement = next(item for item in changed["records"] if item["id"] == "REQ-QUEUE-01")
        requirement["body"]["criterion_ids"] = ["AC-MISSING"]
        with self.assertRaisesRegex(ValidationError, "resolve"):
            compile_authoring_draft(changed)

    def test_authoring_can_bind_an_exact_baseline_without_approving_it(self):
        from ub_execute.context_bundle.errors import ValidationError
        from ub_execute.tools import call
        path = ROOT.parent / "docs/examples/context-bundle/queue-standard-draft.json"
        draft = json.loads(path.read_text())
        baseline = {"id": "BASE-1", "revision": 1, "kind": "repository_baseline",
                    "schema_version": 1, "content_sha256": "a" * 64}
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Runtime(temporary)
            result = call(runtime, "context_authoring_compile_with_baseline", {"bundle": draft, "baseline_ref": baseline})
            other = call(runtime, "context_authoring_compile_with_baseline", {
                "bundle": draft, "baseline_ref": {**baseline, "content_sha256": "b" * 64}})
            with self.assertRaises(ValidationError):
                runtime.context_authoring_compile_with_baseline(draft, {**baseline, "kind": "source"})
        self.assertEqual(baseline, result["snapshot"]["target_inputs"]["repository_baseline"])
        self.assertNotEqual(result["snapshot"]["review_content_sha256"], other["snapshot"]["review_content_sha256"])
        self.assertFalse(result["freeze_ready"])
        self.assertFalse(result["authority_resolved"])

    def test_legacy_catalog_definitions_are_pinned_and_extensions_are_additive(self):
        expected = json.loads((ROOT / "fixtures/context_bundle/legacy_tool_catalog_v060.json").read_text())
        actual = catalog()
        self.assertEqual(actual[:50], expected)
        self.assertEqual([item["name"] for item in actual[50:53]], [
            "run_walkthrough_start", "run_walkthrough_record", "run_walkthrough_finish",
        ])
        self.assertEqual([item["name"] for item in actual[53:]], [
            "context_bundle_capabilities", "context_bundle_validate",
            "context_planning_state", "context_retrieve", "context_planning_revision",
            "context_planning_checkpoint", "context_planning_report", "context_planning_freeze",
            "context_planning_conflict", "context_planning_disposition", "context_planning_reopening",
            "context_planning_recover", "context_index_build", "context_task_page",
            "context_task_delivery", "context_task_readiness", "run_walkthrough_capture_browser",
            "context_retrieve_user_managed", "context_index_build_user_managed",
            "context_retrieve_partitions_user_managed",
            "context_task_page_with_advisory",
            "context_authoring_inspect",
            "context_authoring_compile",
            "context_source_read",
            "context_task_source_delivery", "context_task_delivery_readiness",
            "context_frozen_bundle_identity",
            "context_frozen_bundle_publish",
            "context_frozen_bundle_get",
            "context_authoring_compile_with_baseline",
            "context_run_create",
            "context_observe_page", "context_observe_source",
            "context_task_claim", "context_task_state", "context_task_submit", "context_task_accept",
            "workflow_v2_proof_run", "workflow_v2_proof_check", "workflow_v2_progress_check",
            "workflow_v2_standards_check", "workflow_v2_context", "workflow_v2_code_index",
            "workflow_v2_search_code", "workflow_v2_get_code_chunk", "workflow_v2_prepare",
            "workflow_v2_adopt", "workflow_v2_native_proof_run", "workflow_v2_package_compile",
            "workflow_v2_parent_status", "workflow_v2_parent_action", "workflow_v2_frozen_status",
            "workflow_v2_read_source_span",
            "workflow_v2_native_proof_bound",
            "workflow_v2_recovery_authorize", "workflow_v2_run_check_streams",
            "task_cleanup_enable", "task_cleanup_status", "task_cleanup_sweep",
            "workflow_v2_context_prepare", "workflow_v2_bounded_call", "workflow_v2_artifact_read",
            "workflow_v2_usage_record", "workflow_v2_usage_report",
            "workflow_v2_native_amendment_prepare", "workflow_v2_native_amendment_adopt",
        ])

    def test_capabilities_fail_closed_for_unavailable_backends(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = Runtime(temporary).context_bundle_capabilities()
        self.assertEqual(result["runtime"]["retrieval"], "unavailable_no_admitted_service_adapter")
        self.assertEqual(result["runtime"]["semantic_retrieval"], "adapter_gated_no_admitted_mlx_backend")
        self.assertEqual(result["runtime"]["host_authority"], "unavailable")
        self.assertEqual(result["runtime"]["walkthrough_evidence"], "unavailable_no_host_evidence_verifier")
        self.assertEqual(result["release_qualification"], "not_claimed")

    def test_draft_validation_reports_findings_without_certifying_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = Runtime(temporary).context_bundle_validate({"records": [{
                "id": "SRC-1", "kind": "source", "revision": 1,
                "authority": {"decision_status": "approved"},
            }]})
        self.assertFalse(result["valid"])
        self.assertFalse(result["freeze_ready"])
        self.assertFalse(result["authority_resolved"])
        self.assertEqual(result["unresolved_authority"], ["SRC-1"])
        self.assertIn("source_authority_unverified", [item["code"] for item in result["findings"]])

    def test_planning_state_uses_durable_store_and_requires_host_provider(self):
        class HostProvider:
            def verify_receipt(self, receipt):
                raise AssertionError("An empty state read must not request a write receipt.")

            def admit_current(self, *args, **kwargs):
                raise AssertionError("An empty state read must not request a write admission.")

            def admit_historical_read(self, *args, **kwargs):
                raise AssertionError("An empty state read has no historical artifacts.")

        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(WorkflowError, "injected host authority provider"):
                Runtime(temporary)._context_planning_state("workflow:example")
            state = Runtime(temporary, context_authority_provider=HostProvider())._context_planning_state(
                "workflow:example",
            )
            self.assertEqual(state["event_revision"], 0)
            self.assertIsNone(state["planning_revision"])
            self.assertFalse(state["frozen"])
            self.assertTrue((Path(temporary) / "context-bundles.sqlite3").is_file())

    def test_untrusted_briefing_read_is_not_a_public_tool(self):
        from types import MappingProxyType, SimpleNamespace
        from unittest.mock import patch

        page = SimpleNamespace(index=0, content=MappingProxyType({
            "records": (MappingProxyType({"body": MappingProxyType({"items": ("one",)})}),),
        }), content_sha256="a" * 64, continuation_token=None, byte_length=10)
        packet = SimpleNamespace(
            task_id="task", plan_revision=1, plan_sha256="b" * 64,
            packet_sha256="c" * 64, record_refs=(), required_record_ids=(), part_names=(),
            pages=(page,), total_pages=1, page_commitments=(), retrieval_mode="exact",
            overflow=False, continuation_refs=(), coverage_gaps=(), required_complete=True,
        )
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "context_task_briefing", "arguments": {
                "stream": "workflow:test", "task_id": "task", "revision_sha256": "b" * 64,
            },
        }}
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Runtime(temporary)
            with patch.object(runtime, "_context_planning_snapshot", return_value=object()), patch(
                    "ub_execute.context_bundle.context.build_task_briefing", return_value=packet):
                output = io.StringIO()
                initialize = {"jsonrpc": "2.0", "id": 0, "method": "initialize",
                              "params": {"protocolVersion": "2025-11-25"}}
                serve(runtime, io.StringIO(json.dumps(initialize) + "\n" + json.dumps(request) + "\n"), output)
        response = json.loads(output.getvalue().splitlines()[-1])
        self.assertTrue(response["result"]["isError"])
        self.assertIn("Unknown execution tool", response["result"]["content"][0]["text"])
        with self.assertRaises(ValueError):
            runtime.context_planning_state({"stream": "workflow:test"})

    def test_retrieval_interface_fails_closed_without_injected_service(self):
        from hashlib import sha256
        with tempfile.TemporaryDirectory() as temporary:
            result = Runtime(temporary).context_retrieve({
                "namespace": {"project_id": "p", "bundle_id": "b", "run_id": "r",
                              "baseline_sha256": sha256(b"base").hexdigest(), "overlay_sha256": None},
                "generation_id": "g1", "query": "find contract", "query_kind": "document",
            })
        self.assertEqual(result["semantic_state"], "unavailable")
        self.assertEqual(result["hits"], [])
        self.assertIn("No admitted knowledge service", result["reason"])
        self.assertEqual(
            "unavailable_no_admitted_source_index_builder",
            Runtime(temporary).context_bundle_capabilities()["runtime"]["retrieval_index_build"],
        )
        self.assertFalse((Path(temporary) / "context-retrieval.sqlite3").exists())

    def test_runtime_composes_authorized_sqlite_retrieval_and_reopens_persisted_generation(self):
        from ub_execute.context_bundle.identity import RecordRef
        from ub_execute.context_bundle.retrieval import (
            MlxAdapterStatusV1, RetrievalNamespaceV1, RetrievalPermitV1,
            RetrievalProfileV1, RetrievalRecordV1, SQLiteRetrievalIndex,
        )

        def sha(value):
            return hashlib.sha256(value.encode()).hexdigest()

        profile = RetrievalProfileV1(
            profile_id="runtime-test-v1", model_id="test/pinned-embedder",
            checkpoint_sha256=sha("checkpoint"), tokenizer_sha256=sha("tokenizer"),
            inference_sha256=sha("inference"), normalization_id="l2_unit_v1",
            dimension=3, document_prefix="doc: ", code_query_prefix="code: ",
            document_query_prefix="query: ", chunking_policy_sha256=sha("chunking"),
        )
        namespace = RetrievalNamespaceV1("project", "bundle", "run", sha("baseline"))

        class Authorizer:
            def __init__(inner_self):
                inner_self.calls = 0

            def authorize(inner_self, request):
                inner_self.calls += 1
                return RetrievalPermitV1(
                    request.namespace, request.generation_id,
                    frozenset({"exact", "fts5", "dense"}), 20, 10**12,
                )

        class Admission:
            def __init__(inner_self):
                inner_self.calls = []

            def require_admitted(inner_self, requested_profile, generation_id):
                inner_self.calls.append((requested_profile.sha256, generation_id))

        class Embedder:
            def status(inner_self):
                return MlxAdapterStatusV1("ready", profile.sha256, profile.model_id, 3, 2)

            def embed_batch(inner_self, texts, **kwargs):
                return [(1.0, 0.0, 0.0) for _ in texts]

        authorizer, admission, embedder = Authorizer(), Admission(), Embedder()
        freshness_checks = []
        is_current = lambda row: freshness_checks.append(row.ref.id) is None
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Runtime(
                temporary, context_retrieval_profile=profile,
                context_retrieval_authorizer=authorizer,
                context_retrieval_embedder=embedder,
                context_retrieval_admission=admission,
                context_retrieval_source_is_current=is_current,
            )
            self.assertEqual(
                "composed_sqlite_with_injected_authority_freshness_and_admission",
                runtime.context_bundle_capabilities()["runtime"]["retrieval"],
            )
            index = SQLiteRetrievalIndex(Path(temporary) / "context-retrieval.sqlite3")
            generation = index.begin(namespace, profile.sha256, None)
            text = "Needle content with current source proof."
            index.add_batch(generation, (RetrievalRecordV1(
                namespace=namespace, generation_id=generation, profile_sha256=profile.sha256,
                ref=RecordRef("SRC-1", 1, "source", 1, sha(text)),
                source_revision="rev-1", source_state="accepted", authority="approved",
                source_anchor="SRC-1#body", content_sha256=sha(text), text=text,
                exact_keys=("REQ-1",), vector=(1.0, 0.0, 0.0),
            ),))
            index.publish(generation, expected_active_generation=None)
            request = {
                "namespace": {
                    "project_id": namespace.project_id, "bundle_id": namespace.bundle_id,
                    "run_id": namespace.run_id, "baseline_sha256": namespace.baseline_sha256,
                    "overlay_sha256": namespace.overlay_sha256,
                },
                "generation_id": generation, "query": "needle", "query_kind": "document",
                "exact_terms": ["REQ-1"],
            }
            result = runtime.context_retrieve(request)
            self.assertEqual("hybrid", result["retrieval_mode"])
            self.assertEqual("SRC-1", result["hits"][0]["record_id"])
            self.assertEqual(1, result["hits"][0]["dense_rank"])
            self.assertEqual(["SRC-1"], freshness_checks)
            self.assertEqual(1, len(admission.calls))
            self.assertEqual(1, authorizer.calls)

            restarted = Runtime(
                temporary, context_retrieval_profile=profile,
                context_retrieval_authorizer=authorizer,
                context_retrieval_embedder=embedder,
                context_retrieval_admission=admission,
                context_retrieval_source_is_current=is_current,
            )
            reopened_result = restarted.context_retrieve(request)
            self.assertEqual(result["hits"], reopened_result["hits"])
            self.assertEqual(2, len(admission.calls))
            self.assertEqual(2, authorizer.calls)
            self.assertEqual(["SRC-1", "SRC-1"], freshness_checks)
            self.assertNotIn("repository_complete", result)
            runtime.context_retriever.partition_sha256 = sha("partition")
            partitioned = runtime.context_retrieve(request)
            self.assertFalse(partitioned["repository_complete"])
            self.assertEqual(sha("partition"), partitioned["repository_partition_sha256"])

    def test_mcp_and_cli_expose_the_additive_status_tool(self):
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "context_bundle_capabilities", "arguments": {}}},
        ]
        with tempfile.TemporaryDirectory() as temporary:
            output = io.StringIO()
            serve(Runtime(temporary), io.StringIO("\n".join(map(json.dumps, requests)) + "\n"), output)
        responses = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(responses[1]["result"]["tools"][53]["name"], "context_bundle_capabilities")
        self.assertEqual(responses[2]["result"]["structuredContent"]["runtime"]["semantic_retrieval"],
                         "adapter_gated_no_admitted_mlx_backend")

        stdout = io.StringIO()
        from contextlib import redirect_stdout
        from unittest.mock import patch
        with patch("sys.argv", ["ub-execute", "tools"]), redirect_stdout(stdout):
            main()
        self.assertEqual(json.loads(stdout.getvalue())["tools"][53]["name"], "context_bundle_capabilities")

        stdout = io.StringIO()
        args = json.dumps({"bundle": {"records": [{
            "id": "SRC-CLI", "kind": "source", "revision": 1,
        }]}})
        with tempfile.TemporaryDirectory() as temporary, patch(
                "sys.argv", ["ub-execute", "--state", temporary, "call", "context_bundle_validate", "--args", args]), \
                redirect_stdout(stdout):
            main()
        cli_result = json.loads(stdout.getvalue())
        self.assertFalse(cli_result["authority_resolved"])
        self.assertFalse(cli_result["freeze_ready"])


if __name__ == "__main__":
    unittest.main()
