"""Fail-closed tests for the context run initialization adapter."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import canonical_json, sha256_bytes
from ub_execute.context_bundle.public_run import create_run, _run_authority_receipts


@dataclass(frozen=True)
class FakeTarget:
    action: str
    workflow_stream: str
    scope: tuple
    expected_parent_revision: int
    expected_state_head_sha256: str | None


class PublicRunTest(unittest.TestCase):
    def setUp(self):
        self.envelope = {"identity": {"stream": "plan", "review_content_sha256": "a" * 64,
            "derived_envelope_sha256": "b" * 64, "freeze_event_sha256": "c" * 64},
            "publication_event_sha256": "d" * 64}
        self.baseline = {"baseline_sha256": "e" * 64, "starting_tree_sha256": "f" * 64,
                         "head_commit": "1" * 40, "object_format": "sha1", "capture_gaps": []}
        self.payload = {"schema": "context-run-initialized-v1", "project_id": "project", "run_id": "run",
            "baseline_sha256": self.baseline["baseline_sha256"], "starting_tree_sha256": self.baseline["starting_tree_sha256"],
            "baseline_git_sha": self.baseline["head_commit"], "git_object_format": "sha1", "capture_gaps": [],
            "approved_bundle_sha256": "a" * 64, "frozen_bundle_sha256": "b" * 64,
            "freeze_event_sha256": "c" * 64, "publication_event_sha256": "d" * 64}
        self.source = FakeTarget("read", "envelope", ("read",), 1, "d" * 64)
        self.target = replace(self.source, action="context_run_create", workflow_stream="context-run:run",
                              scope=("context:run-create:" + sha256_bytes(canonical_json(self.payload)),),
                              expected_parent_revision=0, expected_state_head_sha256=None)
        self.request = {"run_id": "run", "project_id": "project", "envelope_read": {"target": {"kind": "read"}},
                        "target": {"kind": "write"}, "operation_id": "op", "receipt": {"operation_sha256": "signed"}}
        self.lease = SimpleNamespace(guarantee="through_commit", current=lambda: True, repository_root="/host",
            snapshot=object(), budget=object(), policy=object(), max_paths=10, max_inventory_bytes=1024, baseline=object())
        self.events = []

        @contextmanager
        def admit(*args):
            yield self.lease

        def commit(receipt, target, *, idempotency_key, event_type, payload, precommit_check, operation_receipts):
            self.assertTrue(precommit_check())
            self.assertEqual(("host-receipt",), operation_receipts)
            self.events.append((event_type, payload))
            return SimpleNamespace(event=SimpleNamespace(event_sha256="2" * 64), replayed=False)

        self.runtime = SimpleNamespace(context_run_host=SimpleNamespace(admit_run_start=admit),
            _context_planning_snapshot=lambda stream: SimpleNamespace(review_content_sha256="a" * 64),
            _context_planning_store=lambda: SimpleNamespace(commit_transition=commit))

    def patches(self):
        return patch.multiple("ub_execute.context_bundle.public_run",
            read_published_envelope=lambda *args: self.envelope,
            inspect_starting_tree=lambda *args, **kwargs: object(),
            validate_run_start_baseline=lambda *args: self.baseline,
            _run_authority_receipts=lambda *args: ("host-receipt",),
            _target=lambda value: self.source if value["kind"] == "read" else self.target,
            authority_operation_sha256=lambda *args: "signed")

    def test_host_lease_required_and_event_remains_dispatch_blocked(self):
        with self.patches():
            self.runtime.context_run_host = None
            with self.assertRaises(AuthorityError):
                create_run(self.runtime, self.request)
            self.assertEqual([], self.events)
            self.setUp()
            result = create_run(self.runtime, self.request)
            self.assertFalse(result["dispatch_ready"])
            self.assertEqual("runtime_initialized", self.events[0][0])
            self.assertEqual(self.payload, self.events[0][1])

    def test_host_lease_must_remain_current_at_commit(self):
        checks = iter((True, False))
        self.lease.current = lambda: next(checks)
        with self.patches(), self.assertRaises(AuthorityError):
            create_run(self.runtime, self.request)
        self.assertEqual([], self.events)

    def test_run_scoped_authorization_preserves_exact_start_payload(self):
        self.target = replace(self.target, scope=("context:run-create-run:run",))
        with self.patches():
            result = create_run(self.runtime, self.request)
        self.assertEqual(self.payload, result["identity"])
        self.assertEqual(self.payload, self.events[0][1])
        self.setUp()
        self.target = replace(self.target, scope=("context:run-create-run:other",))
        with self.patches(), self.assertRaises(AuthorityError):
            create_run(self.runtime, self.request)
        self.assertEqual([], self.events)

    def test_host_git_reader_is_used_for_initial_and_precommit_inspection(self):
        reader = object()
        self.lease.git_reader = reader
        inspections = []

        def inspect(*args, **kwargs):
            inspections.append(kwargs.get("git_reader"))
            return object()

        with self.patches(), patch("ub_execute.context_bundle.public_run.inspect_starting_tree", inspect):
            create_run(self.runtime, self.request)
        self.assertEqual([reader, reader], inspections)

    def test_remote_commit_acquires_the_exclusive_workspace_between_client_checks(self):
        held = {"value": False, "acquisitions": 0}

        @contextmanager
        def admit(*args):
            if held["value"]:
                raise AuthorityError("Another writer holds this workspace.")
            held["value"] = True
            held["acquisitions"] += 1
            try:
                yield self.lease
            finally:
                held["value"] = False

        def remote_commit(receipt, target, *, idempotency_key, event_type, payload, operation_receipts):
            with admit():
                self.assertEqual(self.payload, payload)
                self.assertEqual(("host-receipt",), operation_receipts)
                self.events.append((event_type, payload))
                return SimpleNamespace(event=SimpleNamespace(event_sha256="2" * 64), replayed=False)

        self.runtime.context_run_host = SimpleNamespace(admit_run_start=admit)
        self.runtime.context_host_event_ipc = SimpleNamespace(commit_transition=remote_commit)
        with self.patches():
            result = create_run(self.runtime, self.request)
        self.assertEqual(self.payload, result["identity"])
        self.assertEqual(3, held["acquisitions"])
        self.assertFalse(held["value"])

    def test_remote_run_rejects_a_changed_workspace_after_commit(self):
        def remote_commit(*args, **kwargs):
            self.baseline = {**self.baseline, "head_commit": "3" * 40}
            return SimpleNamespace(event=SimpleNamespace(event_sha256="2" * 64), replayed=False)

        self.runtime.context_host_event_ipc = SimpleNamespace(commit_transition=remote_commit)
        with self.patches(), self.assertRaisesRegex(AuthorityError, "repository changed"):
            create_run(self.runtime, self.request)

    def test_remote_run_rechecks_lease_after_envelope_read(self):
        calls = {"count": 0}

        def read(*args):
            calls["count"] += 1
            if calls["count"] == 2:
                self.lease.current = lambda: False
            return self.envelope

        self.runtime.context_host_event_ipc = SimpleNamespace(
            commit_transition=lambda *args, **kwargs: self.fail("Lost lease must prevent commit"))
        with self.patches(), patch("ub_execute.context_bundle.public_run.read_published_envelope", read):
            with self.assertRaisesRegex(AuthorityError, "repository changed"):
                create_run(self.runtime, self.request)

    def test_replay_requires_a_current_lease_after_inspection(self):
        checks = iter((True, False))
        self.lease.current = lambda: next(checks)
        self.runtime._context_planning_store = lambda: SimpleNamespace(commit_transition=lambda *args, **kwargs:
            SimpleNamespace(event=SimpleNamespace(event_sha256="2" * 64), replayed=True))
        with self.patches(), self.assertRaises(AuthorityError):
            create_run(self.runtime, self.request)

    def test_real_runtime_fails_closed_without_a_composed_host(self):
        import tempfile
        from ub_execute.runtime import Runtime
        from ub_execute.tools import call
        with tempfile.TemporaryDirectory() as directory:
            runtime = Runtime(directory)
            with self.assertRaises(AuthorityError):
                call(runtime, "context_run_create", {"request": self.request})

    def test_real_runtime_accepts_explicit_host_composition(self):
        import tempfile
        from ub_execute.runtime import Runtime
        with tempfile.TemporaryDirectory() as directory:
            host = SimpleNamespace(admit_run_start=lambda *args: None)
            self.assertIs(host, Runtime(directory, context_run_host=host).context_run_host)

    def test_receipts_require_exact_committed_host_publication(self):
        from ub_execute.context_bundle.authority import SourceApprovalDependency
        from ub_execute.context_bundle.contracts import ArtifactReference
        from ub_execute.context_bundle.identity import RecordRef
        source_ref = RecordRef("SRC", 1, "source", 1, "1" * 64)
        review_ref = RecordRef("REV", 1, "review", 1, "2" * 64)
        dependency = SourceApprovalDependency(source_ref, ArtifactReference("3" * 64, "text/plain", 1),
            "4" * 64, ("source:approve",), review_ref, "5" * 64, "source-receipt", "source-op",
            "delegation", 1, "source-stream", 1, "6" * 64, "7" * 64)
        inventory = [dependency.to_mapping()]
        freeze = {"event_sha256": "c" * 64, "idempotency_key": "freeze-op", "receipt_id": "freeze-receipt",
                  "operation_intent": {"source_dependencies": inventory, "dependency_set_sha256": "8" * 64},
                  "receipt": {"receipt_id": "freeze-receipt"}}
        source = {"event_sha256": "6" * 64, "event_revision": 1, "receipt_id": "source-receipt",
                  "receipt": {"receipt_id": "source-receipt"}}
        publication = {"event_sha256": "d" * 64, "idempotency_key": "publish-op", "receipt_id": "publish-receipt",
                       "receipt": {"receipt_id": "publish-receipt"}}
        rows = {"plan": [freeze], "source-stream": [source], "context-frozen-envelope:" + "b" * 64: [publication]}
        provider = SimpleNamespace(planning_freeze_dependencies=lambda *args: {
            "dependencies": inventory, "dependency_set_sha256": "8" * 64},
            recover_operation_lease=lambda *args: {"status": "committed", "event_sha256": "d" * 64,
                                                   "lease": {"receipt_id": "publish-receipt"}})
        verifier = SimpleNamespace(_host_verifier=provider,
            _store=SimpleNamespace(bounded_authority_transitions=lambda stream, **kwargs: rows[stream]))
        self.assertEqual(["freeze-receipt", "publish-receipt", "source-receipt"],
                         [item["receipt_id"] for item in _run_authority_receipts(verifier, self.envelope)])
        provider.recover_operation_lease = lambda *args: {"status": "committed", "event_sha256": "0" * 64,
                                                         "lease": {"receipt_id": "publish-receipt"}}
        with self.assertRaises(AuthorityError):
            _run_authority_receipts(verifier, self.envelope)


if __name__ == "__main__":
    unittest.main()
