"""Fail-closed tests for the context run initialization adapter."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_bundle_core  # noqa: F401
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.identity import canonical_json, sha256_bytes
from ub_execute.context_bundle.public_run import create_run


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

        def commit(receipt, target, *, idempotency_key, event_type, payload, precommit_check):
            self.assertTrue(precommit_check())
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


if __name__ == "__main__":
    unittest.main()
