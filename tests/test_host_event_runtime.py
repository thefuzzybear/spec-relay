"""Optional context runtime integration over host event IPC."""

import importlib
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import test_bundle_core  # noqa: F401 -- loads the approved context dependency overlay
from ub_execute.context_bundle.authority import authority_operation_sha256
from ub_execute.context_bundle.errors import AuthorityError
from ub_execute.context_bundle.host_event_runtime import HostEventRuntimeIPC, HostHistoryAuthorizer, install_host_event_ipc
from ub_execute.context_bundle.host_event_store_ipc import HostEventStoreIPCClient, HostEventStoreIPCServer
from ub_execute.context_bundle.task_lifecycle import _claim_bindings, _submission_bindings, claim, submit


class HostEventRuntimeIPCTests(unittest.TestCase):
    def setUp(self):
        fixture_type = importlib.import_module("test_host_event_commit").HostEventCommitTests
        self.fixture = fixture_type("run")
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.service = self.fixture.service
        self.server = object.__new__(HostEventStoreIPCServer)
        self.server.service = self.service
        self.client = HostEventStoreIPCClient("/unused.sock", key=b"i" * 32, server_uid=1)
        self.genesis = self.fixture._commit_genesis()

        def send(request):
            return self.server._dispatch(request["operation"], request["payload"])

        self.send_patch = patch.object(self.client, "send", side_effect=send)
        self.send_patch.start()
        self.addCleanup(self.send_patch.stop)
        self.adapter = HostEventRuntimeIPC(
            self.client, self.fixture.key,
            authorize_history_binding=self._authorize_binding,
            authorize_history_read=self._authorize_read,
        )

    def _authorization(self, action, payload, *, scope, revision=0, head=None, stream="context-run:run-1"):
        target = self.fixture._target(
            stream=stream, action=action, revision=revision, head=head, scope=(scope,),
        )
        operation_id = "read-" + action
        return {**target.to_claim(), "receipt_id": "receipt:" + operation_id,
                "operation_id": operation_id,
                "operation_sha256": authority_operation_sha256(target, action, payload),
                "target": target.to_claim(), "host_signature": "verified-fixture"}

    def _authorize_binding(self, run_id):
        payload = {"run_id": run_id}
        target_claim = self._authorization(
            "context_run_history_binding", payload,
            scope="context:run-history-binding:" + run_id,
            stream="context-run:" + run_id,
        )
        return {"receipt": target_claim, "target": target_claim["target"],
                "operation_id": target_claim["operation_id"]}

    def _authorize_read(self, binding):
        run_id = binding["run_id"]
        payload = {"run_id": run_id, "history_sha256": binding["history_sha256"],
                   "head": binding["head"]}
        target_claim = self._authorization(
            "context_run_history_read", payload,
            scope="context:run-history:" + binding["history_sha256"],
            revision=binding["head"]["revision"], head=binding["head"]["event_sha256"],
            stream="context-run:" + run_id,
        )
        return {"receipt": target_claim, "target": target_claim["target"],
                "operation_id": target_claim["operation_id"]}

    def test_remote_history_is_proof_verified_and_exactly_chained(self):
        events, head = self.adapter.history("run-1")
        self.assertEqual(1, len(events))
        self.assertEqual("runtime_initialized", events[0].event_type)
        self.assertEqual(self.genesis["event"]["event_sha256"], head.digest)

    def test_history_authorizer_rejects_another_run_and_malformed_head(self):
        provider = SimpleNamespace(issue_authority_receipt=lambda *args, **kwargs: {})
        authorizer = HostHistoryAuthorizer(provider, self.fixture._target())
        with self.assertRaises(AuthorityError):
            authorizer.authorize_binding("other-run")
        binding = {"run_id": "run-1", "stream": "context-run:run-1", "history_sha256": "a" * 64,
                   "head": {"revision": True, "event_sha256": "b" * 64}}
        with self.assertRaises(AuthorityError):
            authorizer.authorize_read(binding)

    def test_commit_uses_mapping_target_and_verifies_host_signed_result(self):
        parent = self.genesis["event"]["event_sha256"]
        target = self.fixture._target(
            action="context_task_claim", revision=1, head=parent,
            scope=("context:task-claim:claim-digest",),
        )
        payload = {"run_id": "run-1", "task_id": "TASK-1"}
        receipt = self.fixture._receipt(target, "claim-1", "context_task_claimed", payload)
        request_seen = []
        original_send = self.client.send

        def capture(request):
            request_seen.append(request)
            return original_send(request)

        # Route through the real client serializer and closed server dispatcher.
        with patch.object(self.client, "send", side_effect=capture):
            result = self.adapter.commit_transition(
                receipt, target, idempotency_key="claim-1", event_type="context_task_claimed",
                payload=payload,
            )
        self.assertIsInstance(request_seen[0]["payload"]["target"], dict)
        self.assertEqual(target.to_claim(), request_seen[0]["payload"]["target"])
        self.assertEqual("claim-1", result.event.idempotency_key)

    def test_commit_rejects_tampered_event_envelope_even_with_signed_proof(self):
        parent = self.genesis["event"]["event_sha256"]
        target = self.fixture._target(action="context_task_claim", revision=1, head=parent,
                                      scope=("context:task-claim:claim-digest",))
        payload = {"run_id": "run-1", "task_id": "TASK-1"}
        receipt = self.fixture._receipt(target, "claim-2", "context_task_claimed", payload)
        original = self.service.commit_context_event

        def tampered(*args, **kwargs):
            result = original(*args, **kwargs)
            result["event"] = dict(result["event"], revision=99)
            return result

        with patch.object(self.service, "commit_context_event", side_effect=tampered):
            with self.assertRaises(AuthorityError):
                self.adapter.commit_transition(
                    receipt, target, idempotency_key="claim-2",
                    event_type="context_task_claimed", payload=payload,
                )

    def test_opt_in_verifier_routes_only_context_run_genesis_to_host(self):
        class RuntimeFixture:
            context_authority_provider = object()
            _context_authority_verifier = None

            def _context_planning_store(inner_self):
                if inner_self._context_authority_verifier is None:
                    inner_self._context_authority_verifier = self.fixture.authority
                return inner_self._context_authority_verifier

        runtime = RuntimeFixture()
        adapter = install_host_event_ipc(
            runtime, self.client, self.fixture.key,
            authorize_history_binding=self._authorize_binding,
            authorize_history_read=self._authorize_read,
        )
        self.fixture.expected_dependencies = self.fixture._genesis_dependencies()
        target = self.fixture._target(stream="context-run:run-2", action="context_run_create")
        payload = {"run_id": "run-2", "project_id": "project-1",
                   "schema": "context-run-initialized-v1"}
        receipt = self.fixture._receipt(target, "genesis-2", "runtime_initialized", payload)
        local_verifier = runtime._context_planning_store()
        result = adapter.commit_transition(
            receipt, target, idempotency_key="genesis-2", event_type="runtime_initialized",
            payload=payload, operation_receipts=self.fixture._genesis_dependencies(),
        )
        self.assertIs(adapter, runtime.context_host_event_ipc)
        self.assertIs(self.fixture.authority, local_verifier)
        self.assertIs(local_verifier, runtime._context_authority_verifier)
        self.assertEqual("run-2", result.event.payload["run_id"])
        self.assertEqual(1, self.service.store.read_head("context-run:run-2").revision)

    def test_real_remote_claim_then_submit_does_not_check_old_head_after_commit(self):
        run_id = "run-3"
        dependencies = self.fixture._genesis_dependencies()
        self.fixture.expected_dependencies = dependencies
        genesis_target = self.fixture._target(stream="context-run:" + run_id, action="context_run_create")
        genesis_payload = {"schema": "context-run-initialized-v1", "run_id": run_id,
                           "approved_bundle_sha256": "a" * 64,
                           "frozen_bundle_sha256": "b" * 64}
        genesis_receipt = self.fixture._receipt(
            genesis_target, "genesis-claim-test", "runtime_initialized", genesis_payload,
        )
        genesis = self.adapter.commit_transition(
            genesis_receipt, genesis_target, idempotency_key="genesis-claim-test",
            event_type="runtime_initialized", payload=genesis_payload,
            operation_receipts=dependencies,
        )

        record = SimpleNamespace(id="RUN-1", body={"source_refs": []},
                                 reference=lambda: self.fixture._target().target_record_ref)
        plan = SimpleNamespace(review_content_sha256="a" * 64,
                               foundation=SimpleNamespace(strict_graph_sha256="c" * 64),
                               records=(record,))
        packet = SimpleNamespace(required_complete=True, coverage_gaps=(),
                                  record_refs=(record.reference(),), required_record_ids=("RUN-1",),
                                  packet_sha256="b" * 64)
        claim_bindings = {
            "schema": "context-task-claim-admission-v1", "run_id": run_id,
            "task_id": "RUN-1", "agent_assignment_id": "agent-1",
            "plan_revision_sha256": "c" * 64, "task_packet_sha256": packet.packet_sha256,
            "task_map_sha256": "d" * 64, "budget_sha256": "e" * 64,
            "task_scope_sha256": "f" * 64, "dependency_state_sha256": "1" * 64,
            "task_state": "pending", "dependencies_satisfied": True,
            "budget_admitted": True, "scope_admitted": True, "assignment_admitted": True,
            "required_sources_delivered": True, "required_source_refs": [],
            "dispatch_admitted": True, "dispatch_admission_sha256": "2" * 64,
            "required_check_ids": ["unit"],
        }

        class Lease:
            guarantee = "through_commit"

            def __init__(self, bindings):
                self.bindings = bindings

            def current(self):
                return True

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        claim_lease = Lease(claim_bindings)
        lifecycle_host = SimpleNamespace(admit_task_claim=lambda **_kwargs: claim_lease)
        runtime = SimpleNamespace(context_host_event_ipc=self.adapter,
                                  context_authority_provider=self.fixture.provider,
                                  context_task_lifecycle_host=lifecycle_host,
                                  _context_authority_verifier=self.fixture.authority,
                                  _context_planning_store=lambda: self.fixture.authority,
                                  _context_planning_snapshot=lambda _stream: plan)
        envelope = {"identity": {"stream": "plan", "review_content_sha256": "a" * 64,
                                 "derived_envelope_sha256": "b" * 64,
                                 "freeze_event_sha256": "c" * 64}}
        claim_request = {"run_id": run_id, "task_id": "RUN-1", "agent_assignment_id": "agent-1",
                         "envelope_read": {"target": {}}, "operation_id": "claim-through-ipc",
                         "target": {}, "receipt": {}}
        claim_payload = {"schema": "context-task-claim-v1", "run_id": run_id,
                         "task_id": "RUN-1", "agent_assignment_id": "agent-1",
                         "plan_stream": "plan", "plan_revision_sha256": "c" * 64,
                         "review_content_sha256": "a" * 64, "frozen_bundle_sha256": "b" * 64,
                         "graph_binding_sha256": "c" * 64,
                         "task_packet_sha256": packet.packet_sha256,
                         "record_refs": [record.reference().to_mapping()],
                         "required_record_ids": ["RUN-1"], "required_source_refs": [],
                         "admission": claim_bindings}
        claim_target = self.fixture._target(
            stream="context-run:" + run_id, action="context_task_claim", revision=1,
            head=genesis.event.event_sha256,
            scope=("context:run-task:" + run_id + ":RUN-1:claim",),
        )
        claim_request["target"] = claim_target.to_claim()
        claim_request["receipt"] = self.fixture._receipt(
            claim_target, "claim-through-ipc", "context_task_claimed", claim_payload,
        )
        with patch("ub_execute.context_bundle.task_lifecycle.read_published_envelope",
                   return_value=envelope), \
                patch("ub_execute.context_bundle.context.build_task_briefing", return_value=packet):
            claim_result = claim(runtime, claim_request)
        self.assertEqual("RUN-1", claim_result["task_id"])
        claim_events, _claim_head = self.adapter.history(run_id)
        claim_event = claim_events[-1]

        candidate = "2" * 64
        evidence = {
            "schema": "context-task-submission-evidence-v1", "run_id": run_id,
            "task_id": "RUN-1", "attempt_id": "attempt-1", "agent_assignment_id": "agent-1",
            "plan_revision_sha256": "c" * 64, "task_packet_sha256": "b" * 64,
            "task_map_sha256": "d" * 64, "budget_sha256": "e" * 64,
            "task_scope_sha256": "f" * 64, "dependency_state_sha256": "1" * 64,
            "claim_event_sha256": claim_event.event_sha256, "candidate_sha256": candidate,
            "source_snapshot_sha256": "3" * 64, "required_check_ids": ["unit"],
            "checks": [{"check_id": "unit", "status": "passed", "candidate_sha256": candidate,
                        "source_snapshot_sha256": "3" * 64,
                        "check_configuration_sha256": "4" * 64, "result_sha256": "5" * 64}],
            "tdd_evidence": {"schema": "context-task-tdd-cycle-v1", "mode": "cycle",
                             "candidate_sha256": candidate, "test_sha256": "6" * 64,
                             "red_result_sha256": "7" * 64,
                             "red_confirmation_sha256": "8" * 64,
                             "green_result_sha256": "9" * 64},
        }

        class Lease:
            guarantee = "through_commit"
            bindings = evidence

            def current(self):
                return True

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        class SubmissionLease:
            guarantee = "through_commit"
            bindings = evidence

            def current(self):
                return True

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        lifecycle_host.admit_task_submission = lambda **_kwargs: SubmissionLease()
        bindings = _submission_bindings(
            SubmissionLease(), {"run_id": run_id, "task_id": "RUN-1", "candidate_sha256": candidate},
            claim_event,
        )
        payload = {"schema": "context-task-submission-v1", **bindings}
        submit_target = self.fixture._target(
            stream="context-run:" + run_id,
            action="context_task_submit", revision=2,
            head=claim_event.event_sha256,
            scope=("context:run-task:" + run_id + ":RUN-1:submitted",),
        )
        submit_receipt = self.fixture._receipt(
            submit_target, "submit-through-ipc", "context_task_submitted", payload,
        )
        request = {"run_id": run_id, "task_id": "RUN-1", "candidate_sha256": candidate,
                   "operation_id": "submit-through-ipc", "target": submit_target.to_claim(),
                   "receipt": submit_receipt}
        result = submit(runtime, request)
        self.assertEqual("submitted", result["status"])
        self.assertEqual(3, result["event_revision"])
        self.assertEqual(result["event_sha256"], self.service.store.read_head("context-run:" + run_id).digest)


if __name__ == "__main__":
    unittest.main()
