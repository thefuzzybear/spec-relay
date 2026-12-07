"""Execution operations shared by the CLI and MCP server."""

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import threading
from datetime import datetime, timezone

from .contracts import need, text, validate_bundle
from .store import Store, WorkflowError, encode, identifier
from .workspace import add_worktree, changed_paths, file_names, fingerprint, fingerprints, git, require_clean, selected
from .processes import is_locked
from .provenance import runner_fingerprint
from .lifecycle import Lifecycle
from .agent_policy import AgentPolicy
from .cleanup import resource_manifest
from .parent import ParentManager
from .telemetry import Recorder, performance_report as _performance_report
from .diagnostics import bundle_advice as _bundle_advice, task_readiness as _task_readiness
from .scope import allows as scope_allows, current_revision, require_fresh_reviewer, stamp_revision
from .recovery import attempt_limit
from . import qualification


def _utc_timestamp(value):
    if value is None:
        return None
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _percentile(values, percentile):
    ordered = sorted(values)
    if not ordered:
        return None
    index = max(0, min(len(ordered) - 1, int((len(ordered) * percentile + 0.999999)) - 1))
    return round(ordered[index], 1)


def _tool_timing_summary(name, spans):
    durations = [span["duration_ms"] for span in spans]
    return {
        "tool_name": name, "count": len(spans),
        "succeeded": sum(span["outcome"] == "succeeded" for span in spans),
        "failed": sum(span["outcome"] == "failed" for span in spans),
        "running": sum(span["outcome"] == "running" for span in spans),
        "p50_ms": _percentile(durations, 0.50),
        "p90_ms": _percentile(durations, 0.90),
        "max_ms": max(durations, default=None),
    }


def _job_status_needs_reconcile(job, worker_alive):
    alive = worker_alive(job)
    return _job_interrupted(job, alive) or _job_terminal_release_needed(
        job, alive, is_locked(Path(job["directory"]) / "command.lock"))


def _job_interrupted(job, worker_alive):
    return (job["status"] in {"queued", "running"}
            and time.time() - job["created_at"] > 5 and not worker_alive)


def _job_terminal_release_needed(job, worker_alive, command_locked):
    return job["status"] not in {"queued", "running"} and not worker_alive and not command_locked


def _job_log_tails(job, tail_bytes):
    tails = {}
    for name in ("stdout.log", "stderr.log", "worker.log"):
        path = Path(job["directory"]) / name
        if path.exists():
            with path.open("rb") as stream:
                stream.seek(max(0, path.stat().st_size - max(0, min(tail_bytes, 65536))))
                tails[name] = stream.read(65536).decode(errors="replace")
    return tails


class Runtime(AgentPolicy, Lifecycle):
    def __init__(self, state, performance_details=False, *, context_authority_provider=None,
                 context_retriever=None, walkthrough_evidence_verifier=None,
                 context_retrieval_profile=None, context_retrieval_authorizer=None,
                 context_retrieval_embedder=None, context_retrieval_admission=None,
                 context_retrieval_source_is_current=None,
                 context_planning_validation_inputs=None, context_index_builder=None,
                 context_delivery_verifier=None, context_run_host=None,
                 context_task_lifecycle_host=None,
                 context_recipient_authority=None, context_observed_read_host=None):
        self.store = Store(state)
        self.performance_details = bool(performance_details)
        self.recorder = Recorder(self.store, self.performance_details)
        self.store.recorder = self.recorder
        self.context_authority_provider = context_authority_provider
        self.context_delivery_verifier = context_delivery_verifier
        self.context_run_host = context_run_host
        self.context_task_lifecycle_host = context_task_lifecycle_host
        self.context_recipient_authority = context_recipient_authority
        self.context_observed_read_host = context_observed_read_host
        self.context_index_builder = context_index_builder
        self.context_planning_validation_inputs = dict(context_planning_validation_inputs or {})
        self.context_retrieval_profile = context_retrieval_profile
        self.context_retrieval_authorizer = context_retrieval_authorizer
        self.context_retrieval_embedder = context_retrieval_embedder
        self.context_retrieval_admission = context_retrieval_admission
        self.context_retrieval_source_is_current = context_retrieval_source_is_current
        self._context_retriever_composed = False
        self.context_retriever = context_retriever
        if (self.context_retriever is None and context_retrieval_profile is not None
                and context_retrieval_authorizer is not None
                and context_retrieval_admission is not None
                and callable(context_retrieval_source_is_current)):
            from .context_bundle.retrieval import compose_sqlite_context_retriever
            self.context_retriever = compose_sqlite_context_retriever(
                self.store.root, profile=context_retrieval_profile,
                authorizer=context_retrieval_authorizer,
                admission=context_retrieval_admission,
                source_is_current=context_retrieval_source_is_current,
                embedder=context_retrieval_embedder,
            )
            self._context_retriever_composed = True
        self.walkthrough_evidence_verifier = walkthrough_evidence_verifier
        self._context_bundle_store = None
        self._context_authority_verifier = None

    def performance_report(self, run_id=None, after=0, limit=100):
        return _performance_report(self.store, run_id, after, limit)

    def context_bundle_capabilities(self):
        """Report integration state without implying host or model admission."""
        return {
            "contract_versions": {
                "planning": ["v1"], "repository_baseline": ["v1"],
                "execution_budget": ["v1"], "task_map": ["v1"],
                "retrieval": ["v1"], "app_walkthrough": ["v1"],
            },
            "runtime": {
                "legacy_run_workflow": "available",
                "legacy_task_context_and_readiness": "available_existing_run_scope",
                "context_delivery": ("host_witness_verifier_required_for_delivery"
                                     if self.context_delivery_verifier else "unavailable_no_host_delivery_witness"),
                "walkthrough_evidence": ("available_with_injected_host_verifier"
                                         if self.walkthrough_evidence_verifier else "unavailable_no_host_evidence_verifier"),
                "planning_state": "available_with_injected_host_authority_provider",
                "planning_freeze_and_transitions": "public_with_injected_host_receipts_and_operation_leases",
                "baseline_capture": "contract_available_no_runtime_profile_adapter",
                "task_map_and_execution_adjustments": "contract_available_no_runtime_profile_adapter",
                "context_task_claim_and_state": ("available_with_current_host_signed_authority"
                                                 if self.context_authority_provider and self.context_task_lifecycle_host
                                                 else "unavailable_no_admitted_task_lifecycle_host"),
                "context_task_submission_and_acceptance": "unavailable_no_admitted_candidate_and_five_review_evidence_host",
                "context_task_dispatch": "unavailable_no_production_task_runner_admission",
                "retrieval": (
                    "composed_sqlite_with_injected_authority_freshness_and_admission"
                    if self._context_retriever_composed else
                    "injected_retriever_admission_checked_per_query" if self.context_retriever else
                    "unavailable_no_admitted_service_adapter"
                ),
                "retrieval_index_build": ("injected_source_index_builder_requires_host_admission"
                                          if self.context_index_builder else "unavailable_no_admitted_source_index_builder"),
                "semantic_retrieval": ("injected_adapter_requires_host_admission"
                                       if self.context_retrieval_embedder else "adapter_gated_no_admitted_mlx_backend"),
                "host_authority": "available_with_injected_provider" if self.context_authority_provider else "unavailable",
            },
            "release_qualification": "not_claimed",
        }

    def _context_planning_store(self):
        if self.context_authority_provider is None:
            raise WorkflowError("Context planning state needs an injected host authority provider.")
        if self._context_authority_verifier is None:
            from .context_bundle.authority import AuthorityVerifier
            from .context_bundle.storage import BundleStore
            self._context_bundle_store = BundleStore(self.store.root / "context-bundles.sqlite3")
            self._context_authority_verifier = AuthorityVerifier(
                self.context_authority_provider, self._context_bundle_store,
            )
        return self._context_authority_verifier

    def _context_planning_state(self, stream):
        """Read authenticated planning history through the composed verifier."""
        text(stream, "a planning stream ID")
        from .context_bundle.planning import PlanningEventStore
        state = PlanningEventStore(self._context_planning_store(), stream).state()
        return {
            "stream": state.stream,
            "event_revision": state.event_revision,
            "event_head_sha256": state.event_head_sha256,
            "planning_revision": state.planning_revision,
            "review_content_sha256": state.review_content_sha256,
            "report_set_sha256": state.report_set_sha256,
            "event_set_sha256": state.event_set_sha256,
            "frozen": state.frozen,
            "unresolved_material_findings": list(state.unresolved_material_findings),
            "findings": [{
                "finding_id": item.finding.finding_id,
                "state": item.state,
                "severity": item.finding.severity,
                "summary": item.finding.summary,
                "affected_record_ids": list(item.finding.affected_record_ids),
                "criterion_ids": list(item.finding.criterion_ids),
            } for item in state.findings],
            "conflicts": [{
                "conflict_id": item.conflict_id,
                "finding_ids": list(item.finding_ids),
                "conflict_type": item.conflict_type,
                "proposition": item.proposition,
            } for item in state.conflicts],
        }

    def _context_planning_snapshot(self, stream):
        """Rebuild a frozen plan only when its source reproduces the exact identity."""
        from .context_bundle.planning import PlanningEventStore, reconstruct_planning_snapshot
        planning = PlanningEventStore(self._context_planning_store(), stream)
        state = planning.state()
        if not state.frozen:
            raise WorkflowError("Planning snapshot requires an authenticated frozen stream.")
        return reconstruct_planning_snapshot(
            planning.source_snapshot_payload(), **self._context_planning_inputs(),
        )

    def _context_planning_inputs(self):
        """Reload configured source authority before each planning operation."""
        inputs = dict(self.context_planning_validation_inputs)
        policy = getattr(self, "context_planning_authority_policy", None)
        if policy is not None:
            verifier = self._context_planning_store()
            inputs["authority_index"] = verifier.load_verified_authority_index(policy_sha256=policy)
            inputs["artifact_store"] = verifier._store
        return inputs

    def context_planning_state(self, request):
        """Read one exact planning state with a current host-signed receipt."""
        from .context_bundle.authority import authority_operation_sha256
        from .context_bundle.identity import canonical_json, sha256_bytes
        from .context_bundle.public_planning import _closed, _target

        _closed(request, {"stream", "state_sha256", "target", "operation_id", "receipt"})
        state = self._context_planning_state(request["stream"])
        state_sha = sha256_bytes(canonical_json(state))
        if request["state_sha256"] != state_sha:
            raise WorkflowError("Planning state does not match the exact current identity.")
        identity = {"stream": request["stream"], "state_sha256": state_sha}
        target = _target(request["target"])
        if (target.action != "context_planning_state_read" or target.workflow_stream != request["stream"]
                or target.scope != ("context:planning-state:" + state_sha,)
                or target.expected_parent_revision != state["event_revision"]
                or target.expected_state_head_sha256 != state["event_head_sha256"]):
            raise WorkflowError("Host receipt target does not bind the exact planning state.")
        receipt = request["receipt"]
        if (not isinstance(receipt, dict) or receipt.get("operation_sha256")
                != authority_operation_sha256(target, "context_planning_state_read", identity)):
            raise WorkflowError("Host receipt does not bind the exact planning state request.")
        self._context_planning_store().verify(receipt, target, idempotency_key=request["operation_id"])
        return state

    def _context_task_briefing(self, stream, task_id, revision_sha256):
        """Build a task briefing from the exact authenticated frozen plan."""
        from .context_bundle.context import build_task_briefing
        from .context_bundle.identity import json_value
        snapshot = self._context_planning_snapshot(stream)
        packet = build_task_briefing(snapshot, task_id, revision_sha256=revision_sha256)
        return {
            "task_id": packet.task_id, "plan_revision": packet.plan_revision,
            "plan_sha256": packet.plan_sha256, "packet_sha256": packet.packet_sha256,
            "record_refs": [item.to_mapping() for item in packet.record_refs],
            "required_record_ids": list(packet.required_record_ids),
            "part_names": list(packet.part_names),
            "pages": [{"index": page.index, "content": json_value(page.content),
                       "content_sha256": page.content_sha256,
                       "continuation_token": page.continuation_token,
                       "byte_length": page.byte_length} for page in packet.pages],
            "total_pages": packet.total_pages,
            "page_commitments": [{"content_sha256": digest,
                                  "record_refs": [ref.to_mapping() for ref in refs]}
                                 for digest, refs in packet.page_commitments],
            "retrieval_mode": packet.retrieval_mode, "overflow": packet.overflow,
            "continuation_refs": [item.to_mapping() for item in packet.continuation_refs],
            "coverage_gaps": list(packet.coverage_gaps),
            "required_complete": packet.required_complete,
        }

    def context_task_page(self, request):
        """Read one exact frozen-plan page with a current signed host receipt."""
        from .context_bundle.context import ContextDeliveryPolicyV1, build_task_briefing, continue_task_briefing
        from .context_bundle.authority import authority_operation_sha256
        from .context_bundle.identity import canonical_json, json_value, sha256_bytes
        from .context_bundle.public_planning import _closed, _target

        _closed(request, {"stream", "task_id", "revision_sha256", "packet_sha256", "page_index",
                          "page_bytes", "target", "operation_id", "receipt"})
        page_bytes = request["page_bytes"]
        if type(page_bytes) is not int or not 1024 <= page_bytes <= 65536:
            raise WorkflowError("Context page size must be between 1024 and 65536 bytes.")
        state = self._context_planning_state(request["stream"])
        if not state["frozen"] or request["revision_sha256"] != state["event_head_sha256"]:
            raise WorkflowError("Context page needs the exact current frozen plan event.")
        snapshot = self._context_planning_snapshot(request["stream"])
        policy = ContextDeliveryPolicyV1(page_bytes=page_bytes, max_pages=1024)
        packet = build_task_briefing(snapshot, request["task_id"],
                                     revision_sha256=request["revision_sha256"], policy=policy)
        page = continue_task_briefing(snapshot, request["task_id"],
            revision_sha256=request["revision_sha256"], packet_sha256=request["packet_sha256"],
            page_index=request["page_index"], policy=policy)
        identity = {"stream": request["stream"], "task_id": packet.task_id,
                    "revision_sha256": packet.plan_sha256, "packet_sha256": packet.packet_sha256,
                    "page_index": page.index, "page_bytes": page_bytes,
                    "page_sha256": page.content_sha256}
        scope = "context:page:" + sha256_bytes(canonical_json(identity))
        target = _target(request["target"])
        task = next(record for record in snapshot.records if record.id == packet.task_id)
        if (target.action != "context_page_read" or target.workflow_stream != request["stream"]
                or target.target_record_ref != task.reference() or target.scope != (scope,)
                or target.graph_binding_sha256 != snapshot.foundation.strict_graph_sha256
                or target.expected_parent_revision != state["event_revision"]
                or target.expected_state_head_sha256 != state["event_head_sha256"]):
            raise WorkflowError("Host receipt target does not bind the exact frozen task page.")
        receipt = request["receipt"]
        if (not isinstance(receipt, dict) or receipt.get("operation_sha256")
                != authority_operation_sha256(target, "context_page_read", identity)):
            raise WorkflowError("Host receipt does not bind the exact page request.")
        self._context_planning_store().verify(receipt, target, idempotency_key=request["operation_id"])
        return {**identity, "total_pages": packet.total_pages, "content": json_value(page.content),
                "continuation_token": page.continuation_token, "byte_length": page.byte_length}

    def context_observe_page(self, request):
        """Deliver an authorized page through the host-owned recipient channel."""
        from .context_bundle.public_observer import observe_page
        return observe_page(self, request)

    def context_observe_source(self, request):
        """Deliver an authorized required source through the recipient channel."""
        from .context_bundle.public_observer import observe_source
        return observe_source(self, request)

    def context_source_read(self, request):
        """Read one host-authorized source from the exact frozen plan."""
        from .context_bundle.public_source import read_source

        return read_source(self, request)

    def context_frozen_bundle_identity(self, request):
        """Read a host-authorized derived identity for one frozen bundle."""
        from .context_bundle.public_frozen import read_frozen_identity

        return read_frozen_identity(self, request)

    def context_frozen_bundle_publish(self, request):
        """Publish an exact frozen envelope with host authority."""
        from .context_bundle.public_frozen import publish_frozen_envelope

        return publish_frozen_envelope(self, request)

    def context_frozen_bundle_get(self, request):
        """Read a published envelope with current host authority."""
        from .context_bundle.public_frozen import read_published_envelope

        return read_published_envelope(self, request)

    def context_run_create(self, request):
        """Initialize a context run under an exclusive host start lease."""
        from .context_bundle.public_run import create_run

        return create_run(self, request)

    def context_task_claim(self, request):
        """Claim one task in a context run using host-signed authority."""
        from .context_bundle.task_lifecycle import claim
        return claim(self, request)

    def context_task_state(self, request):
        """Read one context task state with current host-signed authority."""
        from .context_bundle.task_lifecycle import task_state
        return task_state(self, request)

    def context_task_submit(self, request):
        """Submit a context task candidate only through an admitted host evidence provider."""
        from .context_bundle.task_lifecycle import submit
        return submit(self, request)

    def context_task_accept(self, request):
        """Accept a context task only through current checks and five reviewer attestations."""
        from .context_bundle.task_lifecycle import accept
        return accept(self, request)

    def context_task_source_delivery(self, request):
        """Record a host-witnessed delivery of one required task source."""
        from .context_bundle.public_source_delivery import deliver

        return deliver(self, request)

    def context_task_delivery_readiness(self, request):
        """Verify both task-page and required-source delivery."""
        from .context_bundle.public_source_delivery import readiness

        return readiness(self, request)

    def context_task_delivery(self, request):
        from .context_bundle.public_delivery import deliver
        return deliver(self, request)

    def context_task_page_with_advisory(self, request):
        """Return an authorized task page with separately labeled advisory context."""
        from .context_bundle.identity import _canonical_json_with_limit, sha256_bytes
        from .context_bundle.index_sources import RepositoryIndexSourceLoader
        from .context_bundle.partition_retrieval import PartitionedAdvisoryRetriever
        need(isinstance(request, dict) and set(request) == {"page", "query"}
             and isinstance(request["page"], dict) and isinstance(request["query"], dict),
             "Provide exact task page and advisory query requests.")
        page_request, query = request["page"], request["query"]
        page = self.context_task_page(page_request)
        retriever = getattr(self, "context_partition_retriever", None)
        need(isinstance(retriever, PartitionedAdvisoryRetriever),
             "Task advisory context needs configured partition hosts.")
        stream = page_request["stream"]
        before = self._context_planning_state(stream)
        need(before["frozen"] and before["event_head_sha256"] == page_request["revision_sha256"],
             "Task advisory context needs the current frozen plan.")
        store_path = self._context_planning_store()._store.path
        for entry, _ in retriever.entries:
            loader = getattr(entry.inner.source_is_current, "__self__", None)
            need(isinstance(loader, RepositoryIndexSourceLoader) and loader.planning.stream == stream
                 and loader.store.path == store_path and loader.namespace == retriever.namespace,
                 "Task advisory sources must use the same plan stream, store, and namespace.")
        advisory = self.context_retrieve_partitions_user_managed(query)
        need(isinstance(advisory, dict) and advisory.get("qualification") == "unsandboxed_unqualified"
             and advisory.get("evidence_eligible") is False and advisory.get("repository_complete") is False,
             "Task advisory context must remain unqualified and incomplete.")
        after = self._context_planning_state(stream)
        need(after["frozen"] and after["event_revision"] == before["event_revision"]
             and after["event_head_sha256"] == before["event_head_sha256"]
             and self.context_task_page(page_request) == page,
             "The task page changed during advisory retrieval.")
        result = {"task_page": page, "advisory_context": advisory,
                  "qualification": "mixed_authorized_page_unqualified_advisory", "evidence_eligible": False}
        return {**result, "combined_content_sha256": sha256_bytes(_canonical_json_with_limit(result, 4 * 1024 * 1024))}

    def context_task_readiness(self, request):
        from .context_bundle.public_delivery import readiness
        return readiness(self, request)

    def context_planning_revision(self, request):
        from .context_bundle.public_planning import transition
        return transition(self._context_planning_store(), self._context_planning_inputs(), "revision", request)

    def context_planning_checkpoint(self, request):
        from .context_bundle.public_planning import transition
        return transition(self._context_planning_store(), self._context_planning_inputs(), "checkpoint", request)

    def context_planning_report(self, request):
        from .context_bundle.public_planning import transition
        return transition(self._context_planning_store(), self._context_planning_inputs(), "report", request)

    def context_planning_conflict(self, request):
        from .context_bundle.public_planning import transition
        return transition(self._context_planning_store(), self._context_planning_inputs(), "conflict", request)

    def context_planning_disposition(self, request):
        from .context_bundle.public_planning import transition
        return transition(self._context_planning_store(), self._context_planning_inputs(), "disposition", request)

    def context_planning_reopening(self, request):
        from .context_bundle.public_planning import transition
        return transition(self._context_planning_store(), self._context_planning_inputs(), "reopening", request)

    def context_planning_recover(self, request):
        from .context_bundle.public_planning import recover
        return recover(self._context_planning_store(), request)

    def context_planning_freeze(self, request):
        from .context_bundle.public_planning import freeze
        return freeze(self._context_planning_store(), self._context_planning_inputs(), request)

    def context_index_build(self, request):
        """Build an index only from sources loaded and authorized by the host."""
        from .context_bundle.identity import RecordRef
        from .context_bundle.retrieval import AuthorizedIndexBuilder, IndexBuildRequestV1, RetrievalNamespaceV1
        need(isinstance(self.context_index_builder, AuthorizedIndexBuilder),
             "Index builds need an injected authorized source builder.")
        need(isinstance(request, dict) and set(request) == {"namespace", "source_refs", "expected_active_generation"},
             "Index build request must use the exact required fields.")
        namespace = request["namespace"]
        need(isinstance(namespace, dict) and set(namespace) == {
            "project_id", "bundle_id", "run_id", "baseline_sha256", "overlay_sha256",
        }, "Index namespace must use the exact versioned fields.")
        need(isinstance(request["source_refs"], list), "Index source references must be an array.")
        need(len(request["source_refs"]) <= self.context_index_builder.profile.max_candidate_records,
             "Index source count exceeds the profile limit.")
        typed_request = IndexBuildRequestV1(RetrievalNamespaceV1(**namespace),
            tuple(RecordRef.from_value(ref) for ref in request["source_refs"]), request["expected_active_generation"])
        generation = self.context_index_builder.build(typed_request)
        return {"generation_id": generation, "profile_sha256": self.context_index_builder.profile.sha256}

    def context_index_build_user_managed(self, request):
        """Build an isolated, unqualified advisory index under a signed lease."""
        from .context_bundle.advisory_index import AdvisoryIndexBuilder
        from .context_bundle.identity import RecordRef
        from .context_bundle.retrieval import IndexBuildRequestV1, RetrievalNamespaceV1
        builder = getattr(self, "context_advisory_index_builder", None)
        need(isinstance(builder, AdvisoryIndexBuilder), "Advisory indexing is not configured.")
        need(isinstance(request, dict) and set(request) == {"namespace", "source_refs", "expected_active_generation"},
             "Advisory index request needs the exact build fields.")
        namespace = request["namespace"]
        need(isinstance(namespace, dict) and set(namespace) == {
            "project_id", "bundle_id", "run_id", "baseline_sha256", "overlay_sha256"},
            "Retrieval namespace must use the exact versioned fields.")
        need(isinstance(request["source_refs"], list), "Index source references must be an array.")
        typed = IndexBuildRequestV1(RetrievalNamespaceV1(**namespace),
            tuple(RecordRef.from_value(ref) for ref in request["source_refs"]), request["expected_active_generation"])
        generation = builder.build(typed)
        return {"generation_id": generation, "qualification": "unsandboxed_unqualified", "evidence_eligible": False}

    def context_retrieve_user_managed(self, request):
        """Search an authorized snapshot using an unqualified local server."""
        from .context_bundle.host_index import _FencedRetriever
        from .context_bundle.retrieval import RetrievalNamespaceV1, RetrievalRequestV1
        client = getattr(self, "context_user_managed_mlx", None)
        need(client is not None and isinstance(self.context_retriever, _FencedRetriever),
             "User-managed retrieval needs a configured server and fenced source retrieval.")
        need(isinstance(request, dict) and set(request) <= {"namespace", "generation_id", "query", "query_kind", "limit"}
             and {"namespace", "generation_id", "query", "query_kind"} <= set(request),
             "User-managed retrieval needs the exact query fields.")
        namespace = request["namespace"]
        need(isinstance(namespace, dict) and set(namespace) == {
            "project_id", "bundle_id", "run_id", "baseline_sha256", "overlay_sha256"},
            "Retrieval namespace must use the exact versioned fields.")
        typed = RetrievalRequestV1(namespace=RetrievalNamespaceV1(**namespace),
            generation_id=request["generation_id"], query=request["query"],
            query_kind=request["query_kind"], limit=request.get("limit", 10))
        return self.context_retriever.search_user_managed(typed, client,
            getattr(self, "context_advisory_index", None))

    def context_retrieve_partitions_user_managed(self, request):
        """Search configured partitions with an unqualified local server."""
        from .context_bundle.partition_retrieval import PartitionedAdvisoryRetriever
        from .context_bundle.retrieval import RetrievalNamespaceV1
        retriever = getattr(self, "context_partition_retriever", None)
        need(isinstance(retriever, PartitionedAdvisoryRetriever),
             "Partition retrieval needs configured advisory partition hosts.")
        need(isinstance(request, dict) and set(request) <= {"namespace", "query", "query_kind", "limit"}
             and {"namespace", "query", "query_kind"} <= set(request),
             "Partition retrieval needs the exact query fields.")
        namespace = request["namespace"]
        need(isinstance(namespace, dict) and set(namespace) == {
            "project_id", "bundle_id", "run_id", "baseline_sha256", "overlay_sha256"},
            "Retrieval namespace must use the exact versioned fields.")
        return retriever.search(namespace=RetrievalNamespaceV1(**namespace), query=request["query"],
            query_kind=request["query_kind"], limit=request.get("limit", 10))

    def context_retrieve(self, request):
        """Run a typed query only through an explicitly injected authorized retriever."""
        need(isinstance(request, dict), "Provide a typed context retrieval request object.")
        from .context_bundle.retrieval import HybridContextRetriever, RetrievalNamespaceV1, RetrievalRequestV1
        allowed = {"namespace", "generation_id", "query", "query_kind", "exact_terms", "limit", "require_semantic"}
        need(set(request) <= allowed and {"namespace", "generation_id", "query", "query_kind"} <= set(request),
             "Retrieval request is missing required fields or contains unknown fields.")
        namespace_value = request["namespace"]
        need(isinstance(namespace_value, dict) and set(namespace_value) == {
            "project_id", "bundle_id", "run_id", "baseline_sha256", "overlay_sha256",
        }, "Retrieval namespace must use the exact versioned fields.")
        namespace = RetrievalNamespaceV1(**namespace_value)
        exact_terms = request.get("exact_terms", [])
        need(isinstance(exact_terms, list), "Retrieval exact_terms must be an array.")
        typed_request = RetrievalRequestV1(
            namespace=namespace,
            generation_id=request["generation_id"], query=request["query"],
            query_kind=request["query_kind"], exact_terms=tuple(exact_terms),
            limit=request.get("limit", 10), require_semantic=request.get("require_semantic", False),
        )
        if self.context_retriever is None:
            return {"semantic_state": "unavailable", "retrieval_mode": None,
                    "generation_id": typed_request.generation_id, "hits": [],
                    "reason": "No admitted knowledge service adapter is configured."}
        need(isinstance(self.context_retriever, HybridContextRetriever),
             "Context retrieval needs the versioned, authorized hybrid retriever.")
        result = self.context_retriever.search(typed_request)
        response = {
            "semantic_state": result.semantic_state,
            "retrieval_mode": result.retrieval_mode,
            "generation_id": result.generation_id,
            "profile_sha256": result.profile_sha256,
            "retrieval_policy_id": result.retrieval_policy_id,
            "truncated": result.truncated,
            "hits": [{
                "record_id": hit.record.ref.id,
                "record_revision": hit.record.ref.revision,
                "content_sha256": hit.record.content_sha256,
                "source_revision": hit.record.source_revision,
                "source_state": hit.record.source_state,
                "authority": hit.record.authority,
                "source_anchor": hit.record.source_anchor,
                "text": hit.record.text,
                "rank_score": hit.rank_score,
                "exact_rank": hit.exact_rank,
                "lexical_rank": hit.lexical_rank,
                "dense_rank": hit.dense_rank,
                "graph_rank": hit.graph_rank,
                "dense_score": hit.dense_score,
            } for hit in result.hits],
        }
        partition = getattr(self.context_retriever, "partition_sha256", None)
        if partition is not None:
            response.update(repository_partition_sha256=partition, repository_complete=False)
        return response

    def context_authoring_compile(self, bundle):
        """Compile explicit draft records without authorizing a plan."""
        from .context_bundle.authoring import compile_authoring_draft

        return compile_authoring_draft(bundle, validation_inputs=self._context_planning_inputs())

    def context_authoring_compile_with_baseline(self, bundle, baseline_ref):
        """Compile a draft with an exact proposed repository baseline."""
        from .context_bundle.authoring import compile_authoring_with_baseline

        return compile_authoring_with_baseline(bundle, baseline_ref, validation_inputs=self._context_planning_inputs())

    def context_authoring_inspect(self, bundle):
        """Project a supported authoring draft without granting authority."""
        from .context_bundle.authoring import inspect_authoring_draft

        return inspect_authoring_draft(bundle)

    def context_bundle_validate(self, bundle):
        """Inspect JSON draft records without asserting source authority."""
        from .context_bundle.contracts import validate_bundle

        need(isinstance(bundle, dict), "Provide a context bundle object.")
        allowed = {"records", "target_inputs", "declared_coverage"}
        need(set(bundle) <= allowed and "records" in bundle,
             "Draft context bundle needs records and only supported inspection fields.")
        need(isinstance(bundle["records"], list), "Draft context bundle records must be an array.")
        need(len(bundle["records"]) <= 4096,
             "Draft context bundle exceeds the inspection record limit.")
        need(bundle.get("target_inputs") is None or isinstance(bundle.get("target_inputs"), dict),
             "Draft target inputs must be an object.")
        need(bundle.get("declared_coverage") is None or isinstance(bundle.get("declared_coverage"), dict),
             "Draft declared coverage must be an object.")
        result = validate_bundle(
            bundle["records"], mode="draft",
            target_inputs=bundle.get("target_inputs"),
            declared_coverage=bundle.get("declared_coverage"),
        )
        return {
            "mode": result.mode,
            "stage": result.stage,
            "valid": result.valid,
            "canonicalizable": result.canonicalizable,
            "freeze_ready": result.freeze_ready,
            "authority_resolved": result.authority_resolved,
            "obligations": list(result.obligations.required_ids),
            "findings": [
                {"code": item.code, "record_id": item.record_id, "message": item.message}
                for item in result.findings
            ],
            "unresolved_authority": [item.record_id for item in result.unresolved_authority],
        }

    def bundle_advice(self, bundle):
        return _bundle_advice(bundle)

    def task_readiness(self, run_id, attempt_id):
        return _task_readiness(self, run_id, attempt_id)

    def workflow_activity(self, run_id, agent_id, phase, action, reason, task_id=None, attempt_id=None, activity_id=None):
        from .workflow import activity
        return activity(self, run_id, agent_id, phase, action, reason, task_id, attempt_id, activity_id)

    def workflow_report(self, run_id, after=0, limit=100):
        from .workflow import report
        return report(self, run_id, after, limit)

    def workflow_status(self, run_id, task_id=None):
        from .workflow import status
        return status(self, run_id, task_id)

    def coordination_batch(self, run_id, operations, reason):
        from .workflow import batch
        return batch(self, run_id, operations, reason)

    def task_scope_amend(self, run_id, task_id, paths, expected_scope, orchestrator_id, authorization, reason):
        from .scope import amend
        return amend(self, run_id, task_id, paths, expected_scope, orchestrator_id, authorization, reason)

    def task_attempt_extend(self, run_id, task_id, additional_attempts, expected_limit, expected_attempts,
                            orchestrator_id, authorization, diagnosis, reason):
        from .recovery import extend
        return extend(self, run_id, task_id, additional_attempts, expected_limit, expected_attempts,
                      orchestrator_id, authorization, diagnosis, reason)

    def task_qualification_configure(self, run_id, task_id, config, expected_attempts, orchestrator_id, authorization, reason,
                                     expected_qualification=None):
        return qualification.configure(self, run_id, task_id, config, expected_attempts, orchestrator_id,
                                       authorization, reason, expected_qualification)

    def task_dispatch_ready(self, run_id, task_id):
        from .recovery import dispatch_ready
        return dispatch_ready(self, run_id, task_id)

    def plan_validate(self, bundle):
        bundle = validate_bundle(bundle)
        return {"valid": True, "tasks": len(bundle["tasks"]), "requirements": len(bundle["requirements"]),
                "model_policy": bundle["model_policy"]}

    def run_create(self, bundle, reason):
        bundle = validate_bundle(bundle)
        text(reason, "an action reason")
        repo = bundle["repository"]
        need(git(repo, "rev-parse", "--show-toplevel") == repo, "Use the repository root.")
        need(not git(repo, "diff", "HEAD", "--name-only"), "Commit or preserve tracked changes before execution.")
        spec = Path(bundle["spec"]).read_text()
        run_id = identifier("run")
        base = git(repo, "rev-parse", "HEAD")
        directory = self.store.root / "runs" / run_id
        directory.mkdir(parents=True)
        (directory / "spec.md").write_text(spec)
        (directory / "bundle.json").write_text(encode(bundle) + "\n")
        artifacts = []
        for index, original in enumerate(bundle.get("review_artifacts", [])):
            data = Path(original).expanduser().resolve().read_bytes()
            need(len(data) <= 10 * 1024 * 1024, "The review artifact exceeds 10 MiB.")
            destination = directory / f"review-{index}.md"
            destination.write_bytes(data)
            artifacts.append({"original": str(Path(original).resolve()), "snapshot": str(destination), "digest": hashlib.sha256(data).hexdigest()})
        workspace_id = bundle.get('workspace_id')
        if workspace_id:
            workspace = self.workspace_context(workspace_id)
            need(workspace['parent_path'] == repo, 'Use the attached parent as the bundle repository.')
            need(workspace['status'] == 'ready', 'Reconcile the parent environment before execution.')
            tree, branch = repo, workspace['branch']
        else:
            branch = f"ub/{run_id}/integration"
            tree = add_worktree(repo, directory / "integration", branch, base)
        run = {"id": run_id, "status": "active", "repository": repo, "base_commit": base,
               "integration_commit": base, "integration_branch": branch, "worktree": tree,
               "spec_digest": hashlib.sha256(spec.encode()).hexdigest(), "bundle": bundle,
               "review_artifacts": artifacts,
               "created_at": time.time(), "workspace_id": workspace_id, "integration_owned": not bool(workspace_id)}
        with self.store.transaction() as db:
            self.store.put(db, "run", run)
            self.store.put(db, "cleanup_resource", resource_manifest(run))
            for definition in bundle["tasks"]:
                task = {**definition, "id": run_id + "/" + definition["id"], "task_id": definition["id"],
                        "run_id": run_id, "status": "pending", "attempts": [], "generation": 0}
                self.store.put(db, "task", task)
            self.store.event(db, run_id, "run_created", reason, {"spec_digest": run["spec_digest"], "base": base})
        return self._summary(run)

    def _run(self, db, run_id, active=False):
        run = self.store.get(db, "run", run_id)
        if active:
            self._mutable(db, run_id)
            need(not run.get("schema_staging"), "Reconcile the pending schema staging intent first.")
            if run.get("workspace_id"):
                workspace = self.store.get(db, "parent_workspace", run["workspace_id"])
                need(workspace["status"] == "ready", "Reconcile the parent environment before runtime changes.")
            need(run["status"] == "active", f"The run is {run['status']}.")
        return run

    def _task(self, db, run_id, task_id):
        return self.store.get(db, "task", run_id + "/" + task_id)

    def _attempt(self, db, run_id, attempt_id, editable=False):
        attempt = self.store.get(db, "attempt", attempt_id)
        need(attempt["run_id"] == run_id, "The attempt belongs to another run.")
        if editable:
            need(attempt["status"] in {"running", "submitted"}, "The attempt is no longer editable.")
        return attempt

    @staticmethod
    def _summary(run):
        return {key: value for key, value in run.items() if key != "bundle"}

    def run_status(self, run_id):
        with self.store.read() as db:
            run = self._run(db, run_id)
            tasks = self.store.list(db, "task", run_id)
            jobs = self.store.list_jobs(db, run_id)
            return {**self._summary(run), "model_policy": run.get("bundle", {}).get("model_policy"),
                    "model_policy_mode": "legacy" if "model_policy" not in run.get("bundle", {}) else "enforced", "tasks": tasks,
                    "agent_assignments": self.store.list(db, "agent_assignment", run_id),
                    "jobs": [{key: job[key] for key in ("id", "check_id", "status", "attempt_id", "phase")} for job in jobs],
                    "requirements": run["bundle"]["requirements"],
                    "resources": self.store.list(db, "cleanup_resource", run_id),
                    "cleanup": self.store.list(db, "cleanup", run_id)}

    def run_events(self, run_id, after=0, limit=100):
        with self.store.read() as db:
            self._run(db, run_id)
            rows = db.execute("SELECT sequence,time,action,reason,data FROM events WHERE run_id=? AND sequence>? ORDER BY sequence LIMIT ?",
                              (run_id, after, max(1, min(limit, 500)))).fetchall()
        return {"events": [{"sequence": seq, "time": stamp, "action": action, "reason": reason, "data": json.loads(data)}
                           for seq, stamp, action, reason, data in rows]}

    def tool_timing_report(self, run_id=None, tool_name=None):
        """Summarize tool call start/finish spans without exposing arguments."""
        if run_id is not None:
            text(run_id, "a run ID")
        if tool_name is not None:
            text(tool_name, "a tool name")
        clauses, values = [], []
        if run_id is not None:
            clauses.append("run_id=?")
            values.append(run_id)
        if tool_name is not None:
            clauses.append("tool_name=?")
            values.append(tool_name)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.store.read() as db:
            rows = db.execute(
                "SELECT id,tool_name,run_id,started_at,finished_at,duration_ms,outcome,error_type "
                "FROM tool_spans" + where + " ORDER BY started_at DESC LIMIT 10000",
                values,
            ).fetchall()
        now = time.time()
        spans = []
        for row in rows:
            started = row[3]
            finished = row[4]
            duration = row[5] if row[5] is not None else max(0, (now - started) * 1000)
            spans.append({
                "id": row[0], "tool_name": row[1], "run_id": row[2],
                "started_at": _utc_timestamp(started),
                "finished_at": _utc_timestamp(finished) if finished is not None else None,
                "duration_ms": round(duration, 1), "outcome": row[6], "error_type": row[7],
            })
        grouped = {}
        for span in spans:
            grouped.setdefault(span["tool_name"], []).append(span)
        return {
            "count": len(spans),
            "running": sum(span["outcome"] == "running" for span in spans),
            "by_tool": [_tool_timing_summary(name, group) for name, group in sorted(grouped.items())],
            "spans": list(reversed(spans[:100])),
            "note": "Duration covers argument validation and the runtime operation. It excludes MCP transport and model generation.",
        }

    def action_record(self, run_id, agent_id, action, reason, details):
        text(agent_id, "an agent ID")
        text(action, "an action description")
        need(isinstance(details, dict), "Provide action details as an object.")
        with self.store.transaction() as db:
            self._run(db, run_id)
            self.store.event(db, run_id, "agent_action", reason, {"agent_id": agent_id, "action": action, "details": details})
            sequence = db.execute("SELECT last_insert_rowid()").fetchone()[0]
        return {"run_id": run_id, "sequence": sequence}

    def run_control(self, run_id, action, reason):
        need(action in {"pause", "resume", "cancel"}, "Use pause, resume, or cancel.")
        with self.store.transaction() as db:
            run = self._run(db, run_id)
            self._mutable(db, run_id)
            need(run["status"] not in {"complete", "cancelled"}, "The run is terminal.")
            run["status"] = {"pause": "paused", "resume": "active", "cancel": "cancelled"}[action]
            self.store.put(db, "run", run)
            self.store.event(db, run_id, "run_" + action, reason, {})
            jobs = self.store.list_jobs(db, run_id, statuses={"queued", "running"})
        if action in {"pause", "cancel"}:
            for job in jobs:
                if job["status"] in {"queued", "running"}:
                    self.job_cancel(job_id=job["id"], reason=reason)
        return self._summary(run)

    def task_claim(self, run_id, task_id, agent_id, reason):
        text(agent_id, "a worker agent ID")
        text(reason, "an action reason")
        with self.store.transaction() as db:
            run = self._run(db, run_id, active=True)
            task = self._task(db, run_id, task_id)
            need(task["status"] == "pending", "The task already has an owner or result.")
            qualification.validate_dispatch(self, db, run, task)
            assignment = self._claim_model_assignment(db, run, task_id, agent_id)
            active = [entry for entry in self.store.list(db, "task", run_id) if entry["status"] in {"running", "submitted"}]
            need(len(active) < run["bundle"]["max_parallel_tasks"], "The run reached its concurrent task limit.")
            need(len(task["attempts"]) < attempt_limit(self, db, run, task), "The task reached its attempt limit. Review the failed premise.")
            for dependency in task["depends_on"]:
                need(self._task(db, run_id, dependency)["status"] == "integrated", "A task dependency is not integrated.")
            attempt_id = identifier("attempt")
            branch = f"ub/{run_id}/tasks/{task_id}/{attempt_id}"
            tree = add_worktree(run["repository"], self.store.root / "runs" / run_id / attempt_id, branch, run["integration_commit"])
            attempt = {"id": attempt_id, "run_id": run_id, "task_id": task_id, "agent_id": agent_id,
                       "worktree": tree, "branch": branch, "base_commit": run["integration_commit"], "status": "running",
                       "model_assignment_id": assignment["id"] if assignment else None,
                       "requested_model": assignment["requested_model"] if assignment else None,
                       "reported_model": assignment["reported_model"] if assignment else None,
                       "model_source": assignment["model_source"] if assignment else None,
                       "model_reference": assignment["model_reference"] if assignment else None}
            stamp_revision(task, attempt)
            ParentManager(self).prepare_child(db, run, attempt)
            self.store.put(db, "cleanup_resource", resource_manifest(run, attempt))
            task["attempts"].append(attempt_id)
            task["status"] = "running"
            self.store.put(db, "attempt", attempt)
            self.store.put(db, "task", task)
            self.store.event(db, run_id, "task_claimed", reason, {"task_id": task_id, "attempt_id": attempt_id, "agent_id": agent_id})
            return attempt

    def task_context(self, run_id, task_id, attempt_id=None):
        with self.store.read() as db:
            run = self._run(db, run_id)
            task = self._task(db, run_id, task_id)
            attempt = self._attempt(db, run_id, attempt_id) if attempt_id else None
            if attempt:
                need(attempt["task_id"] == task_id, "The attempt belongs to another task.")
            tree = Path(attempt["worktree"] if attempt else run["worktree"])
            instructions = self._instruction_paths(run, tree)
            resource_id = attempt["id"] if attempt else run_id + "/integration"
            resource = next((item for item in self.store.list(db, "cleanup_resource", run_id) if item["id"] == resource_id), None)
            return {"run_id": run_id, "task": task, "attempt": attempt,
                    "spec_snapshot": str(self.store.root / "runs" / run_id / "spec.md"),
                    "requirements": [entry for entry in run["bundle"]["requirements"] if entry["id"] in task["requirements"]],
                    "checks": {key: qualification.check_definition(run, task, key) for key in qualification.required_checks(task)},
                    "review_artifacts": run.get("review_artifacts", []),
                    "model_policy": run.get("bundle", {}).get("model_policy"),
                    "model_policy_mode": "legacy" if "model_policy" not in run.get("bundle", {}) else "enforced",
                    "implementation_agent": self._implementation_context(run, task),
                    "agent_assignments": self.store.list(db, "agent_assignment", run_id),
                    "instruction_paths": sorted(set(instructions)), "decisions": run["bundle"].get("decisions", []),
                    "constraints": run["bundle"].get("constraints", []),
                    "resource": resource, "parent_environment": attempt.get("parent_environment") if attempt else None}

    @staticmethod
    def _instruction_paths(run, tree):
        root = Path(run['repository'])
        paths = [str(parent / 'AGENTS.md') for parent in reversed([root, *root.parents])
                 if (parent / 'AGENTS.md').is_file()]
        if tree.is_dir():
            paths.extend(str(tree / name) for name in file_names(tree) if Path(name).name == 'AGENTS.md')
        return paths

    def check_start(self, run_id, check_id, phase, reason, attempt_id=None):
        text(reason, "an action reason")
        need(phase in {"red", "green", "quality", "final"}, "Unknown check phase.")
        with self.store.transaction() as db:
            run = self._run(db, run_id, active=True)
            from .task_cleanup import guard_attempt
            guard_attempt(self, db, run_id, attempt_id)
            check = qualification.resolve_check(self, db, run, check_id, attempt_id)
            tree, task = self._check_target(db, run, check_id, phase, attempt_id)
            qualification.validate_registration(self, db, run, task)
            for existing in self.store.list_jobs(db, run_id, statuses={"queued", "running", "cancelled"}):
                busy = existing["status"] in {"queued", "running"} or (existing["status"] == "cancelled" and self._worker_alive(existing))
                need(existing["worktree"] != tree or not busy, "A check already owns this worktree.")
            job_id = identifier("job")
            directory = self.store.root / "jobs" / job_id
            directory.mkdir(parents=True)
            source_digest, test_digest = fingerprints(tree, [None, task["test_paths"] if task else []])
            job = {"id": job_id, "run_id": run_id, "attempt_id": attempt_id, "check_id": check_id,
                   "phase": phase, "status": "queued", "worktree": tree, "check": check,
                   "directory": str(directory), "created_at": time.time(), "pid": None,
                   "fingerprint": source_digest,
                   "runner_fingerprint": runner_fingerprint(),
                   "test_fingerprint": test_digest if task else None}
            stamp_revision(task, job)
            qualification.stamp_case(task, job)
            attempt = self._attempt(db, run_id, attempt_id) if attempt_id else None
            ParentManager(self).acquire_check(db, run, job, attempt)
            self.store.put(db, "job", job)
            self.store.event(db, run_id, "check_started", reason, {"job_id": job_id, "check_id": check_id, "phase": phase})
        return self._launch_job(job)

    def _check_target(self, db, run, check_id, phase, attempt_id):
        if not attempt_id:
            need(phase == "final" and check_id in run["bundle"]["final_checks"], "Use a configured final check.")
            return run["worktree"], None
        need(phase != "final", "Final checks use the integration worktree.")
        attempt = self._attempt(db, run["id"], attempt_id, editable=True)
        task = self._task(db, run["id"], attempt["task_id"])
        qualification.validate_candidate(run, task, attempt)
        need(check_id in qualification.required_checks(task), "This check is not assigned to the task.")
        if phase in {"red", "green"}:
            need(qualification.check_definition(run, task, check_id).get("kind", "test") == "test", "TDD evidence requires a test check.")
        return attempt["worktree"], task

    def _launch_job(self, job):
        job_id, directory = job["id"], Path(job["directory"])
        environment = ParentManager(self).worker_environment(job)
        source = str(Path(__file__).resolve().parents[1])
        environment["PYTHONPATH"] = source + os.pathsep + environment.get("PYTHONPATH", "")
        try:
            with (directory / "worker.log").open("ab") as log:
                argv = [sys.executable, "-m", "ub_execute.worker", "--state", str(self.store.root), "--job", job_id]
                if self.performance_details:
                    argv.extend(["--performance-details", "--launched-at-monotonic", str(time.monotonic())])
                process = subprocess.Popen(argv,
                                           env=environment, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
            with self.store.transaction() as db:
                job = self.store.get(db, "job", job_id)
                job["pid"] = process.pid
                self.store.put(db, "job", job)
            threading.Thread(target=process.wait, daemon=True).start()
        except OSError as exc:
            with self.store.transaction() as db:
                job = self.store.get(db, "job", job_id)
                job.update(status="error", error=str(exc))
                ParentManager(self).release_check(db, job)
                self.store.put(db, "job", job)
        return job

    @staticmethod
    def _worker_alive(job):
        return is_locked(Path(job["directory"]) / "worker.lock")

    def job_status(self, job_id, tail_bytes=4096):
        with self.store.read() as db:
            job = self.store.get(db, "job", job_id)
        if _job_status_needs_reconcile(job, self._worker_alive):
            job = self._reconcile_job_status(job_id)
        return {**job, "log_tails": _job_log_tails(job, tail_bytes)}

    def _reconcile_job_status(self, job_id):
        with self.store.transaction() as db:
            job = self.store.get(db, "job", job_id)
            alive = self._worker_alive(job)
            command_locked = is_locked(Path(job["directory"]) / "command.lock")
            if _job_interrupted(job, alive):
                self._mark_job_interrupted(db, job)
            elif _job_terminal_release_needed(job, alive, command_locked):
                ParentManager(self).release_check(db, job)
                self.store.put(db, "job", job)
        return job

    def _mark_job_interrupted(self, db, job):
        self._stop_orphan_command(job)
        job["status"] = "interrupted"
        ParentManager(self).release_check(db, job)
        self.store.put(db, "job", job)
        self.store.event(db, job["run_id"], "check_interrupted",
                         "The check worker is no longer running.", {"job_id": job["id"]})

    def job_cancel(self, job_id, reason):
        with self.store.transaction() as db:
            job = self.store.get(db, "job", job_id)
            if job["status"] not in {"queued", "running"}:
                return job
            job["status"] = "cancelled"
            self.store.put(db, "job", job)
            self.store.event(db, job["run_id"], "check_cancelled", reason, {"job_id": job_id})
        if self._worker_alive(job):
            try:
                os.killpg(job["pid"], signal.SIGTERM)
            except ProcessLookupError:
                pass
        self._stop_orphan_command(job)
        # Release environment access only after both the worker and command locks end.
        with self.store.transaction() as db:
            current = self.store.get(db, 'job', job_id)
            if not self._worker_alive(current) and not is_locked(Path(current['directory']) / 'command.lock'):
                ParentManager(self).release_check(db, current)
                self.store.put(db, 'job', current)
        return job

    @staticmethod
    def _stop_orphan_command(job):
        pid = job.get("command_pid")
        if not pid:
            return
        if is_locked(Path(job["directory"]) / "command.lock"):
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def red_confirm(self, job_id, explanation, agent_id):
        text(explanation, "the observed assertion failure")
        with self.store.transaction() as db:
            job = self.store.get(db, "job", job_id)
            self._run(db, job["run_id"], active=True)
            need(job["phase"] == "red" and job["status"] == "failed", "Confirm only an ordinary failed red test.")
            attempt = self._attempt(db, job["run_id"], job["attempt_id"], editable=True)
            need(agent_id == attempt["agent_id"], "The worker must explain its red result.")
            task = self._task(db, job["run_id"], attempt["task_id"])
            need(fingerprint(attempt["worktree"], task["test_paths"]) == job["test_fingerprint"], "The red test changed.")
            changed = changed_paths(attempt["worktree"], attempt["base_commit"])
            untracked_tests = [path for path in file_names(attempt["worktree"])
                               if selected(path, task["test_paths"])]
            # Git diff omits untracked tests. Compare each test to the base tree as well.
            baseline_tests = set(git(attempt["worktree"], "ls-tree", "-r", "--name-only", attempt["base_commit"]).splitlines())
            need(any(selected(path, task["test_paths"]) for path in changed) or any(path not in baseline_tests for path in untracked_tests),
                 "The red cycle must add or change a behavior test.")
            job.update(red_confirmed=True, red_explanation=explanation)
            self.store.put(db, "job", job)
            self.store.event(db, job["run_id"], "red_confirmed", explanation, {"job_id": job_id, "agent_id": agent_id})
            return job

    def _task_evidence(self, db, run, attempt, task):
        qualification.validate_registration(self, db, run, task)
        tree = attempt["worktree"]
        digest, test_digest = fingerprints(tree, [None, task["test_paths"]])
        runner = runner_fingerprint()
        jobs = [job for job in self.store.list_jobs(db, run["id"], attempt_id=attempt["id"])]
        for check_id in qualification.required_checks(task):
            good = [job for job in jobs if current_revision(task, job) and self._current_task_check(job, check_id, digest, runner)
                    and ParentManager(self).accepts_check(db, run, job)]
            need(bool(good), f"Current passing evidence is missing for check {check_id}.")
        if not qualification.validate_candidate(run, task, attempt) and not task.get("tdd_exception"):
            self._require_red_cycle(jobs, test_digest, digest)
        return digest

    @staticmethod
    def _current_task_check(job, check_id, digest, runner):
        return (job["check_id"] == check_id and job["status"] == "passed" and job["fingerprint"] == digest
                and job["phase"] in {"green", "quality"} and job.get("runner_fingerprint") == runner)

    @staticmethod
    def _valid_green(red, green, digest):
        return (green["created_at"] > red.get("finished_at", red["created_at"]) and green["fingerprint"] == digest
                and green["status"] == "passed" and green["phase"] == "green" and green["check_id"] == red["check_id"]
                and red["fingerprint"] != digest)

    def _require_red_cycle(self, jobs, current_tests, digest):
        reds = [job for job in jobs if job.get("red_confirmed") and job["status"] == "failed" and job["test_fingerprint"] == current_tests]
        valid = any(self._valid_green(red, green, digest) for red in reds for green in jobs)
        need(valid, "A current red-to-green behavior test cycle is missing.")

    def task_submit(self, run_id, attempt_id, reason):
        with self.store.transaction() as db:
            run = self._run(db, run_id, active=True)
            attempt = self._attempt(db, run_id, attempt_id, editable=True)
            task = self._task(db, run_id, attempt["task_id"])
            require_clean(attempt["worktree"])
            git(attempt["worktree"], "merge-base", "--is-ancestor", attempt["base_commit"], "HEAD")
            need(not git(attempt["worktree"], "rev-list", "--merges", attempt["base_commit"] + "..HEAD"), "Submit ordered commits without merge commits.")
            changed = changed_paths(attempt["worktree"], attempt["base_commit"])
            qualification.validate_candidate(run, task, attempt)
            need(changed or qualification.evidence_only(task) or self._provisional_task(db, run, attempt, task), "The candidate contains no changes.")
            need(all(scope_allows(task, path) for path in changed), "The candidate changes files outside its task scope.")
            digest = self._task_evidence(db, run, attempt, task)
            attempt.update(status="submitted", candidate_commit=git(attempt["worktree"], "rev-parse", "HEAD"), candidate_fingerprint=digest)
            task["status"] = "submitted"
            self.store.put(db, "attempt", attempt)
            self.store.put(db, "task", task)
            self.store.event(db, run_id, "task_submitted", reason, {"attempt_id": attempt_id, "commit": attempt["candidate_commit"]})
            return attempt

    def review_record(self, run_id, attempt_id, reviewer_id, decision, findings, reason):
        need(decision in {"accept", "changes_required"}, "Unknown review decision.")
        need(isinstance(findings, list), "Provide a findings list.")
        text(reviewer_id, "a reviewer agent ID")
        with self.store.transaction() as db:
            self._run(db, run_id, active=True)
            attempt = self._attempt(db, run_id, attempt_id)
            need(attempt["status"] == "submitted", "Submit the candidate before review.")
            need(reviewer_id != attempt["agent_id"], "The worker cannot review its own candidate.")
            require_fresh_reviewer(self, db, run_id, attempt, reviewer_id)
            assignment = self._assignment(db, self._run(db, run_id), reviewer_id, "task_review", attempt_id)
            need(decision != "accept" or not findings, "Resolve findings before accepting the candidate.")
            need(git(attempt["worktree"], "rev-parse", "HEAD") == attempt["candidate_commit"], "The reviewed candidate changed.")
            need(fingerprint(attempt["worktree"]) == attempt["candidate_fingerprint"], "The reviewed worktree changed.")
            review = {"id": identifier("review"), "run_id": run_id, "attempt_id": attempt_id,
                      "reviewer_id": reviewer_id, "decision": decision, "findings": findings,
                      "candidate_commit": attempt["candidate_commit"], "fingerprint": attempt["candidate_fingerprint"],
                      "model_assignment_id": assignment["id"] if assignment else None,
                      "requested_model": assignment["requested_model"] if assignment else None,
                      "reported_model": assignment["reported_model"] if assignment else None,
                      "model_source": assignment["model_source"] if assignment else None,
                      "model_reference": assignment["model_reference"] if assignment else None}
            stamp_revision(attempt, review)
            self.store.put(db, "review", review)
            self.store.event(db, run_id, "review_recorded", reason, review)
            return review

    def task_accept(self, run_id, attempt_id, reason):
        with self.store.transaction() as db:
            run = self._run(db, run_id, active=True)
            attempt = self._attempt(db, run_id, attempt_id)
            need(attempt["status"] == "submitted", "Submit the candidate before acceptance.")
            task = self._task(db, run_id, attempt["task_id"])
            require_clean(attempt["worktree"])
            need(git(attempt["worktree"], "rev-parse", "HEAD") == attempt["candidate_commit"], "The candidate changed after submission.")
            self._task_evidence(db, run, attempt, task)
            reviews = [review for review in self.store.list(db, "review", run_id) if review["attempt_id"] == attempt_id and review["candidate_commit"] == attempt["candidate_commit"] and current_revision(task, review)]
            need(reviews and reviews[-1]["decision"] == "accept", "A current independent review is missing.")
            attempt["status"] = task["status"] = "accepted"
            self.store.put(db, "attempt", attempt)
            self.store.put(db, "task", task)
            self.store.event(db, run_id, "task_accepted", reason, {"attempt_id": attempt_id})
            return attempt

    def _task_integrate(self, run_id, task_id, reason):
        text(reason, "an action reason")
        with self.store.transaction() as db:
            run = self._run(db, run_id, active=True)
            task = self._task(db, run_id, task_id)
            if task["status"] == "integrated":
                return task
            need(task["status"] == "accepted", "Accept the task before integration.")
            attempt = self._attempt(db, run_id, task["attempts"][-1])
            for dependency in task["depends_on"]:
                need(self._task(db, run_id, dependency)["status"] == "integrated", "A dependency is not integrated.")
            tree = run["worktree"]
            require_clean(tree)
            need(git(tree, "rev-parse", "HEAD") == run["integration_commit"], "Reconcile the interrupted integration before continuing.")
            need(not any(job["status"] in {"queued", "running"} and job["worktree"] == tree for job in self.store.list_jobs(db, run_id, statuses={"queued", "running"})), "A final check owns the integration worktree.")
            commits = self._remaining_commits(db, run, attempt, task)
            if not commits:
                task.update(status='integrated', integrated_commit=run['integration_commit'])
                self.store.put(db, 'task', task)
                details = {'task_id': task_id, 'provisional_only': True}
                if qualification.evidence_only(task):
                    details = {'task_id': task_id, 'qualification_only': True}
                self.store.event(db, run_id, 'task_integrated', reason, details)
                return task
            need(not run.get("integrating_task"), "Another integration needs reconciliation.")
            run["integrating_task"] = task_id
            task["status"] = "integrating"
            task["integration_intent"] = {"before": run["integration_commit"], "commits": commits}
            self.store.put(db, "run", run)
            self.store.put(db, "task", task)
            self.store.event(db, run_id, "integration_started", reason, {"task_id": task_id, "commits": commits})
        try:
            git(tree, "cherry-pick", "-x", *commits)
        except WorkflowError as exc:
            with self.store.transaction() as db:
                run = self._run(db, run_id)
                run["status"] = "needs_attention"
                self.store.put(db, "run", run)
                self.store.event(db, run_id, "integration_conflict", reason, {"task_id": task_id, "error": str(exc)})
            return {"status": "needs_attention", "worktree": tree, "error": str(exc)}
        return self._integration_reconcile(run_id=run_id, reason=reason)

    def _integration_reconcile(self, run_id, reason):
        with self.store.transaction() as db:
            run = self._run(db, run_id)
            self._mutable(db, run_id)
            need(run["status"] not in {"complete", "cancelled"}, "The run is terminal.")
            task_id = run.get("integrating_task")
            need(task_id, "The run has no pending integration intent.")
            task = self._task(db, run_id, task_id)
            tree = run["worktree"]
            require_clean(tree)
            marker = Path(git(tree, "rev-parse", "--git-path", "CHERRY_PICK_HEAD"))
            if not marker.is_absolute():
                marker = Path(tree) / marker
            need(not marker.exists(), "Finish or abort the active cherry-pick before reconciliation.")
            intent = task["integration_intent"]
            head = git(tree, "rev-parse", "HEAD")
            if head == intent["before"]:
                task["status"] = "accepted"
            else:
                messages = git(tree, "log", "--format=%B", intent["before"] + "..HEAD")
                need(all(commit in messages for commit in intent["commits"]), "The integration history does not contain every accepted commit marker.")
                need(all(scope_allows(task, path) for path in changed_paths(tree, intent["before"])), "The integration changes files outside the task scope.")
                task.update(status="integrated", integrated_commit=head)
                self._advance_parent(db, run, intent["before"], head)
            run.pop("integrating_task")
            if run["status"] == "needs_attention":
                run["status"] = "active"
            self.store.put(db, "run", run)
            self.store.put(db, "task", task)
            self.store.event(db, run_id, "integration_reconciled", reason, {"task_id": task_id, "commit": head, "status": task["status"]})
        self._auto_task_cleanup(run_id)
        return task

    def task_abandon(self, run_id, attempt_id, reason):
        with self.store.transaction() as db:
            self._run(db, run_id, active=True)
            attempt = self._attempt(db, run_id, attempt_id, editable=True)
            task = self._task(db, run_id, attempt["task_id"])
            attempt["status"] = "abandoned"
            task["status"] = "pending"
            task["generation"] = task.get("generation", 0) + 1
            self.store.put(db, "attempt", attempt)
            self.store.put(db, "task", task)
            jobs = self.store.list_jobs(db, run_id, attempt_id=attempt_id, statuses={"queued", "running"})
            self.store.event(db, run_id, "task_abandoned", reason, {"attempt_id": attempt_id, "preserved_worktree": attempt["worktree"]})
        for job in jobs:
            if job["attempt_id"] == attempt_id and job["status"] in {"queued", "running"}:
                self.job_cancel(job["id"], reason)
        return attempt

    def run_recover(self, run_id):
        with self.store.transaction() as db:
            run = self._run(db, run_id)
            attempts = self.store.list(db, "attempt", run_id)
            job_ids = [job["id"] for job in self.store.list_jobs(db, run_id)]
        jobs = [self.job_status(key) for key in job_ids]
        return {"run": {**self._summary(run), "model_policy": run.get("bundle", {}).get("model_policy"),
                         "model_policy_mode": "legacy" if "model_policy" not in run.get("bundle", {}) else "enforced",
                         "agent_assignments": self.run_status(run_id)["agent_assignments"]},
                "attempts": [{**attempt, "worktree_exists": Path(attempt["worktree"]).exists(),
                  "dirty": bool(git(attempt["worktree"], "status", "--porcelain")) if Path(attempt["worktree"]).exists() else None} for attempt in attempts],
                "jobs": [{"id": job["id"], "status": job["status"]} for job in jobs],
                "integration_head": git(run["worktree"], "rev-parse", "HEAD") if Path(run["worktree"]).is_dir() else None,
                "resources": self.run_status(run_id)["resources"],
                "cleanup": self._recover_cleanup(run_id),
                "next_action": "Inspect preserved work. Resume only after reconciling live workers and integration state."}

    def run_complete(self, run_id, reason):
        with self.store.transaction() as db:
            run = self._run(db, run_id, active=True)
            need(all(task["status"] == "integrated" for task in self.store.list(db, "task", run_id)), "Some tasks are not integrated.")
            require_clean(run["worktree"])
            need(git(run["worktree"], "rev-parse", "HEAD") == run["integration_commit"], "The integration revision changed.")
            digest = fingerprint(run["worktree"])
            jobs = self.store.list_jobs(db, run_id)
            runner = runner_fingerprint()
            for check_id in run["bundle"]["final_checks"]:
                need(any(self._current_final_check(job, check_id, digest, runner)
                         and ParentManager(self).accepts_check(db, run, job) for job in jobs),
                     f"Current final evidence is missing for check {check_id}.")
            reviews = self.store.list(db, "final_review", run_id)
            need(reviews and reviews[-1]["fingerprint"] == digest and reviews[-1]["commit"] == run["integration_commit"] and not reviews[-1]["findings"],
                 "A current final specification review is missing.")
            if "app_acceptance" in run["bundle"]:
                from .context_bundle.acceptance import WalkthroughProfileV1, app_completion_blockers

                profile = WalkthroughProfileV1.from_value(run["bundle"]["app_acceptance"])
                walkthroughs = self.store.list(db, "walkthrough_finish", run_id)
                blockers = app_completion_blockers(
                    profile, walkthroughs, candidate_commit=run["integration_commit"],
                    source_fingerprint=digest, runtime_sha256=runner,
                )
                need(not blockers, "App walkthrough evidence blocks completion: " + ", ".join(blockers))
                latest = {value["scenario_id"]: value for value in walkthroughs
                          if value.get("scenario_id") in {item.scenario_id for item in profile.scenarios}}
                for finished in latest.values():
                    start = self.store.get(db, "walkthrough", finished["walkthrough_id"])
                    rows = [value for value in self.store.list(db, "walkthrough_observation", run_id)
                            if value["walkthrough_id"] == finished["walkthrough_id"]]
                    need([row.get("evidence_verification") for row in rows] == finished.get("evidence_verifications"),
                         "Walkthrough observations do not match their completed evidence.")
                    self._revalidate_browser_evidence(run_id, finished["walkthrough_id"], profile, start, rows)
            run["status"] = "complete"
            self.store.put(db, "run", run)
            self.store.event(db, run_id, "run_completed", reason, {"commit": run["integration_commit"]})
        cleanup = self._auto_cleanup(run)
        return {**self._summary(run), **({"cleanup": cleanup} if cleanup else {})}

    def run_walkthrough_start(self, run_id, scenario_id, frontend_build_id,
                              backend_build_id, fixture_build_id, environment_sha256,
                              fixture_id, role, starting_state_sha256, reason):
        text(reason, "a walkthrough start reason")
        from .context_bundle.acceptance import WalkthroughProfileV1, make_walkthrough_start

        with self.store.transaction() as db:
            run = self._run(db, run_id, active=True)
            need("app_acceptance" in run["bundle"], "This run has no app acceptance profile.")
            profile = WalkthroughProfileV1.from_value(run["bundle"]["app_acceptance"])
            walkthrough_id = identifier("walkthrough")
            start = make_walkthrough_start(
                run_id=run_id, walkthrough_id=walkthrough_id, profile=profile,
                scenario_id=scenario_id, candidate_commit=git(run["worktree"], "rev-parse", "HEAD"),
                source_fingerprint=fingerprint(run["worktree"]), runtime_sha256=runner_fingerprint(),
                environment_sha256=environment_sha256, fixture_id=fixture_id, role=role,
                starting_state_sha256=starting_state_sha256,
                build_ids={"frontend_build_id": frontend_build_id,
                           "backend_build_id": backend_build_id,
                           "fixture_build_id": fixture_build_id},
            )
            start["id"] = walkthrough_id
            start["run_id"] = run_id
            self.store.put(db, "walkthrough", start)
            self.store.event(db, run_id, "walkthrough_started", reason, {
                "walkthrough_id": walkthrough_id, "scenario_id": scenario_id,
                "profile_sha256": profile.profile_sha256,
            })
        return {"run_id": run_id, "walkthrough_id": walkthrough_id,
                "scenario_id": scenario_id, "status": "running"}

    def run_walkthrough_record(self, run_id, walkthrough_id, observation, reason):
        text(reason, "a walkthrough observation reason")
        from .context_bundle.acceptance import (
            WalkthroughEvidenceVerificationV1, WalkthroughObservationV1,
            WalkthroughProfileV1, validate_observation,
        )

        need(isinstance(observation, dict), "Provide one typed walkthrough observation object.")
        try:
            item = WalkthroughObservationV1(**observation)
        except (TypeError, ValueError) as exc:
            raise WorkflowError("Walkthrough observation is invalid.") from exc
        with self.store.transaction() as db:
            run = self._run(db, run_id, active=True)
            profile = WalkthroughProfileV1.from_value(run["bundle"].get("app_acceptance"))
            start = self.store.get(db, "walkthrough", walkthrough_id)
            need(start["run_id"] == run_id, "Walkthrough belongs to another run.")
            need(not self.store.list(db, "walkthrough_finish", run_id)
                 or not any(value["walkthrough_id"] == walkthrough_id
                            for value in self.store.list(db, "walkthrough_finish", run_id)),
                 "This walkthrough already finished.")
            try:
                validate_observation(profile, start, item)
            except ValueError as exc:
                raise WorkflowError(str(exc)) from exc
            verifier = self.walkthrough_evidence_verifier
            need(verifier is not None and callable(getattr(verifier, "verify_observation", None)),
                 "App walkthrough evidence needs a configured host verifier that reads and binds the referenced artifact.")
            current_commit = git(run["worktree"], "rev-parse", "HEAD")
            current_fingerprint = fingerprint(run["worktree"])
            current_runtime = runner_fingerprint()
            need(current_commit == start["candidate_commit"]
                 and current_fingerprint == start["source_fingerprint"]
                 and current_runtime == start["runtime_sha256"],
                 "Walkthrough evidence is stale against the current candidate or runtime.")
            proof = verifier.verify_observation(
                run_id=run_id, walkthrough_id=walkthrough_id, profile=profile,
                start=dict(start), observation=item,
            )
            need(isinstance(proof, WalkthroughEvidenceVerificationV1) and proof.binds(item, start),
                 "Host verifier did not return an artifact-bound walkthrough verification.")
            record = item.to_mapping()
            record.update({"id": identifier("walkthrough-step"), "run_id": run_id,
                           "walkthrough_id": walkthrough_id,
                           "profile_sha256": profile.profile_sha256,
                           "evidence_verification": proof.to_mapping()})
            self.store.put(db, "walkthrough_observation", record)
            self.store.event(db, run_id, "walkthrough_observation_recorded", reason, {
                "walkthrough_id": walkthrough_id, "step_id": item.step_id,
                "source_type": item.source_type, "artifact_sha256": item.artifact_sha256,
            })
        return {"run_id": run_id, "walkthrough_id": walkthrough_id,
                "step_id": item.step_id, "recorded": True}

    def run_walkthrough_capture_browser(self, run_id, walkthrough_id, step_id, reason):
        """Capture and record one approved step through the configured browser host."""
        text(reason, "a browser capture reason")
        from .context_bundle.acceptance import WalkthroughObservationV1, WalkthroughProfileV1
        host = self.walkthrough_evidence_verifier
        need(host is not None and callable(getattr(host, "capture_browser", None)),
             "Browser capture needs a configured trusted host adapter.")
        with self.store.transaction() as db:
            run = self._run(db, run_id, active=True)
            profile = WalkthroughProfileV1.from_value(run["bundle"].get("app_acceptance"))
            start = self.store.get(db, "walkthrough", walkthrough_id)
            need(start["run_id"] == run_id, "Walkthrough belongs to another run.")
            need(not any(value["walkthrough_id"] == walkthrough_id
                         for value in self.store.list(db, "walkthrough_finish", run_id)),
                 "This walkthrough already finished.")
            need(git(run["worktree"], "rev-parse", "HEAD") == start["candidate_commit"]
                 and fingerprint(run["worktree"]) == start["source_fingerprint"]
                 and runner_fingerprint() == start["runtime_sha256"],
                 "Browser capture is stale against the current candidate or runtime.")
        observation = host.capture_browser(profile=profile, start=dict(start), step_id=step_id)
        need(isinstance(observation, WalkthroughObservationV1) and observation.source_type == "browser",
             "The browser host returned no typed browser observation.")
        result = self.run_walkthrough_record(run_id, walkthrough_id, observation.to_mapping(), reason)
        return {**result, "observation": observation.to_mapping()}

    def run_walkthrough_finish(self, run_id, walkthrough_id, frontend_build_id,
                               backend_build_id, fixture_build_id, environment_sha256,
                               fixture_id, role, reason):
        text(reason, "a walkthrough finish reason")
        from .context_bundle.acceptance import (
            WalkthroughEvidenceVerificationV1, WalkthroughObservationV1,
            WalkthroughProfileV1, finish_walkthrough,
        )

        with self.store.transaction() as db:
            run = self._run(db, run_id, active=True)
            profile = WalkthroughProfileV1.from_value(run["bundle"].get("app_acceptance"))
            start = self.store.get(db, "walkthrough", walkthrough_id)
            need(start["run_id"] == run_id, "Walkthrough belongs to another run.")
            need(not any(value["walkthrough_id"] == walkthrough_id
                         for value in self.store.list(db, "walkthrough_finish", run_id)),
                 "This walkthrough already finished.")
            rows = [value for value in self.store.list(db, "walkthrough_observation", run_id)
                    if value["walkthrough_id"] == walkthrough_id]
            observations = [WalkthroughObservationV1(**{
                key: row[key] for key in (
                    "step_id", "source_type", "actual", "correlation_id", "artifact_sha256",
                    "observed_at", "frontend_build_id", "backend_build_id", "fixture_build_id",
                )
            }) for row in rows]
            need(all(isinstance(row.get("evidence_verification"), dict) for row in rows),
                 "Walkthrough completion needs verified artifact provenance for every observation.")
            verifications = [WalkthroughEvidenceVerificationV1.from_value(row["evidence_verification"])
                             for row in rows]
            self._revalidate_browser_evidence(run_id, walkthrough_id, profile, start, rows)
            outcome = finish_walkthrough(
                profile, start, observations,
                candidate_commit=git(run["worktree"], "rev-parse", "HEAD"),
                source_fingerprint=fingerprint(run["worktree"]), runtime_sha256=runner_fingerprint(),
                environment_sha256=environment_sha256, fixture_id=fixture_id, role=role,
                build_ids={"frontend_build_id": frontend_build_id,
                           "backend_build_id": backend_build_id,
                           "fixture_build_id": fixture_build_id},
                verified_evidence=verifications,
            )
            outcome.update({"id": identifier("walkthrough-finish"), "run_id": run_id,
                            "walkthrough_id": walkthrough_id})
            self.store.put(db, "walkthrough_finish", outcome)
            self.store.event(db, run_id, "walkthrough_finished", reason, {
                "walkthrough_id": walkthrough_id, "scenario_id": outcome["scenario_id"],
                "status": outcome["status"], "blockers": outcome["blockers"],
            })
        return outcome

    def _revalidate_browser_evidence(self, run_id, walkthrough_id, profile, start, rows):
        from .context_bundle.acceptance import WalkthroughEvidenceVerificationV1, WalkthroughObservationV1
        for row in rows:
            if row.get("source_type") != "browser":
                continue
            verifier = self.walkthrough_evidence_verifier
            need(verifier is not None and callable(getattr(verifier, "verify_observation", None)),
                 "Browser walkthrough completion needs the current host verifier.")
            observation = WalkthroughObservationV1(**{key: row[key] for key in (
                "step_id", "source_type", "actual", "correlation_id", "artifact_sha256", "observed_at",
                "frontend_build_id", "backend_build_id", "fixture_build_id")})
            saved = WalkthroughEvidenceVerificationV1.from_value(row["evidence_verification"])
            current = verifier.verify_observation(run_id=run_id, walkthrough_id=walkthrough_id,
                profile=profile, start=dict(start), observation=observation)
            need(isinstance(current, WalkthroughEvidenceVerificationV1)
                 and current.binds(observation, start) and current.to_mapping() == saved.to_mapping(),
                 "Browser walkthrough evidence is no longer verified by the host.")

    @staticmethod
    def _current_final_check(job, check_id, digest, runner):
        return (job["phase"] == "final" and job["check_id"] == check_id and job["status"] == "passed"
                and job["fingerprint"] == digest and job.get("runner_fingerprint") == runner)

    def run_review_record(self, run_id, reviewer_id, verified_requirements, findings, reason):
        text(reviewer_id, "a reviewer agent ID")
        need(isinstance(findings, list) and isinstance(verified_requirements, list), "Provide review findings and requirement IDs.")
        with self.store.transaction() as db:
            run = self._run(db, run_id, active=True)
            assignment = self._assignment(db, run, reviewer_id, "final_review", run_id)
            need(all(task["status"] == "integrated" for task in self.store.list(db, "task", run_id)), "Integrate every task before final review.")
            need(reviewer_id not in {attempt["agent_id"] for attempt in self.store.list(db, "attempt", run_id)}, "An implementation worker cannot perform final review.")
            requirement_ids = {entry["id"] for entry in run["bundle"]["requirements"]}
            need(set(verified_requirements) == requirement_ids, "Final review must address every requirement.")
            require_clean(run["worktree"])
            need(git(run["worktree"], "rev-parse", "HEAD") == run["integration_commit"], "Reconcile the integration revision before review.")
            review = {"id": identifier("final-review"), "run_id": run_id, "reviewer_id": reviewer_id,
                      "verified_requirements": verified_requirements, "findings": findings,
                      "commit": run["integration_commit"], "fingerprint": fingerprint(run["worktree"]),
                      "model_assignment_id": assignment["id"] if assignment else None,
                      "requested_model": assignment["requested_model"] if assignment else None,
                      "reported_model": assignment["reported_model"] if assignment else None,
                      "model_source": assignment["model_source"] if assignment else None,
                      "model_reference": assignment["model_reference"] if assignment else None}
            self.store.put(db, "final_review", review)
            self.store.event(db, run_id, "final_review_recorded", reason, review)
            return review
