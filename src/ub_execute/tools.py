"""The public MCP and CLI operation catalog."""

import inspect
import json
import time
from functools import lru_cache

from .runtime import Runtime
from .store import WorkflowError

DESCRIPTIONS = {
    "agent_requirements": "Read the required model, role, target revision, and native spawn settings before agent creation.",
    "agent_register": "Record a native agent ID, requested model, role, current target, and optional reported model source.",
    "task_escalate": "Escalate one pending implementation task from Luna to Terra after prior attempts stop and remain preserved.",
    "workspace_attach": "Attach a prepared parent workspace and check its dependencies and local database.",
    "workspace_context": "Read parent identity, environment generations, and leases without credentials.",
    "workspace_refresh": "Refresh a clean reconciled child against its current parent environment.",
    "schema_change_request": "Request independent review and parent application of a committed schema-only proposal.",
    "schema_review": "Record an independent review of a schema proposal. The coordinator CLI applies the proposal.",
    "cleanup_plan": "Inspect completed owned worktrees and return a removal plan with blocked conditions.",
    "cleanup_authorize": "Authorize cleanup for one exact reviewed plan digest.",
    "cleanup_apply": "Start authorized cleanup. Archive and restore-check each eligible worktree before removal.",
    "cleanup_status": "Inspect cleanup progress and reconcile released child resources.",
    "cleanup_restore": "Restore checked Git history and files into a new destination.",
    "writer_release": "Attest that native writers, reviewers, and owned services released an exact resource revision.",
    "artifact_register": "Register exact generated file hashes after an owned producing operation.",
    "service_register": "Register a running child service and retain its shared environment leases.",
    "service_release": "Release a stopped child service after its process ends.",
    "action_record": "Record an agent action and its reason. This audit entry does not change acceptance state.",
    "plan_validate": "Check an execution bundle for missing requirements, invalid paths, and dependency cycles.",
    "run_create": "Snapshot a ready bundle. Create an integration worktree or use the attached prepared parent.",
    "run_status": "Read task progress, job status, and requirement references for one run.",
    "run_events": "Read ordered actions after a sequence number. Results include recorded reasons.",
    "run_control": "Pause, resume, or cancel a run. Pausing cancels active checks and preserves worktrees.",
    "task_claim": "Claim a ready task for one native agent and create its isolated worktree.",
    "task_context": "Read the task packet, spec snapshot, check definitions, and instruction paths.",
    "check_start": "Start a detached configured check. Return a job ID for later status requests.",
    "job_status": "Read a check result and bounded log tails. Detect an interrupted check worker.",
    "job_cancel": "Cancel a detached check. Preserve its logs and source worktree.",
    "red_confirm": "Record the worker's explanation of an observed failing assertion. A reviewer must assess this explanation.",
    "task_submit": "Submit a clean committed candidate with current checks and a valid TDD cycle or recorded exception.",
    "review_record": "Record a fresh-context review against the submitted candidate. Agent IDs are audit labels, not authentication.",
    "task_accept": "Accept a submitted candidate only when its checks and latest independent review remain current.",
    "task_integrate": "Apply accepted commits to the run's integration branch. Preserve conflicts for inspection.",
    "task_abandon": "Retire an unfinished attempt and preserve its worktree. Allow a new isolated attempt.",
    "run_recover": "Inspect unfinished attempts, check workers, and integration state without discarding work.",
    "run_complete": "Complete a run only after every task integrates and all final checks pass on the combined revision.",
    "integration_reconcile": "Reconcile a recorded integration intent after a completed or aborted cherry-pick. Preserve unresolved conflicts.",
    "run_review_record": "Record a fresh final review of all requirements against the combined integration revision.",
    "tool_timing_report": "Report start times, finish times, and duration summaries for UB tool calls. No arguments are retained.",
    "performance_report": "Read opt-in performance detail, historical gaps, and reconstructed task timing.",
    "bundle_advice": "Check a bundle and return advisory findings without certifying test completeness.",
    "task_readiness": "Read independent submission blockers for one current task attempt.",
    "workflow_activity": "Record an explicit workflow phase start or finish without retaining the reason.",
    "workflow_report": "Read phase timing, estimated action gaps, and advisory repeated-input findings.",
    "workflow_status": "Read current evidence, blockers, and the next guarded action for one task.",
    "coordination_batch": "Execute ordered allowed coordination calls. Stop on failure and preserve completed operations.",
    "task_scope_amend": "Add authorized exact file paths to an unfinished task. Preserve its candidate and require current checks and fresh review.",
    "task_attempt_extend": "Add a bounded task retry allowance after an authorized failed-premise diagnosis. Preserve prior attempts and validation gates.",
    "task_qualification_configure": "Configure audited per-case qualification commands on unchanged source. Retain existing checks and require fresh evidence and independent review.",
    "task_dispatch_ready": "Read dispatch blockers, remaining attempts, dependencies, concurrency, and required model before native agent creation.",
    "run_walkthrough_start": "Start a pinned app walkthrough for one required scenario.",
    "run_walkthrough_record": "Record one actual step observation with its source, artifact, and served build IDs.",
    "run_walkthrough_finish": "Finish a walkthrough and derive its criterion status from current observations.",
    "context_bundle_capabilities": "Report which context bundle components are integrated and which remain unavailable.",
    "context_bundle_validate": "Inspect a draft context bundle for structural and obligation findings. Draft source authority remains unverified.",
    "context_planning_state": "Read an exact planning state with a current host-signed receipt.",
    "context_retrieve": "Search an authorized, versioned context index through the configured retrieval adapter.",
    "context_planning_revision": "Commit a plan revision with an exact host-signed receipt.",
    "context_planning_checkpoint": "Start a planning review checkpoint with an exact host-signed receipt.",
    "context_planning_report": "Record an independent planning review with an exact host-signed receipt.",
    "context_planning_freeze": "Freeze a reviewed plan with an exact host approval and lease.",
    "context_planning_conflict": "Record a review conflict with an exact host-signed receipt.",
    "context_planning_disposition": "Record a finding disposition with an exact host-signed receipt.",
    "context_planning_reopening": "Reopen a resolved finding with an exact host-signed receipt.",
    "context_planning_recover": "Reconcile one exact held planning operation.",
    "context_index_build": "Build an index from host-authorized source records.",
    "context_task_page": "Read one exact frozen task page with a current host-signed receipt.",
    "context_task_delivery": "Record one host-witnessed task page delivery.",
    "context_task_readiness": "Check authenticated delivery of every required task page.",
    "run_walkthrough_capture_browser": "Capture one approved browser step through the trusted host.",
    "context_retrieve_user_managed": "Search authorized sources with an unsandboxed, unqualified server. Results are not acceptance evidence.",
    "context_index_build_user_managed": "Build an isolated unqualified advisory index from authorized sources.",
    "context_retrieve_partitions_user_managed": "Search configured partitions with an unqualified local server. Results are not acceptance evidence.",
    "context_task_page_with_advisory": "Read a signed task page with separate unqualified advisory context. Advisory context is not acceptance evidence.",
    "context_authoring_inspect": "Project a supported authoring draft into unapproved planning records. Report missing fields.",
    "context_authoring_compile": "Compile explicit draft records and links. Return exact identities and unresolved readiness blockers.",
    "context_source_read": "Read a bounded UTF-8 source artifact from an exact frozen plan with current host authorization.",
    "context_task_source_delivery": "Record host-witnessed delivery of one required task source.",
    "context_task_delivery_readiness": "Check task-page and required-source delivery only. This does not establish run or dispatch readiness.",
    "context_frozen_bundle_identity": "Read an authorized derived identity for one exact frozen planning bundle.",
    "context_frozen_bundle_publish": "Publish an exact frozen envelope with host authority.",
    "context_frozen_bundle_get": "Read a published envelope with current host authority.",
    "context_authoring_compile_with_baseline": "Compile a draft with an exact proposed repository baseline.",
    "context_run_create": "Initialize a context run under an exclusive host start lease.",
    "context_observe_page": "Deliver an authorized task page to its host-bound recipient.",
    "context_observe_source": "Deliver an authorized required source to its host-bound recipient.",
    "context_task_claim": "Claim one frozen-plan task in a context run with current signed host authority.",
    "context_task_state": "Read one context task lifecycle state with current signed host authority.",
    "context_task_submit": "Submit a context task candidate with current host-verified checks and TDD evidence.",
    "context_task_accept": "Accept a context task with current checks and five independent reviewer attestations.",
    "workflow_v2_proof_run": "Run one declared named Python unittest proof phase and return candidate-bound evidence.",
    "workflow_v2_proof_check": "Check requirement-linked red and green proof evidence against the current candidate.",
    "workflow_v2_progress_check": "Check repeated failure history and the fixed candidate-cycle limit.",
    "workflow_v2_standards_check": "Check the current task-specific language profile using current runner evidence.",
    "workflow_v2_context": "Return the compiled workflow, deterministic task packet, and current workflow status.",
    "workflow_v2_code_index": "Build a bounded local code index from tracked source paths.",
    "workflow_v2_search_code": "Search exact symbols, lexical chunks, and optional unqualified local Gemma results.",
    "workflow_v2_get_code_chunk": "Read one exact code chunk from an active or named historical generation.",
    "workflow_v2_prepare": "Prepare default embedding context and required safeguards for a new or existing workflow.",
    "workflow_v2_adopt": "Adopt prepared defaults in the existing journal without resetting workflow history or budgets.",
    "workflow_v2_native_proof_run": "Run one declared native test proof with source coverage and isolated fault calibration.",
    "workflow_v2_package_compile": "Compile canonical package, approval, task graph, and execution blockers without dispatch.",
    "workflow_v2_parent_status": "Read durable parent task states, counters, blockers, and the next acceptance gate.",
    "workflow_v2_parent_action": "Apply one bounded parent operation. Preserve task identities, original journals, and budgets.",
    "workflow_v2_frozen_status": "Verify original child gates against a fixed Git source snapshot and captured evidence.",
    "workflow_v2_read_source_span": "Read one exact source span whose receipt is bound to the current whole-file digest.",
    "workflow_v2_native_proof_bound": "Run one native proof with explicit tracked support files. Bind those files across all proof phases.",
    "workflow_v2_recovery_authorize": "Record a diagnosed second recovery within the existing hard limits. Preserve the original owner and journal.",
    "workflow_v2_run_check_streams": "Run one declared check with separate bounded stdout and stderr evidence.",
    "task_cleanup_enable": "Authorize automatic integrated task cleanup and retain the aggregate worktree.",
    "task_cleanup_status": "Read retained aggregate and task cleanup progress without removing worktrees.",
    "task_cleanup_sweep": "Retry authorized task cleanup without changing task acceptance.",
}
READ_ONLY = {"agent_requirements", "plan_validate", "run_status", "run_events", "task_context", "workspace_context", "tool_timing_report", "performance_report", "bundle_advice", "task_readiness", "workflow_report", "workflow_status", "task_dispatch_ready", "context_bundle_capabilities", "context_bundle_validate", "context_authoring_inspect", "context_authoring_compile", "context_source_read", "context_task_delivery_readiness", "context_frozen_bundle_identity", "context_frozen_bundle_get", "context_planning_state", "context_retrieve", "context_retrieve_user_managed", "context_retrieve_partitions_user_managed", "context_task_page_with_advisory", "context_task_page", "context_task_readiness"}
READ_ONLY.add("context_authoring_compile_with_baseline")
READ_ONLY.add("task_cleanup_status")
READ_ONLY.add("context_task_state")
READ_ONLY.update({"workflow_v2_proof_check", "workflow_v2_progress_check", "workflow_v2_standards_check", "workflow_v2_context"})
READ_ONLY.update({"workflow_v2_search_code", "workflow_v2_get_code_chunk"})
READ_ONLY.update({"workflow_v2_package_compile", "workflow_v2_parent_status", "workflow_v2_frozen_status"})
READ_ONLY.add("workflow_v2_read_source_span")
INTEGER = {"after", "limit", "tail_bytes", "additional_attempts", "expected_limit"}
OBJECT = {"bundle", "baseline_ref", "details", "config", "proposal", "service", "observation", "request"}
ARRAY = {"findings", "verified_requirements", "paths", "operations", "expected_scope", "expected_attempts"}


def catalog():
    return [json.loads(definition) for definition in _catalog_json()]


@lru_cache(maxsize=1)
def _catalog_json():
    return tuple(json.dumps(_build_definition(name)) for name in DESCRIPTIONS)


def _parameter_schema(key, parameter):
    kinds = {"integer": INTEGER, "object": OBJECT, "array": ARRAY}
    kind = next((label for label, keys in kinds.items() if key in keys), "string")
    schema = {"type": [kind, "null"] if parameter.default is None else kind}
    if kind == "array":
        schema["items"] = {"type": "string" if key in {"verified_requirements", "paths", "expected_scope", "expected_attempts"} else "object"}
    return schema


def _definition(name):
    return json.loads(_definition_json(name))


@lru_cache(maxsize=None)
def _definition_json(name):
    return json.dumps(_build_definition(name))


def _build_definition(name):
    if name in WORKFLOW_V2_SCHEMAS:
        optional = WORKFLOW_V2_OPTIONAL.get(name, set())
        return {"name": name, "description": DESCRIPTIONS[name],
                "inputSchema": {"type": "object", "properties": WORKFLOW_V2_SCHEMAS[name],
                                "required": [key for key in WORKFLOW_V2_SCHEMAS[name] if key not in optional], "additionalProperties": False},
                "annotations": {"readOnlyHint": name in READ_ONLY,
                                "destructiveHint": name in {"workflow_v2_proof_run", "workflow_v2_native_proof_run", "workflow_v2_native_proof_bound"},
                                "openWorldHint": False}}
    parameters = {key: value for key, value in inspect.signature(getattr(Runtime, name)).parameters.items() if key != "self"}
    properties = {key: _parameter_schema(key, value) for key, value in parameters.items()}
    if name == "context_planning_state":
        fields = {"stream": {"type": "string"}, "state_sha256": {"type": "string"},
                  "target": {"type": "object"}, "operation_id": {"type": "string"},
                  "receipt": {"type": "object"}}
        properties["request"] = {"type": "object", "properties": fields,
                                 "required": list(fields), "additionalProperties": False}
    if name == "context_source_read":
        fields = {key: {"type": "string"} for key in ("stream", "source_id", "revision_sha256", "operation_id")}
        fields.update({"target": {"type": "object"}, "receipt": {"type": "object"}})
        properties["request"] = {"type": "object", "properties": fields,
                                 "required": list(fields), "additionalProperties": False}
    if name == "context_frozen_bundle_identity":
        fields = {key: {"type": "string"} for key in ("stream", "revision_sha256", "operation_id")}
        fields.update({"target": {"type": "object"}, "receipt": {"type": "object"}})
        properties["request"] = {"type": "object", "properties": fields,
                                 "required": list(fields), "additionalProperties": False}
    if name in {"context_frozen_bundle_publish", "context_frozen_bundle_get"}:
        fields = {"identity_read": {"type": "object"}, "target": {"type": "object"},
                  "operation_id": {"type": "string"}, "receipt": {"type": "object"}}
        properties["request"] = {"type": "object", "properties": fields,
                                 "required": list(fields), "additionalProperties": False}
    if name == "context_run_create":
        fields = {key: {"type": "string"} for key in ("run_id", "project_id", "operation_id")}
        fields.update({key: {"type": "object"} for key in ("envelope_read", "target", "receipt")})
        properties["request"] = {"type": "object", "properties": fields,
                                 "required": list(fields), "additionalProperties": False}
    if name in {"context_task_claim", "context_task_state", "context_task_submit", "context_task_accept"}:
        properties["request"] = {"type": "object"}
    if name == "context_observe_page":
        page_fields = {key: {"type": "string"} for key in
                       ("stream", "task_id", "revision_sha256", "packet_sha256", "operation_id")}
        page_fields.update({"page_index": {"type": "integer", "minimum": 0},
                            "page_bytes": {"type": "integer", "minimum": 1024, "maximum": 65536},
                            "target": {"type": "object"}, "receipt": {"type": "object"}})
        page = {"type": "object", "properties": page_fields, "required": list(page_fields),
                "additionalProperties": False}
        properties["request"] = {"type": "object", "properties": {"run_id": {"type": "string"},
                                  "page": page}, "required": ["run_id", "page"],
                                 "additionalProperties": False}
    if name == "context_observe_source":
        source_fields = {key: {"type": "string"} for key in ("stream", "source_id", "revision_sha256", "operation_id")}
        source_fields.update({"target": {"type": "object"}, "receipt": {"type": "object"}})
        source = {"type": "object", "properties": source_fields, "required": list(source_fields),
                  "additionalProperties": False}
        fields = {key: {"type": "string"} for key in ("run_id", "task_id", "packet_sha256")}
        fields.update({"page_bytes": {"type": "integer", "minimum": 1024, "maximum": 65536},
                       "source": source})
        properties["request"] = {"type": "object", "properties": fields,
                                 "required": list(fields), "additionalProperties": False}
    if name in {"context_task_source_delivery", "context_task_delivery_readiness"}:
        fields = {key: {"type": "string"} for key in (
            "run_id", "stream", "task_id", "revision_sha256", "packet_sha256", "operation_id")}
        fields.update({"page_bytes": {"type": "integer", "minimum": 1024, "maximum": 65536},
                       "target": {"type": "object"}, "receipt": {"type": "object"}})
        if name == "context_task_source_delivery":
            fields.update({"source_id": {"type": "string"}, "witness": {"type": "object"}})
            properties["request"] = {"type": "object", "properties": fields,
                                     "required": list(fields), "additionalProperties": False}
        else:
            part = {"type": "object", "properties": fields, "required": list(fields), "additionalProperties": False}
            properties["request"] = {"type": "object", "properties": {"page": part, "source": part},
                                     "required": ["page", "source"], "additionalProperties": False}
    if name in {"context_task_page", "context_task_delivery", "context_task_readiness"}:
        fields = {key: {"type": "string"} for key in (
            "stream", "task_id", "revision_sha256", "packet_sha256", "operation_id")}
        fields.update({"page_bytes": {"type": "integer", "minimum": 1024, "maximum": 65536},
                       "target": {"type": "object"}, "receipt": {"type": "object"}})
        if name != "context_task_page":
            fields["run_id"] = {"type": "string"}
        if name != "context_task_readiness":
            fields["page_index"] = {"type": "integer", "minimum": 0}
        if name == "context_task_delivery":
            fields["witness"] = {"type": "object"}
        properties["request"] = {"type": "object", "properties": fields,
                                 "required": list(fields), "additionalProperties": False}
    if name in {"context_planning_revision", "context_planning_checkpoint", "context_planning_report", "context_planning_freeze", "context_planning_conflict", "context_planning_disposition", "context_planning_reopening"}:
        field = {"context_planning_revision": "snapshot", "context_planning_checkpoint": "checkpoint",
                 "context_planning_report": "report", "context_planning_freeze": "source_inventory",
                 "context_planning_conflict": "conflict", "context_planning_disposition": "disposition",
                 "context_planning_reopening": "reopening"}[name]
        fields = {"target": {"type": "object"}, "operation_id": {"type": "string"}}
        if name == "context_planning_freeze":
            fields.update({field: {"type": "array", "items": {"type": "object"}},
                           "validator_version": {"type": "string"}})
        else:
            fields.update({field: {"type": "object"}, "receipt": {"type": "object"}})
        properties["request"] = {"type": "object", "properties": fields,
                                 "required": list(fields), "additionalProperties": False}
    if name == "context_planning_recover":
        fields = {"target": {"type": "object"}, "operation_id": {"type": "string"},
                  "receipt": {"type": "object"}, "event_type": {"type": "string"},
                  "payload": {"type": "object"}}
        properties["request"] = {"type": "object", "properties": fields,
                                 "required": list(fields), "additionalProperties": False}
    required = [key for key, value in parameters.items() if value.default is inspect.Parameter.empty]
    return {"name": name, "description": DESCRIPTIONS[name],
            "inputSchema": {"type": "object", "properties": properties, "required": required, "additionalProperties": False},
            "annotations": {"readOnlyHint": name in READ_ONLY, "destructiveHint": name in {"task_cleanup_enable", "task_cleanup_sweep", "run_control", "task_integrate", "job_cancel", "task_abandon", "task_escalate", "cleanup_apply", "cleanup_authorize", "task_scope_amend", "task_attempt_extend", "task_qualification_configure", "context_task_claim", "context_task_submit", "context_task_accept"},
                            "openWorldHint": name in {"run_create", "check_start", "workspace_attach", "cleanup_apply", "cleanup_restore", "coordination_batch"}}}


def call(runtime, name, arguments):
    safe_name = name if isinstance(name, str) else "<invalid-name>"
    run_id = arguments.get("run_id") if isinstance(arguments, dict) else None
    try:
        span_id = runtime.store.start_tool_span(safe_name, run_id)
    except Exception:
        span_id = None
    started_clock = time.perf_counter()
    outcome, error_type, result = "failed", None, None
    try:
        result = _dispatch_call(runtime, name, arguments, run_id, span_id)
        outcome = "succeeded"
        return result
    except BaseException as exc:
        error_type = type(exc).__name__
        raise
    finally:
        if span_id is not None:
            result_run_id = result.get("run_id") if isinstance(result, dict) else None
            try:
                runtime.store.finish_tool_span(
                    span_id, run_id or result_run_id, started_clock, outcome, error_type
                )
            except Exception:
                pass


def _dispatch_call(runtime, name, arguments, run_id, span_id):
    recorder = getattr(runtime, "recorder", None)
    validation_span = recorder.span("validation", run_id, operation="tool_arguments", phase="validation", tool=name) if recorder else _empty_span()
    with validation_span:
        definition = _validate_tool_arguments(name, arguments)
        for key, value in arguments.items():
            _validate_value(key, value, definition["properties"][key]["type"])
    operation_span = recorder.span("operation", run_id, operation=name,
                                   correlation_id=span_id if isinstance(span_id, str) else None,
                                   tool=name) if recorder else _empty_span()
    with operation_span:
        if name in EFFICIENCY_SCHEMAS:
            from .workflow_v2.efficiency import dispatch
            return dispatch(name, arguments)
        if name in WORKFLOW_V2_SCHEMAS:
            return _dispatch_workflow_v2(name, arguments)
        return getattr(runtime, name)(**arguments)


WORKFLOW_V2_SCHEMAS = {
    "workflow_v2_proof_run": {"workflow": {"type": "object"}, "contract_id": {"type": "string"},
                              "phase": {"type": "string"}, "repository_root": {"type": "string"}},
    "workflow_v2_proof_check": {"workflow": {"type": "object"}, "evidence": {"type": "array"},
                                "repository_root": {"type": "string"}},
    "workflow_v2_progress_check": {"workflow": {"type": "object"}, "events": {"type": "array"},
                                   "candidate_cycles": {"type": "integer"}, "repository_root": {"type": "string"}},
    "workflow_v2_standards_check": {"workflow": {"type": "object"}, "task_id": {"type": "string"},
                                    "repository_root": {"type": "string"}, "check_evidence": {"type": "array"},
                                    "candidate_cycle": {"type": "integer"}},
    "workflow_v2_context": {"workflow_input": {"type": "object"}, "repository_root": {"type": "string"},
                            "task_id": {"type": "string"}, "state_path": {"type": "string"}},
    "workflow_v2_code_index": {"repository_root": {"type": "string"}, "state_dir": {"type": "string"},
                               "parser_cache_dir": {"type": ["string", "null"]},
                               "profile_path": {"type": ["string", "null"]},
                               "paths": {"type": ["array", "null"], "items": {"type": "string"}},
                               "limits": {"type": ["object", "null"], "additionalProperties": False,
                                          "properties": {"max_files": {"type": "integer"},
                                                         "max_file_bytes": {"type": "integer"},
                                                         "max_total_bytes": {"type": "integer"},
                                                         "max_chunks": {"type": "integer"},
                                                         "max_chunk_bytes": {"type": "integer"},
                                                         "timeout_seconds": {"type": "integer"}}}},
    "workflow_v2_search_code": {"repository_root": {"type": "string"}, "state_dir": {"type": "string"},
                                "query": {"type": "string"}, "generation_sha256": {"type": ["string", "null"]},
                                "profile_path": {"type": ["string", "null"]},
                                "max_candidates": {"type": ["integer", "null"]},
                                "max_result_chars": {"type": ["integer", "null"]}},
    "workflow_v2_get_code_chunk": {"repository_root": {"type": "string"}, "state_dir": {"type": "string"},
                                   "generation_sha256": {"type": ["string", "null"]}, "chunk_id": {"type": "string"},
                                   "historical": {"type": "boolean"}},
    "workflow_v2_prepare": {"workflow_input": {"type": "object"}, "repository_root": {"type": "string"},
                             "task_id": {"type": "string"}, "state_path": {"type": "string"},
                             "safeguards_profile": {"type": ["object", "null"]},
                             "profile_path": {"type": ["string", "null"]},
                             "parser_cache_dir": {"type": ["string", "null"]},
                             "paths": {"type": ["array", "null"], "items": {"type": "string"}}},
    "workflow_v2_adopt": {"workflow_input": {"type": "object"}, "repository_root": {"type": "string"},
                           "task_id": {"type": "string"}, "state_path": {"type": "string"},
                           "proposal_ref": {"type": "object", "properties": {"path": {"type": "string"}, "sha256": {"type": "string"}},
                                            "required": ["path", "sha256"], "additionalProperties": False},
                           "expected_head": {"type": ["string", "null"]},
                           "idempotency_key": {"type": "string"}, "owner_agent_id": {"type": "string"}},
    "workflow_v2_native_proof_run": {"workflow": {"type": "object"}, "contract_id": {"type": "string"},
                                      "phase": {"type": "string"}, "repository_root": {"type": "string"}},
    "workflow_v2_package_compile": {"package_dir":{"type":"string"},"repository_root":{"type":"string"},"options":{"type":"object"}},
    "workflow_v2_parent_status": {"state_dir":{"type":"string"}},
    "workflow_v2_parent_action": {"state_dir":{"type":"string"},"operation":{"type":"string"},"request":{"type":"object"}},
    "workflow_v2_frozen_status": {"workflow":{"type":"object"}},
    "workflow_v2_read_source_span": {"root":{"type":"string"},"path":{"type":"string"},
                                     "start_line":{"type":"integer"},"end_line":{"type":"integer"},
                                     "expected_source_sha256":{"type":"string"}},
    "workflow_v2_native_proof_bound": {"workflow":{"type":"object"},"contract_id":{"type":"string"},
                                      "phase":{"type":"string"},"repository_root":{"type":"string"},
                                      "support_inputs":{"type":"array","items":{"type":"string"}}},
    "workflow_v2_recovery_authorize": {
        "workflow":{"type":"object"},"state_path":{"type":"string"},"expected_head":{"type":"string"},
        "idempotency_key":{"type":"string"},"owner_agent_id":{"type":"string"},"orchestrator_id":{"type":"string"},
        "policy_ref":{"type":"object"},"diagnosis_refs":{"type":"array","items":{"type":"object"}},
        "finding_ids":{"type":"array","items":{"type":"string"}}},
    "workflow_v2_run_check_streams": {"workflow":{"type":"object"},"check_id":{"type":"string"},
                                      "repository_root":{"type":"string"},"log_dir":{"type":["string","null"]}},
    "workflow_v2_native_amendment_prepare": {"workflow_input":{"type":"object"},"repository_root":{"type":"string"},
                                                "state_path":{"type":"string"},
                                                "request":{"type":"object","properties":{
                                                    "reason":{"type":"string"},
                                                    "approval":{"type":"object","properties":{
                                                        "approved":{"type":"boolean"},"approver_id":{"type":"string"},
                                                        "statement":{"type":"string"}},
                                                        "required":["approved","approver_id","statement"],"additionalProperties":False},
                                                    "amended_profile":{"type":"object"},
                                                    "review_ref":{"type":"object","properties":{"path":{"type":"string"},"sha256":{"type":"string"}},
                                                                  "required":["path","sha256"],"additionalProperties":False},
                                                    "support_inputs":{"type":"array","minItems":1,"maxItems":128,
                                                                      "items":{"type":"object","properties":{"path":{"type":"string"},"sha256":{"type":"string"}},
                                                                               "required":["path","sha256"],"additionalProperties":False}},
                                                    "config_path":{"type":"string"}},
                                                    "required":["reason","approval","amended_profile","review_ref","support_inputs","config_path"],
                                                    "additionalProperties":False}},
    "workflow_v2_native_amendment_adopt": {"workflow_input":{"type":"object"},"repository_root":{"type":"string"},
                                             "state_path":{"type":"string"},
                                             "proposal_ref":{"type":"object","properties":{"path":{"type":"string"},"sha256":{"type":"string"}},
                                                             "required":["path","sha256"],"additionalProperties":False},
                                             "expected_head":{"type":["string","null"]},
                                             "idempotency_key":{"type":"string"},"owner_agent_id":{"type":"string"}},
}
WORKFLOW_V2_OPTIONAL = {
    "workflow_v2_run_check_streams": {"log_dir"},
    "workflow_v2_package_compile": {"options"},
    "workflow_v2_standards_check": {"candidate_cycle"},
    "workflow_v2_code_index": {"parser_cache_dir", "profile_path", "paths", "limits"},
    "workflow_v2_search_code": {"generation_sha256", "profile_path", "max_candidates", "max_result_chars"},
    "workflow_v2_get_code_chunk": {"generation_sha256", "historical"},
    "workflow_v2_prepare": {"safeguards_profile", "profile_path", "parser_cache_dir", "paths"},
}


def _dispatch_workflow_v2(name, arguments):
    from .workflow_v2 import (build_task_packet, candidate_fingerprint, check_standards, compile_workflow,
                              evaluate_progress, run_python_proof, validate_proof_evidence, workflow_status)
    if name == "workflow_v2_package_compile":
        from .workflow_v2.parent_api import package_compile
        return package_compile(**arguments)
    if name == "workflow_v2_parent_status":
        from .workflow_v2.parent_api import parent_status
        return parent_status(**arguments)
    if name == "workflow_v2_parent_action":
        from .workflow_v2.parent_api import parent_action
        return parent_action(**arguments)
    if name == "workflow_v2_frozen_status":
        from .workflow_v2.frozen_workflow import frozen_status
        return frozen_status(arguments['workflow'])
    if name == "workflow_v2_read_source_span":
        from .workflow_v2.context_coverage import read_source_span
        return read_source_span(arguments["root"], arguments["path"], arguments["start_line"],
                                arguments["end_line"], arguments["expected_source_sha256"])
    if name == "workflow_v2_prepare":
        from .workflow_v2.defaults import prepare_workflow
        return prepare_workflow(**arguments)
    if name == "workflow_v2_adopt":
        from .workflow_v2.defaults import adopt_workflow
        return adopt_workflow(**arguments)
    if name == "workflow_v2_native_proof_run":
        from .workflow_v2.native_proofs import run_native_proof
        return run_native_proof(arguments["workflow"], arguments["contract_id"], arguments["phase"], arguments["repository_root"])
    if name == "workflow_v2_native_proof_bound":
        from .workflow_v2.native_proofs import run_native_proof_bound
        return run_native_proof_bound(**arguments)
    if name == "workflow_v2_recovery_authorize":
        from .workflow_v2.recovery import authorize_recovery
        return authorize_recovery(**arguments)
    if name == "workflow_v2_run_check_streams":
        from .workflow_v2 import run_check_streams
        return run_check_streams(arguments["workflow"], arguments["check_id"],
                                 arguments["repository_root"], arguments.get("log_dir"))
    if name == "workflow_v2_native_amendment_prepare":
        from .workflow_v2.native_amendments import prepare_native_amendment
        return prepare_native_amendment(arguments["workflow_input"], arguments["repository_root"],
                                        arguments["state_path"], arguments["request"])
    if name == "workflow_v2_native_amendment_adopt":
        from .workflow_v2.native_amendments import adopt_native_amendment
        return adopt_native_amendment(arguments["workflow_input"], arguments["repository_root"],
                                     arguments["state_path"], arguments["proposal_ref"],
                                     arguments["expected_head"], arguments["idempotency_key"],
                                     arguments["owner_agent_id"])
    if name == "workflow_v2_proof_run":
        return run_python_proof(arguments["workflow"], arguments["contract_id"], arguments["phase"], arguments["repository_root"])
    if name == "workflow_v2_proof_check":
        return validate_proof_evidence(arguments["workflow"], arguments["evidence"], arguments["repository_root"])
    if name == "workflow_v2_progress_check":
        return evaluate_progress(arguments["workflow"], arguments["events"], arguments["candidate_cycles"], arguments["repository_root"])
    if name == "workflow_v2_standards_check":
        return check_standards(arguments["workflow"], arguments["task_id"], arguments["repository_root"],
                               arguments["check_evidence"], arguments.get("candidate_cycle", 1))
    if name == "workflow_v2_code_index":
        from .workflow_v2.code_context import code_index
        return code_index(arguments["repository_root"], arguments["state_dir"],
            arguments.get("profile_path"), arguments.get("parser_cache_dir"),
            paths=arguments.get("paths"), limits=arguments.get("limits"))
    if name == "workflow_v2_search_code":
        from .workflow_v2.code_context import search_code
        return search_code(arguments["repository_root"], arguments["state_dir"], arguments["query"],
            generation_sha256=arguments.get("generation_sha256"), profile_path=arguments.get("profile_path"),
            max_candidates=arguments.get("max_candidates"), max_result_chars=arguments.get("max_result_chars"))
    if name == "workflow_v2_get_code_chunk":
        from .workflow_v2.code_context import get_code_chunk
        return get_code_chunk(arguments["repository_root"], arguments["state_dir"],
            arguments.get("generation_sha256"), arguments["chunk_id"], historical=arguments.get("historical", False))
    compiled = compile_workflow(arguments["workflow_input"], arguments["repository_root"])
    status = workflow_status(compiled, arguments["state_path"])
    effective = compiled
    if "retrieval_pass" in status["required_gates"]:
        from pathlib import Path
        from .workflow_v2.defaults import effective_state_workflow
        from .workflow_v2.state import _read
        effective = effective_state_workflow(compiled, _read(Path(arguments["state_path"]), compiled["workflow_hash"]))
    candidate = candidate_fingerprint(effective, arguments["repository_root"])
    packet = build_task_packet(effective, arguments["task_id"], candidate)
    result = {"compiled_workflow": compiled, "task_packet": packet, "status": status}
    if effective is not compiled:
        result["effective_compiled_workflow"] = effective
    return result


def _validate_tool_arguments(name, arguments):
    if name not in DESCRIPTIONS:
        raise WorkflowError("Unknown execution tool.")
    if not isinstance(arguments, dict):
        raise WorkflowError("Tool arguments must be an object.")
    definition = _definition(name)["inputSchema"]
    if set(arguments) - set(definition["properties"]) or set(definition["required"]) - set(arguments):
        raise WorkflowError("Tool arguments contain missing or unknown fields.")
    return definition


def _validate_value(key, value, kind):
    types = {"string": str, "integer": int, "object": dict, "array": list, "boolean": bool, "null": type(None)}
    allowed = kind if isinstance(kind, list) else [kind]
    valid = any(isinstance(value, types[item]) for item in allowed)
    if "integer" in allowed and isinstance(value, bool):
        valid = False
    if not valid:
        raise WorkflowError(f"Invalid argument type: {key}")


def _empty_span():
    from contextlib import nullcontext
    return nullcontext()


# Additive tools leave every preceding descriptor and dispatch route intact.
from .efficiency_tools import DESCRIPTIONS as EFFICIENCY_DESCRIPTIONS, SCHEMAS as EFFICIENCY_SCHEMAS, OPTIONAL as EFFICIENCY_OPTIONAL
DESCRIPTIONS.update(EFFICIENCY_DESCRIPTIONS)
WORKFLOW_V2_SCHEMAS.update(EFFICIENCY_SCHEMAS)
WORKFLOW_V2_OPTIONAL.update(EFFICIENCY_OPTIONAL)
READ_ONLY.add('workflow_v2_artifact_read')

# Append recovery tools after all descriptors from the preceding release.
DESCRIPTIONS.update({
    "workflow_v2_native_amendment_prepare": "Prepare a reviewed native proof amendment proposal.",
    "workflow_v2_native_amendment_adopt": "Adopt a reviewed native proof amendment with an expected journal head.",
})
