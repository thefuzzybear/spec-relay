# Workflow coordination

Version 0.5.0 adds four optional tools after the existing 42 catalog entries.
Existing bundles and tool calls retain their contracts.
Inspect the catalog before using these tools with an installed runtime.

`workflow_activity(run_id, agent_id, phase, action, reason, task_id=None, attempt_id=None, activity_id=None)` records an explicit interval.
Use phases `dispatch`, `coding`, `review`, `repair`, or `checks`.
Start with action `start`. Retain the returned ID.
Finish with action `finish` and that activity ID.
Finish requires the same run, agent, phase, and any supplied target.
Repeated finishes return the saved terminal record.
A user pause blocks starts but permits finishes.
The runtime checks task and attempt ownership.
Agent IDs remain audit labels. They do not authenticate host identity.

Activities retain server wall times, monotonic endpoints, and process clock sessions.
Only endpoints from the same session produce measured duration.
After a process restart, measured duration is unknown.
The separate wall estimate remains an estimate.
The runtime requires reasons but does not store them in activities.
Do not supply private reasoning, tool arguments, output, or exception messages.

`workflow_report(run_id, after=0, limit=100)` returns timing detail and totals by phase and source.
The maximum page size is 500. Follow `next_after` for another page.
The runtime pairs historical endpoints before applying pagination.
Explicit activities take precedence over historical windows for the same phase and attempt.
Historical windows identify their explicit replacements.
Dispatch, claim-to-submit, review, and repair windows use wall-clock estimates.
Detached job records supply measured check phases when available.
Missing endpoints remain unknown.
Intervals can overlap. Phase totals are not elapsed workflow time.
Event gaps may include work. They do not measure idle time or model generation.

`workflow_status(run_id, task_id=None)` returns a version 1 snapshot.
It selects one task in deterministic order when the caller omits the task ID.
It checks current evidence for the selected action.
Other tasks receive state summaries without worktree scans.
The response includes observed commit and fingerprints, or an explicit verification gap.
A recorded passing job does not prove that current source or environment evidence remains valid.
Changes after submission require resubmission.
Pending dependencies and missing native assignments prevent acceptance advice.
Integration, schema, environment, and cleanup blockers take precedence.
The snapshot reads actual parent leases without releasing them.
It returns only resource kinds and modes. It omits owners, paths, and credentials.
An integration lease blocks integration advice while the workspace can remain ready.
A shared dependency lease remains visible without blocking an unrelated integration.
Unavailable lease evidence prevents mutation advice until diagnosis.
Inactive runs receive no automatic mutation or resume advice.
Unknown worker liveness requires explicit reconciliation.
This API never calls `job_status` or `run_recover`.
Every mutation tool checks its own gates after the snapshot.

Status and reports include advisory repeated-input findings after two occurrences.
Review matching uses an explicit code, normalized title and file, or exact normalized detail.
The response states its deterministic match basis and occurrence revisions.
Check matching includes the task, phase, definition, source, tests, runner, and recorded environment evidence.
Missing required identity fields prevent an unchanged-input claim.
Repeated successes differ from possible failed retries.
These findings do not change policy, pause runs, or suppress checks.

`coordination_batch(run_id, operations, reason)` accepts 1 to 20 ordered operations.
Each operation has `tool` and `arguments` fields.
The runtime checks the complete envelope, argument types, allowlist, and run scope before execution.
It injects the outer run ID only when the tool accepts `run_id`.
Job-only calls require an existing job in that run.
Do not reference IDs that earlier operations will create.

The allowlist contains the three workflow tools, agent requirements and registration, and task claim and context.
It also contains check start, job status, red confirmation, submission, readiness, and review recording.
Task acceptance, task integration, run status, run events, and performance reports are also allowed.
The batch excludes native creation, recursive batches, run control, cancellation, schema coordination, cleanup, services, and completion.
The batch invokes the real public dispatcher for every operation.
Original validation, freshness, lease, model, review, and evidence gates remain authoritative.

A batch stops at its first operational failure.
The response retains completed results, the failed index, an error category, and a final snapshot.
A snapshot failure returns its category without hiding completed results.
Earlier operations remain committed. There is no rollback, retry, hidden polling, or automatic replay.
The durable audit stores tool names, outcomes, result IDs, and error categories.
It does not retain operation arguments or result payloads.

## Scope recovery in version 0.5.1

`task_scope_amend` adds authorized exact files to an unfinished task without replacing its run or attempt.
Read the [scope amendment contract](../skills/ub-execute/references/execution-contract.md#audited-task-scope-amendments) before use.
The tool is separate from `coordination_batch`. It requires an explicit authorization reference and the current scope.
Use `task_context` for the effective scope and `run_events` for amendment history.
The original bundle remains unchanged. Other tasks and their saved contracts remain unchanged.
Unordered ownership conflicts block amendment. Existing dependencies can permit serialized file ownership.
Submitted and accepted candidates return to running status. Obtain fresh checks, resubmission, and independent review.
Timing reports retain earlier evidence without treating it as current acceptance evidence.
Repeated-check detection distinguishes scope revisions, even when source files remain unchanged.

## Bounded recovery in version 0.6.0

Use `task_dispatch_ready` before native implementation dispatch. It reports the current budget and dispatch blockers without creating an agent.
The result must contain `ready: true` before dispatch. Claims still perform their authoritative checks.
Consolidated status uses this preflight for pending tasks, including tasks with abandoned attempts.
`coordination_batch` permits this read-only preflight. Retry extensions and qualification configuration require separate explicit calls.

Use `task_attempt_extend` for an authorized, diagnosed recovery after a task exhausts its budget.
Use `task_qualification_configure` for approved evidence collection on unchanged source, with every registered case and current passing checks.
Qualification plans bind the integration revision and an immutable audit record. Changes require an authorized configuration refresh before dispatch.
Timing and repeated-input reports distinguish qualification revisions. Historical evidence remains visible without satisfying current acceptance gates.
Read the [recovery contract](../skills/ub-execute/references/execution-contract.md#bounded-attempt-recovery) for arguments, limits, and qualification runner requirements.
