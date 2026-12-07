---
name: spec-relay-workflow-v2
description: Execute bounded Luna tasks with default local embeddings, required safeguards, fresh checks, and independent reviews.
---

# Delegation workflow v2

## Tool maintenance boundary

Application implementation does not authorize Spec Relay maintenance.
If a tool edit is needed, pause the affected specification and report the reason and evidence to the user.
Preserve its original owner, journal, budgets, counters, and release pin. Wait for explicit maintenance authorization.
Do not create patched copies or change configuration to bypass this boundary.
Pass this restriction to every delegated agent. Normal documented runtime state writes remain permitted.
Read [the maintenance policy](../../docs/workspace/tool-change-policy.md) before diagnosing a tool blocker.

## Execute an approved Bog Forge package

Use the parent commands only when the selected runtime exposes them.
Read [the parent protocol](../../docs/workflow-v2-parent.md) before admission.
Compile the original approved package, authority receipt, baseline, and finite policy.
Preserve the original package files and approval record.
Create one parent execution for the canonical task graph.
Keep each bounded task's original input, owner, journal, and counters.
Register its prepared child before product dispatch.
Create missing approved planned paths through `scaffold_planned` before preparation.
This operation creates audited empty files. It does not satisfy a test or acceptance gate.
Resolve partial parser spans with current source-span receipts.
Require an independent requirement-to-oracle review before registration.
Reserve every host assignment before dispatch or reviewer creation.
Treat reservations as cooperative audit records. They do not attest model use or cost.

Integrate through the parent operation with the exact expected-old ref.
The operation seals the original evidence against the combined Git candidate.
The parent accepts only current frozen evidence with every child gate satisfied.
Keep uncertain actions protected until trusted downstream reconciliation succeeds.
Do not infer worker death from an expired lease or timeout.
Require combined checks, five independent Luna reviews, Terra, and criterion-linked browser evidence before final acceptance.
The installed preceding runtime remains valid for its existing journals.
Do not install a candidate runtime or migrate an active journal merely to remove a blocker.

Use this skill only for the opt-in local workflow v2. Do not start a legacy UB run.

Use the default preparation and adoption steps for every new task.
Read the [safeguards skill](../workflow-v2-safeguards/SKILL.md).
Send the prepared proof contracts, standards rules, and code context to the owner before implementation.
Check native setup files and local imports before the first proof run.
Finish the required test matrix and safe test typing before the first candidate.
Use `native-proof-bound` for omitted read-only support files in a frozen contract.
Bind the same tracked support files across all four proof phases.
Preserve the original input, owner, journal, counters, and proof assertions.
Require affected checks before review. Require every declared check before Terra.

## Prepare defaults before implementation

Use `workflow_v2_prepare` or CLI `prepare` before dispatch.
Default adoption requires one bounded task in the workflow input.
Legacy multi-task inputs remain compatible, but cannot adopt this profile.
Retain that blocker instead of resetting or splitting an active run.
Preparation requires local embedding context and a valid safeguards profile.
The runtime can supply the existing model profile and parser cache through its configured defaults.
An explicit profile argument overrides that configuration.
The curator supplies requirement-linked tests, independent expected observations, and exact runner bindings.
Supply task-specific standards for each supported scoped language.
Resolve missing language profiles before dispatch.
The tool does not invent those contracts or treat a missing profile as permission to continue.
Trace every oracle observation to explicit approved requirement text.
Do not infer the intended behavior from the candidate or test alone.

Read `blocking_needs` and the returned status.
Resolve missing contracts, parser dependencies, or the local model service before dispatch.
Never mark lexical fallback as successful embedding preparation.
Never install a runner or start the model service to hide a prerequisite failure.

Adopt the returned proposal with `workflow_v2_adopt` or CLI `adopt`.
Use the current journal head and the actual owner identity.
An exact retry returns the original append acknowledgment.
Read current status before dispatch.
That acknowledgment cannot certify current readiness or waive a gate.
Use the returned effective compiled workflow for checks, proofs, standards, and worker packets.
Use the original compiled workflow and original journal for status and transitions.
The runtime resolves the adopted profile when it checks those transitions.
Do not replace the saved input or journal with the effective compiled workflow.

Read [default preparation and same-run adoption](../../docs/workflow-v2-defaults.md) for command examples and recovery rules.
If the connected MCP lacks the new tools, use the updated V2 CLI.
Do not substitute the legacy workflow.

## Find code before broad search

First complete the `Set the source paths` section below.
Preparation builds a bounded index of relevant tracked source.
Use its code context before broad code discovery.
The index supports tracked Python, TypeScript, TSX, and JavaScript files.
Untracked files and partial parser coverage require explicit bounded source reads.

```sh
CODE_STATE="$TARGET_ROOT/.state/code-context"
PARSER_CACHE="/absolute/path/to/the/existing/tree-sitter-cache"
workflow_v2 code-index --repo-root "$TARGET_ROOT" --state-dir "$CODE_STATE" \
  --parser-cache-dir "$PARSER_CACHE"
workflow_v2 search-code --repo-root "$TARGET_ROOT" --state-dir "$CODE_STATE" \
  --query "repair task packet owner"
workflow_v2 get-code-chunk --repo-root "$TARGET_ROOT" --state-dir "$CODE_STATE" \
  --chunk-id CHUNK_ID
```

Use the configured existing retrieval profile or pass its exact file with `--profile`.
Do not invent model or artifact digests. Do not start the model service.

The low-level tools retain exact and lexical search without a model for compatibility.
Default preparation requires a successful semantic probe against the configured local service.
The tools mark local vectors as unqualified discovery aids.
They are not test results or acceptance evidence.

The active generation is the default. Name an exact generation SHA to read historical source.
A current read fails after the source changes.
Run preparation again when indexed source changes.
Adopt its context refresh without replacing the guard profile or resetting counters.

Check the returned path and source span before you rely on a result. Run the declared task checks against the candidate. Keep code context out of review or acceptance evidence.

## Set the source paths

Use the installed V2 launcher when available.
The source-only setup below requires the existing Python dependencies.
Keep the configured dependency path when you run the source module.

Set `WORKFLOW_SKILL_FILE` to the absolute path of this file.
The skill source root is two directories above the skill file.
Set `TARGET_ROOT` to the absolute path of the task repository.
The example input is `$TARGET_ROOT/.specs/delegation-workflow-v2/task-input.json`.

```sh
WORKFLOW_SKILL_FILE="/absolute/source/root/skills/spec-relay-workflow-v2/SKILL.md"
WORKFLOW_SOURCE_ROOT="$(cd "$(dirname "$WORKFLOW_SKILL_FILE")/../.." && pwd)"
TARGET_ROOT="/absolute/path/to/task/repository"
INPUT="$TARGET_ROOT/.specs/delegation-workflow-v2/task-input.json"
COMPILED="$TARGET_ROOT/.state/workflow-v2-compiled.json"
STATE="$TARGET_ROOT/.state/workflow-v2-journal.jsonl"
workflow_v2() {
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$WORKFLOW_SOURCE_ROOT/src${PYTHONPATH:+:$PYTHONPATH}" "${WORKFLOW_PYTHON:-python3}" -m ub_execute.workflow_v2 "$@"
}
workflow_v2 compile --input "$INPUT" --repo-root "$TARGET_ROOT" > "$COMPILED"
workflow_v2 --help
```

The task input gives the absolute repository root. Use that root for every command.
Use the packet's absolute allowed write targets with `apply_patch`.
Use absolute paths with `apply_patch` because `exec_command` workdir may not set its patch root.
Check that every changed path matches the exact task scope.
Before handoff, run a schema type matrix. Use null, boolean, number, string, list, and object values for path, command, limit, and identity fields. Require a workflow error for each invalid input. Require exit status 2 for each invalid CLI request. Check malformed journal, approval, review, and evidence JSON frames. Check types before filesystem use. Do not hide boundary errors with a catch-all exception handler.
The workflow does not provide operating system write isolation.

## Plan acceptance before coding

Before coding, state the acceptance journey from the first task step to the user outcome. Name the existing runner and required checks. Check their prerequisites early. Build the candidate and prove one representative acceptance path early. For an application, check that the running build matches the candidate revision. Give verifier repairs a separate, bounded scope and budget. Reserve enough time and resources for all required checks, reviews, and walkthroughs. Mark evidence from an earlier revision as historical. It cannot satisfy a current gate. Keep every required check, all six reviews, and the walkthrough gate.

## Build packets and check state

On a release with the efficiency tools, read [local context and bounded results](../../docs/workflow-v2-efficiency.md).
Prefer `workflow_v2_context_prepare` before model assignment. It runs the existing embedding and safeguard preflight locally and returns exact contract references.
Read every required artifact page. Use a fresh agent context with `fork_turns="none"` where supported. Send the common contract first, then the role instructions and current delta. Do not copy the orchestration transcript.
Resume the original implementation owner for repairs. Keep five review identities independent and keep every required review gate.
Honor blocked assignment actions. Use `workflow_v2_bounded_call` for supported read results and `workflow_v2_artifact_read` for exact pages. Never treat an unread reference as delivered context or acceptance evidence.
Use the separate usage report for local time, bytes, and reported hosted counters. Record per-operation deltas with an exact retry ID. Keep unknown usage unknown. Do not infer subscription charges from API token prices.
The host must apply clean spawn settings. The MCP does not attest native context isolation or provider cache hits.
Older pinned runs keep their original operations and history. Do not change a pin or repair tooling to obtain these features without authorization.

Get the current candidate hash from the status result.
The status operation does not change the journal.

```sh
workflow_v2 status --workflow "$COMPILED" --state "$STATE"
workflow_v2 task-packet --workflow "$COMPILED" --task-id TASK_ID --candidate-revision CANDIDATE_SHA
workflow_v2 run-check --workflow "$COMPILED" --check-id CHECK_ID --repo-root "$TARGET_ROOT" > "$TARGET_ROOT/.state/check-evidence.json"
workflow_v2 transition --workflow "$COMPILED" --state "$STATE" --expected-head JOURNAL_HEAD --idempotency-key CHECK_KEY --event "$TARGET_ROOT/.state/check-event.json"
```

The owner must record a candidate before it records check evidence.
The check event must contain the evidence object from `run-check`.
The event file and report file must use the documented JSON schema.
Do not replace an exact check with a shell command.

## Assign and review the work

1. A Luna context curator checks the input and builds the task packet.
2. One Luna implementation owner performs the task and owns every change.
3. The owner runs affected checks and records proof before review.
4. Five distinct Luna agents review the same candidate. Each reviewer uses one declared role.
5. Run every required check for the current candidate.
6. Start a distinct Terra agent only after all five Luna reviews and all required checks pass.
7. Send consolidated findings to the same implementation owner.
8. Before repair, record the full Git base SHA and a content snapshot of the failing candidate.
9. Re-run affected checks and all six reviews after any candidate change.

Record the repair transition before editing candidate files.
If a transition response is unclear, read the journal before retrying.
Reuse the same idempotency key only for the exact same request.
Do not create another repair record to recover a lost success response.

For an application spec, run the walkthrough against the running app and its acceptance criteria. Set `walkthrough.required` to `true`. Record evidence for every acceptance criterion before closure. Run all required project checks on the combined revision.

Do not let the owner review its work. Do not let a reviewer use another reviewer's identity.
Do not let Terra use the owner or a Luna reviewer's identity.
Record requested model, reported model, and report source as separate fields.
Record cost as unknown unless the agent or host reports it.

Build a repair packet from the owner in the journal.
Do not provide an owner identity to the packet operation.
The operation reads the owner from state.

```sh
workflow_v2 repair-packet --workflow "$COMPILED" --state "$STATE" --task-id TASK_ID --candidate-revision CANDIDATE_SHA --findings "$TARGET_ROOT/.state/findings.json" --evidence "$TARGET_ROOT/.state/evidence.json" > "$TARGET_ROOT/.state/repair-packet.json"
```

Use a unique idempotency key for each state event.
Reuse a key only for an exact retry of the same event.
Keep the repair count at or below the approved retry limit.
The workflow blocks an extra repair when no bounded authorization exists.
Use a recorded recovery authorization only after independent diagnosis.
The authorization must bind the workflow, original owner, and diagnosed candidate.
It can add one repair and cannot exceed four repairs or five candidate cycles.
Version 1 authorizations permit one recovery increment.
Use the separate `recovery-authorize` operation for a second diagnosed increment within the same approved hard limits.
It must verify the previous authorization and retain the same policy, owner, and journal.
Do not reuse proof after test bytes change.
If revalidation restores preserved pre-repair source, label it as reconstructed revalidation.
Keep the genuine original RED evidence and the restoration hashes.
Never claim that reconstructed revalidation occurred before the original implementation.

## Read results and trust limits

Treat a timeout, missing report, empty report, malformed report, nonzero exit, or changed fingerprint as blocked.
Keep raw logs and review reports in private state.
Share only their paths and digests.
Use the journal head returned by `status` for compare-and-swap transitions.
Inspect the actual diff against the declared base revision before review.
Check that the diff changes only exact scoped paths.

The state is local cooperative audit data.
A user with the same account can change or forge these files.
The journal does not prove host identity or agent model use.
It does not provide cryptographic signatures or protect against a local editor.
Do not claim that it does.
The input filter rejects recognized credential names.
It cannot identify every private value stored under another name.
Do not place credentials in workflow inputs.

Keep credentials and raw command output out of packets and reports.
Keep exact nonsecret check arguments and environment values in private worker packets.
Keep raw command arguments out of telemetry.
Compare hashes that use the same algorithm and input format.
Native proof `test_source_sha256` uses the path-bound fingerprint from `checks._hash_path`.
It is different from the SHA-256 of raw file bytes.
Do not change retry limits, resource ceilings, task scope, or historical records.
Adopt or refresh context only through the audited V2 operations.
Do not add host services or invoke legacy execution.

These product gates do not require a workflow task to change this tool. Follow direct user authorization when the user asks for native edits to the workflow tool.

## Revalidate after a runtime upgrade

Keep implementation cycles separate from runtime upgrades.
Use the explicit `runtime_rebind` transition only for an unchanged application candidate.
Require an independent, private, SHA-bound `workflow-v2-runtime-rebind-review` report.
Record the previous candidate, both runtime digest maps, and the original owner.
The runtime must reproduce the previous candidate hash from current inputs and the previous runtime digests.
Reject changed source, tests, commands, executable bindings, context, specifications, or environment.
Do not use this transition to conceal an implementation repair.
The transition preserves candidate and repair counters. It does not transfer acceptance evidence.
Collect fresh proofs, checks, standards, five Luna reviews, Terra, and walkthrough evidence under the new runtime.
Use `run-check-streams` when structured stdout must remain separate from diagnostic stderr.
Keep the exact saved command. Preserve both streams in private immutable logs.
A truncated stream, failed command, or malformed report blocks acceptance.
The preceding `run-check` command keeps its existing combined-output behavior.


## Task worktree lifecycle

Use one aggregate worktree for the specification. Task worktrees are temporary.
After accepted integration, release writers and remove eligible task worktrees through supported cleanup.
Keep journals, sealed evidence, recovery material, and cleanup records outside removed checkouts.
Verify the exact task commit is reachable from the aggregate revision.
A clean checkout alone does not authorize removal. Preserve dirty, unmerged, active, and uncertain work.
At closeout, retain one aggregate checkout containing all accepted task changes.
Report execution acceptance and cleanup completion separately.
If the runtime cannot safely remove a task checkout yet, report cleanup pending and the missing capability.
Do not force removal, weaken evidence gates, or patch Spec Relay as a workaround.
Read [the cleanup policy](/Users/fuzzybear/backkr-coding/spec-relay/worktree-cleanup-policy.md). This user policy authorizes only eligible completed task removal.

### Configure automatic cleanup for new parent runs

Use these operations only on a release that supports them. If unavailable, report cleanup pending. Keep the recorded runtime pin and maintenance authority limits.
Read [the parent cleanup operations](/Users/fuzzybear/backkr-coding/spec-relay/source/docs/workflow-v2-parent.md#automatic-task-cleanup).
Configure `task_cleanup_configure` once with the approved aggregate path and reason.
After registering each prepared child, call `task_cleanup_track` before dispatch with its exact task, owner, fence, and child ID.
After accepted integration, stop the task's native writers, checks, and services. Call `task_cleanup_release` with that same claim, the coordinator ID, and a release reason.
Register exact generated outputs with `task_cleanup_artifacts` after their producing operation. Unknown files block cleanup.
The tool archives and verifies eligible children before automatic removal. Keep branches and all canonical history.
Poll `task_cleanup_status`. Resolve blockers and use `task_cleanup_sweep` without creating another candidate.
At spec closeout require cleanup completion separately from all existing acceptance gates. Keep the aggregate.
Do not infer ownership for historical checkouts. Existing journals and runtime pins remain authoritative.
