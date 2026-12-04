---
name: spec-relay-workflow-v2
description: Build and review one bounded task with strict input, fresh checks, and append-only local state.
---

# Delegation workflow v2

Use this skill only for the opt-in local workflow v2. Do not start a legacy UB run.

For an input with `safeguards_profile`, use the [workflow v2 safeguards skill](../workflow-v2-safeguards/SKILL.md). Send its proof and standards contracts to the owner before work. Require the owner to run affected checks before review. Run all required checks before Terra.

## Find code before broad search

First complete the `Set the source paths` section below.
Use the local code index to find source paths and symbols before broad code search. Build it only when the task needs code discovery. The index uses tracked Python, TypeScript, TSX, and JavaScript files.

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

Use an existing retrieval profile only when the task repository already has one. Pass its exact file with `--profile`. Do not add model or artifact digests. Do not start the model service.

The index can return exact symbol and lexical results without a model. It can return local Gemma results when the configured service responds. The tools mark these results as unqualified discovery aids. They are not test results or acceptance evidence.

The active generation is the default. Name an exact generation SHA to read historical source. A current read fails after the source changes. Rebuild the index to discover current source.

Check the returned path and source span before you rely on a result. Run the declared task checks against the candidate. Keep code context out of review or acceptance evidence.

## Set the source paths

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
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$WORKFLOW_SOURCE_ROOT/src" python3 -m ub_execute.workflow_v2 "$@"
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
Do not change retry limits, resource ceilings, scope, defaults, or saved runs.
Do not add host services, legacy run execution, or retrieval rebuilding.

These product gates do not require a workflow task to change this tool. Follow direct user authorization when the user asks for native edits to the workflow tool.
