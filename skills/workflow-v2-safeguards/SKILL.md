---
name: workflow-v2-safeguards
description: Prepare and enforce workflow v2 proof, progress, and code standards contracts, including safe adoption in existing runs.
---

# Workflow v2 safeguards

## Tool maintenance boundary

Application implementation does not authorize Spec Relay maintenance.
If a tool edit is needed, pause the affected specification and report the reason and evidence to the user.
Preserve its original owner, journal, budgets, counters, and release pin. Wait for explicit maintenance authorization.
Do not create patched copies or change configuration to bypass this boundary.
Pass this restriction to every delegated agent. Normal documented runtime state writes remain permitted.
Read [the maintenance policy](../../docs/workspace/tool-change-policy.md) before diagnosing a tool blocker.

Use safeguards by default for new V2 work.
An existing saved input can adopt them through a separate audited profile.
Keep that input and its journal history unchanged.
Use the effective compiled workflow returned by preparation for safeguard operations.
Keep original workflow and journal identities for state transitions.

## Start the workflow

Find the caller repository root. Read its approved spec, context, task input, and current check configuration.

Use the caller's existing runners. Do not install a new runner. Check runner paths and prerequisites before coding.

Check the full acceptance journey before coding. Name the required source, runner, proof, standards, review, and walkthrough steps.

Run one representative acceptance path early. Keep time and compute for every required check and review.

For an application task, set `walkthrough.required` to `true`. Run the app build. Record the served build identity. Walk through each acceptance criterion in the running app. Record evidence for each criterion before completion.

Mark evidence from an earlier candidate as historical. Do not use it to pass a current gate.

## Prepare and send task context

Compile the approved task input with the caller repository root. Check the profile revision and all exact file paths.

Build the task packet for the current candidate. Send its proof contracts, standards profiles, runner commands, prerequisites, and progress limits to the worker before work starts.

Keep every requirement linked to a test and a proof contract. Keep each proof contract linked to the exact runner, test source, target paths, fixture, and independent oracle.

## Check behavioral proof

Run the named unittest case against the declared target.

Version 1 profiles retain the Python proof runner.
Version 2 profiles can combine Python contracts and native Vitest contracts.
Native contracts require exact test identities and source coverage.
Use `workflow_v2_native_proof_run` or CLI `native-proof-run` for native contracts.
Use the caller's installed runner and coverage provider.
An unavailable runner or coverage provider blocks proof.
Native phases copy dependencies into the private test directory.
That setup consumes the declared timeout.
The copy can add substantial setup time for large dependency trees.
The runner does not provide general operating-system isolation.
Do not replace native proof with a passing Python transport wrapper.

Record a valid semantic failure before repair. An import, setup, environment, zero-test, skipped, malformed, or unsupported result is not a semantic failure.

Keep the test source unchanged from the red run through the green run. Record the target source hash, running build identity, runner, environment, fixture, oracle, exit code, and report digest.

Run the frozen known-good case. Run the selected fault only in the disposable copy. The test must fail against that fault.

Check the red, green, known-good, and known-bad evidence as one proof set. The proof checker reports provenance. It does not prove arbitrary test meaning. Independent review must assess the expected behavior.
Identify the approved requirement text that supports each oracle observation.
A test or oracle cannot create a missing requirement.
A placeholder requirement blocks semantic acceptance even when its tests pass.

## Amend a native proof contract

Use an amendment only to update native selectors or bind reviewed setup and owned target files.
Keep the raw approved input and journal unchanged during preparation.
Run `native-amendment-prepare --input` with the raw input, request, repository root, and journal path.
The `--workflow` alias also reads raw input.
The MCP tool uses `workflow_input` for the same input.

The request needs a reason, explicit approval, amended profile, independent review reference, support references, and config path.
The review must bind the current base hash, journal head, owner, and profile hashes.
It must also bind the change digest, support set, config path, source commit, and test source hashes.
Keep the reviewer ID different from the owner and approver IDs.
Keep references exact and use content-addressed artifacts where required.

Change native case selectors only.
Append only the reviewed `--config` path to a native runner command.
Add native inputs only from paths that the task already owns.
Keep assertions, fixtures, fault challenges, profile policy, runner identity, and environment unchanged.
Preserve Python contracts and every existing native input.
Use the same support set in all four native proof phases.

Adopt with the current journal head, recorded owner ID, and a unique idempotency key.
Adoption appends one event and keeps every earlier record and counter.
It does not create a candidate event.
An amendment can make earlier evidence stale.
Keep that evidence and rerun required gates against the effective profile.
Use `effective_compiled_workflow` from the adoption receipt for proof and check evidence.
Keep the original input as the base for journal transitions and status.
`workflow_v2_context` also returns both compiled values.
Qualify a successor release before you change a saved runtime pin.

Read [native amendment commands and bindings](../../docs/workflow-v2-safeguards.md#cli-operations) for request and review fields.
Read [the native amendment tests](../../tests/test_workflow_v2_native_amendments.py) for fixture shapes.

## Check progress

Record each candidate and failure outcome. Keep the full history.

After two unchanged behavioral failures, stop the repair cycle. Get a fresh independent diagnosis. Record a changed strategy or a new discriminating test before the next candidate run.

Classify blockers as `spec`, `test`, `implementation`, `environment`, or `tool`. Keep the original owner for repair. Never reset the history or candidate count. Stop at five total candidate cycles.

## Check code standards

Apply each profile only to its exact task files. Run each listed check and pass its current evidence to the standards check.

For Python, use the AST profile for casts, `Any`, suppressions, and public annotations. Keep types and input checks at boundaries. Do not use a broad exception to waive a core ban.

For TypeScript, use the configured TypeScript parser module and current lint and typecheck commands. Block `as any`, double casts, unchecked assertions, non-null assertions, and suppressions. Allow `as const` and `satisfies`. If a required tool is missing, mark the profile unsupported and block completion.

A version 2 profile can bind a reviewed native transport adapter to an existing required check.
The binding must pin the adapter files and native fingerprint inputs.
The runtime checks the current receipt, native exit code, report digest, and source fingerprints.
The TypeScript parser still checks the actual scoped source.
Reuse a valid combined lint and typecheck receipt instead of running its compiler twice.

For SQL, use bound values. Use positive and negative authorization cases. Check query count, row and work bounds, and measured plans when the profile requires them. The SQL profile evaluator uses in-memory fixtures or current repository evidence.
Keep every separately declared database integration check.
The profile evaluator does not replace those checks. Do not claim that a text pattern proves SQL safety.

Use only an approved exception with an exact rule, path, reason, approval reference, and current expiry. An exception cannot waive a core type-safety or SQL value rule.

## Complete the workflow

Run the full required checks on the combined candidate. Record current proof and standards evidence. Resolve repeated failures with a fresh diagnosis.

Keep the five independent Luna review roles. Run the Terra challenge after all required checks and Luna reviews pass.

For an application task, finish the running-app walkthrough after the final build. Record each acceptance criterion against the served build identity. Do not complete the task while any required gate fails.

## Run the local CLI

Resolve the source root from this skill path. Set `PYTHONDONTWRITEBYTECODE=1` and add the source root `src` directory to `PYTHONPATH` for each command.

Use the existing workflow input as a starting example: [`task-input.json`](../../.specs/delegation-workflow-v2/task-input.json).
Prepare the required profile before dispatch.
For an existing run, use [same-run adoption](../../docs/workflow-v2-defaults.md).
Preserve a prior failed check as historical unless its native evidence meets the proof contract.
Do not claim that a reconstructed failure occurred before the original implementation.

```sh
WORKFLOW_SKILL_FILE="/absolute/source/root/skills/workflow-v2-safeguards/SKILL.md"
WORKFLOW_SOURCE_ROOT="$(cd "$(dirname "$WORKFLOW_SKILL_FILE")/../.." && pwd)"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$WORKFLOW_SOURCE_ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

python3 -m ub_execute.workflow_v2 compile \
  --input /path/to/caller/.specs/task-input.json --repo-root /path/to/caller
python3 -m ub_execute.workflow_v2 task-packet \
  --workflow /path/to/compiled.json --task-id TASK-1 --candidate-revision SHA256
python3 -m ub_execute.workflow_v2 status \
  --workflow /path/to/compiled.json --state /path/to/caller/.state/workflow.jsonl
python3 -m ub_execute.workflow_v2 run-check \
  --workflow /path/to/compiled.json --check-id core --repo-root /path/to/caller
python3 -m ub_execute.workflow_v2 proof-run \
  --workflow /path/to/compiled.json --contract-id PROOF-1 --phase red --repo-root /path/to/caller
python3 -m ub_execute.workflow_v2 proof-check \
  --workflow /path/to/compiled.json --evidence /path/to/proofs.json --repo-root /path/to/caller
python3 -m ub_execute.workflow_v2 progress-check \
  --workflow /path/to/compiled.json --history /path/to/history.json \
  --candidate-cycles 1 --repo-root /path/to/caller
python3 -m ub_execute.workflow_v2 standards-check \
  --workflow /path/to/compiled.json --task-id TASK-1 --repo-root /path/to/caller \
  --check-evidence /path/to/checks.json --candidate-cycle 1
python3 -m ub_execute.workflow_v2 transition \
  --workflow /path/to/compiled.json --state /path/to/caller/.state/workflow.jsonl \
  --expected-head HEAD_SHA --idempotency-key EVENT_KEY --event /path/to/event.json
python3 -m ub_execute.workflow_v2 repair-packet \
  --workflow /path/to/compiled.json --task-id TASK-1 --candidate-revision SHA256 \
  --state /path/to/caller/.state/workflow.jsonl --findings /path/to/findings.json
```

The journal is cooperative audit evidence. It does not provide operating-system write isolation or agent authentication.
