# Default context and safeguards

## New work

Use `workflow_v2_prepare` as the normal MCP entry point.
Use `workflow_v2_adopt` to record its prepared policy in the existing journal.
Existing tools and CLI commands keep their previous arguments and compatibility behavior.
They do not silently acquire new defaults for saved inputs.
The project V2 connection uses the additive `serve-v2` command.
Its startup instructions direct agents to prepare and adopt defaults.
The existing `serve` command retains its previous initialization response.

Default adoption supports one bounded task per workflow.
Multi-task legacy inputs keep their existing behavior.
The new preparation reports a blocker for them and does not offer adoption.
Do not restart or split an existing multi-task run to hide that blocker.

Preparation requires an existing local embedding profile and a valid safeguards profile.
The startup environment can set `SPEC_RELAY_V2_PROFILE_PATH` and `SPEC_RELAY_V2_PARSER_CACHE`.
Explicit arguments override these defaults.
The operation indexes relevant tracked source and performs a semantic probe.
Missing profiles, missing contracts, unavailable embeddings, and unsupported parsers produce explicit blocking needs.
The tool never invents expected behavior, an oracle, a semantic red, or model qualification.
Independent review must trace oracle observations to explicit approved requirement text.
A passing test cannot supply behavior that the approved spec omits.

The curator maps requirements to exact tests, target source, independent expected observations, and selected faults.
Preparation requires task-specific standards for each supported scoped language.
A missing Python, TypeScript, or SQL profile blocks dispatch and adoption.
The existing compile and low-level compatibility paths retain their previous behavior.
Python contracts use profile version 1.
Native Vitest contracts use profile version 2 with an installed coverage provider.
Version 2 can also include existing Python contracts.
Native phases copy dependencies into a private directory and run the copied Vitest entry.
Dependency setup consumes the declared timeout.
Large dependency trees can add substantial setup time.
This copy does not provide general operating-system isolation.
The native runner checks named assertion results and target coverage.
Import errors, collection errors, skipped tests, zero tests, malformed reports, and missing target coverage cannot prove a semantic red.

```sh
workflow_v2 prepare --input "$INPUT" --repo-root "$TARGET_ROOT" \
  --task-id "$TASK_ID" --state "$STATE" \
  --safeguards-profile "$GUARDS" > "$PREPARATION"
```

Read the result before adoption.
Save its `proposal_ref` object as `PROPOSAL_REF_FILE`.
Keep its base and effective compiled workflows in separate files.
Use the returned current journal head for `EXPECTED_HEAD`.

```sh
workflow_v2 adopt --input "$INPUT" --repo-root "$TARGET_ROOT" \
  --task-id "$TASK_ID" --state "$STATE" --proposal "$PROPOSAL_REF_FILE" \
  --expected-head "$EXPECTED_HEAD" --idempotency-key "$EVENT_KEY" \
  --owner-agent-id "$OWNER_AGENT_ID"
```

An exact idempotent retry acknowledges the original journal append.
It does not certify present readiness or revalidate current files.
Read current status before dispatch.
Current status still enforces every adopted gate, even when a historical retry returns its original acknowledgment.

For an empty journal, omit `--expected-head`.
The first candidate must use the adopted owner identity.
The operation does not record a candidate or pass evidence on the owner's behalf.
Before coding, deliver the effective task packet and its contracts to the owner.

## Existing runs

An existing run adopts at a coordination checkpoint through the same operations.
Do not edit its saved task input to insert a profile.
Do not replace, truncate, copy over, or fork its journal.
Do not reset candidate cycles, repairs, owner identity, task scope, or resource limits.

Adoption stores an immutable profile artifact and appends a compare-and-swap event.
The journal retains its original workflow hash.
The effective workflow adds the profile while retaining the original requirements and checks.
Status and transition validation enforce the adopted gates, including calls through existing state APIs.
New proof, standards, progress, and context evidence must satisfy those gates.
Earlier evidence remains historical when its runtime or inputs no longer match.

Changing the runtime normally changes candidate and evidence fingerprints.
Complete an already recorded repair before recording the changed candidate.
The tool does not create an extra repair authorization or increase a ceiling.
A caller cannot close an adopted run through an older state path that omits the new gates.
Older binaries reject the new journal event types.
Use the updated runtime for an adopted journal.

## Context refresh

After indexed source changes, prepare again.
Adopt the returned context refresh with the current head and a new idempotency key.
The refresh keeps the original guard profile and owner.
It does not reset counters or replace the workflow identity.
Discovery context remains separate from acceptance evidence.
Partial index coverage and untracked files require explicit source inspection.

## GEO adoption

Keep GEO's task input, compiled base workflow, journal, and active implementation worktree.
Use the updated V2 CLI if the current MCP connection still exposes the preceding catalog.
Prepare a version 2 profile for its native TypeScript tests.
Pin the existing verifier adapters and their native report bindings.
Keep every required GEO check and all six independent reviews.
Do not treat the previous nonzero wrapper receipt as a classified semantic red.
Run a native proof that records the assertion identity and source coverage.
If the required proof is unavailable, preserve the blocker and request a concrete proof contract from the curator.
Do not restart the run or fabricate evidence to remove that blocker.
