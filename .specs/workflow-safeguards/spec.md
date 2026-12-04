# Workflow safeguards addendum

## Purpose

Add a small, opt-in safeguards profile to workflow v2. The profile checks requirement-linked test evidence. It detects repeated local failures. It applies language rules to files in task scope. Independent review still checks whether each test proves the intended behavior.

Keep the frozen workflow-v2 contract, APIs, defaults, saved runs, routing, review roles, and gates unchanged when the profile is absent. Do not change legacy run or MCP behavior. Preserve the frozen core worktree. Implement these additions directly with native edits and focused tests. Do not use the old UB execution workflow to authorize development.

Keep the Luna context curator, one Luna implementation owner, five independent Luna review roles, and later Terra challenge. Send repairs to the original owner. Keep frozen SHA context and exact task scopes.

## Requirements

- R1: Bind each requirement to current observable proof. Check real test execution, calibrated failures, and independent expected outcomes.
- R2: Detect repeated behavioral failures. Require bounded, independently diagnosed recovery and preserve history.
- R3: Give each worker applicable code standards and executable checks. Block missing required proof and unsupported required checks.
- R4: Expose additive tools and an opt-in profile. Preserve existing tool definitions, defaults, saved data, and runtime gates.

## Profile behavior

The profile is opt-in. Its input must bind an exact profile revision and rule set. A missing profile keeps current behavior. A present profile applies its rules to every applicable file in each task scope. Unsupported required checks block that task.

Every requirement must map to observable proof. Each proof contract records:

- Requirement and test IDs.
- The exact current runner ID and command definition.
- The expected fixture path, SHA, and independent source.
- The exact environment prerequisites and values that affect the run.
- The target paths and the source and build identities that each execution must record.
- The expected behavior and known-good, known-bad, and stale calibration fixture IDs.
- The mutation or fault challenge that tests the proof check.

Before implementation, run the declared test against the current source. Record a valid semantic red result. The test source SHA must match the task input. The selected runner must execute the target. The run must use the declared environment, fixture, target source, and running-build identity. Keep the test source unchanged through the red and green runs.

A red result counts only when a declared behavior assertion fails against the target. A wrong return value or a wrong exception from the system under test can be a valid semantic red. An import error, missing dependency, environment error, zero tests, malformed report, unsupported runner, or stale build cannot count as a semantic red. Record these results as invalid proof or blockers.

The verifier tests must classify known-good, known-bad, and stale fixtures as expected. Task acceptance requires current known-good and isolated known-bad executions. It must record test-source identity, target source identity, build identity, runner identity, environment identity, fixture identity, actual exit status, test count, and report digest. It must reject changed test source between red and green. It must reject a mismatch between source and build identity.

The initial proof adapter supports named Python unittest cases. It uses the declared Python executable and environment. It records the actual adapter command separately from the ordinary check command. Unsupported wrappers block proof. The ordinary required check still runs its full declared command. A future application adapter must prove the deployed build identity before it can certify that build.

Use focused tests for important behavior branches. Map each selected mutation or fault to an assertion that must kill it. Reuse the current quality runner where it supports the target. An unavailable required challenge blocks proof. The proof checker may check evidence shape and provenance. It must not certify the semantics of an arbitrary test without independent review.

## Progress guard

The progress guard detects repeated outcomes. The repeat identity includes stable inputs, runner and environment identity, failure classification, test ID, and finding IDs. Candidate, strategy, and evidence identities remain in history. A new candidate SHA, comment change, or strategy label does not clear a repeated outcome.

After two matching outcomes with unchanged inputs, status reports a repeated-failure blocker. Preserve every checkpoint, event, candidate count, and prior diagnosis. Do not restart the workflow or clear counters.

Classify each blocker as `spec`, `test`, `implementation`, `environment`, or `tool`. Require a fresh independent Luna diagnosis before recovery. The diagnosis must bind the repeated outcome and its evidence. Recovery must change the strategy fingerprint or add a discriminating test. Record the selected change before another candidate run.

Use five as the total candidate-cycle ceiling. Count the initial candidate as cycle one. Count every repair candidate. Do not reset this count. Do not add cycles automatically. The existing owner keeps implementation ownership. A bounded recovery needs the approved diagnosis and existing recovery authorization.

This guard reports repeated outcomes. It cannot guarantee that a language model will never stall.

## Language profiles

Freeze the applicable profile for each task before coding. Each profile records rule IDs, exact files, applicability, required existing check IDs, evidence references, and any approved exceptions. An exception must name the rule, exact scope, reason, approval reference, and expiry or candidate limit.

Use the existing repository checks and test fixtures. Do not add dependencies, a general-purpose test framework, a new host, VM, RAG index, service, or real database. A required rule without a supported check blocks the task.

### Python

- Keep types and explicit input validation at boundaries.
- Do not weaken type safety with `typing.cast`, `Any`, or suppression comments. Exceptions cannot waive these core bans. Other exceptions require the profile's exact approved exception record.
- Run the repository's declared lint, type, unit, and quality checks when they apply.
- Keep the current quality thresholds: CRAP below 10, duplication below 0.8, and every selected mutation killed. Empty or unsupported analysis does not pass.

### TypeScript

- Block new `as any`, double casts, unchecked type assertions, non-null assertions, and compiler suppressions.
- Allow `as const` and `satisfies`.
- Require the existing repository lint and typecheck commands for scoped TypeScript. Do not invent a package manager or command.
- If the repository has no applicable TypeScript command, mark the required check unsupported and block the task.

### SQL

- Use bound parameters. Do not interpolate values into SQL.
- Prove required authorization scope with positive and negative behavior cases.
- Check query counts for N+1 behavior. Check bounds for rows and work.
- Use measured plans when the declared runner and fixture support them.
- Do not claim that regular expressions prove query semantics. Use query tests, existing fixtures, or measured plans.
- Use fixtures or in-memory test data. Do not change Backkr or Spark databases. Do not connect to existing Backkr or Spark databases. In-memory SQLite fixtures are allowed.
- Keep fixture statement counts separate from application query counts. Application query counts require a declared repository check and independent review of its coverage.
- Deny fixture access to external databases. Bound SQLite execution work so a recursive query cannot stall status reporting.

## Bounded task plan

Use no more than four tasks. The source paths below define proposed changes. Keep them inside the new workflow-v2 safeguards package and its tests.

| Task | Objective | Planned paths | Acceptance evidence |
|---|---|---|---|
| `proof-contracts` | Define proof contracts and check test-validity evidence. | `src/ub_execute/workflow_v2/proofs.py`, `tests/test_workflow_v2_proofs.py` | Valid semantic red and green fixtures pass. Import, environment, zero-test, malformed, unsupported, changed-test, stale-build, and changed-source cases block. Known-good, known-bad, and stale verifier fixtures classify as declared. A focused mutation or fault map kills every selected change. |
| `progress-guard` | Detect repeated outcomes and require independent diagnosis plus a changed strategy or discriminating test. | `src/ub_execute/workflow_v2/progress.py`, `tests/test_workflow_v2_progress.py` | Two equal outcome fingerprints with unchanged inputs block. A changed input or outcome resets the repeat signal but keeps history. Invalid diagnosis, repeated strategy, missing discriminating test, and cycle six block. |
| `standards-profiles` | Define frozen Python, TypeScript, and SQL profiles. | `src/ub_execute/workflow_v2/standards.py`, `tests/test_workflow_v2_standards.py` | Fixtures cover each rule and permitted exception. Applicable checks resolve to exact current runners. Missing required tooling blocks. SQL tests cover parameter binding, authorization scope, query count, and bounds. |
| `profile-integration` | Wire the optional profile into compile, packets, checks, and state. Preserve all current behavior when absent. | `src/ub_execute/workflow_v2/compile.py`, `packets.py`, `checks.py`, `state.py`, `tests/test_workflow_v2_safeguards.py` | Existing inputs without the profile keep the same API and gates. A frozen profile requires proof, progress, and applicable standards gates. Every evidence item binds exact profile, candidate, tests, source, build, runner, environment, and fixture identities. |

Task four depends on tasks one through three. Each earlier task owns only its new module and test file. The five-candidate ceiling applies to product execution. Do not use that lifecycle to authorize this direct implementation.

## Acceptance

- The profile is opt-in and content-bound. No profile preserves current workflow-v2 behavior.
- Every requirement maps to observable proof, a declared runner, an independent expected fixture, exact prerequisites, source identity, running-build identity, and current evidence.
- A semantic red must come from an executed target behavior assertion. Tool, import, environment, zero-test, malformed, unsupported, stale, or mismatched evidence cannot pass.
- Keep test source unchanged across red and green evidence. Selected mutation or fault challenges must have focused assertions and a killed result.
- The known-good, known-bad, and stale verifier fixtures classify correctly. Expected outcomes come from independent specification fixtures.
- The progress guard detects repeated outcome fingerprints and preserves checkpoints and all historical counters.
- Recovery needs fresh independent diagnosis and a changed strategy or discriminating test. The workflow has a hard five-candidate-cycle total.
- Applicable Python, TypeScript, and SQL profiles use exact current tools and fixtures. Unsupported required checks block.
- Existing Luna and Terra routing, five Luna roles, review order, repair owner, current evidence rules, and saved workflow behavior remain unchanged.
- No code path claims that an LLM cannot stall or that regex proves SQL semantics.

## Test commands

Use the existing standard-library unittest runner. The plan names new test modules that do not exist at this base revision.

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests python3 -m unittest test_workflow_v2_proofs test_workflow_v2_progress test_workflow_v2_standards test_workflow_v2_safeguards
```

Run the existing and planned workflow-v2 test modules with:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests python3 -m unittest test_workflow_v2_contracts test_workflow_v2_packets test_workflow_v2_state test_workflow_v2_checks test_workflow_v2_proofs test_workflow_v2_progress test_workflow_v2_standards test_workflow_v2_safeguards
```

Run declared repository lint, type, and quality checks for applicable files. Do not install tools or run tests against Backkr, Spark, or a real database.

## Approval and readiness

The user directly authorized these additions. The user then explicitly stopped the old UB implementation workflow. Use one Luna implementation owner, focused tests, and one consolidated source review. Keep product runtime validation gates intact. Technical choices remain agent-selected where the user did not choose them. No planning-review permission gate applies to this coding task.
