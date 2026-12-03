# Delegation workflow v2

## Purpose

Add an opt-in local workflow for one bounded implementation task. The workflow uses strict versioned JSON, deterministic packets, actual check results, and append-only transitions. It does not execute a legacy UB run.

## Required flow

1. A Luna context curator compiles the approved input and builds the initial task packet.
2. One Luna implementation owner performs the task and owns its changes.
3. Five independent Luna roles review the exact candidate: `intent_requirements`, `components_workflows`, `data_evidence`, `security_governance`, and `implementation_resilience`.
4. Required checks and any required app walkthrough must pass for that candidate.
5. A distinct Terra agent performs adversarial review. It can start only after all checks and five Luna reviews pass.
6. The same Luna implementation owner handles consolidated findings. Any changed candidate invalidates all candidate-bound reviews and affected check evidence.

The Luna implementation owner cannot review its own work. Each reviewer needs a distinct agent identity. Terra must differ from the implementation owner and all five Luna reviewers. Record the requested model, reported model, and report source separately. Never infer actual model use from the request. Mark costs as unknown unless an agent or host reports them.

The v2 routing policy is new and separate from saved policies. Keep all existing defaults and saved runs unchanged. Do not add legacy run execution, crypto-host services, or RAG rebuilding.

## Interface and scope

Implement a stdlib-only package at `src/ub_execute/workflow_v2/`, a skill at `skills/spec-relay-workflow-v2/SKILL.md`, and the tests listed below. Expose `python -m ub_execute.workflow_v2`. Do not require package installation. Do not change existing CLI or MCP definitions.

The public operations are `compile_workflow`, `build_task_packet`, `build_repair_packet`, `workflow_status`, and `record_transition`. Define stable JSON input and output for each. Reject unknown fields and unsupported schema versions.

`compile_workflow` must check:

- Unique requirement, test, task, check, context, and file identifiers.
- At least one requirement, behavior test, task, and required check.
- Every requirement links to a test and a task. Every test links to a requirement and an exact test file. Every task links to requirements and tests.
- The task dependency graph is acyclic and covers all tasks.
- File scope uses normalized exact repository-relative paths. Reject parent traversal, absolute paths, globs, duplicate ownership, and unowned required changes.
- The spec approval reference is present and binds to the declared spec SHA.
- Every mandatory context item has a valid SHA-256 binding. Missing or unknown context blocks compilation.
- Coding constraints, retry/resource ceilings, check commands, working directories, environment values, report formats, and environment prerequisites are explicit.
- Commands are argument arrays, not shell strings. Record exact argument vectors and environment prerequisites as controlled input. Never put raw arguments or output in telemetry.

`build_task_packet` and `build_repair_packet` must preserve all mandatory context. They must show current revision, exact scope, linked behavior tests, coding constraints, exact checks, prerequisites, retry/resource ceilings, findings, and evidence validity. A packet must state each missing or stale item as a blocker. Canonical JSON must make identical inputs produce identical packet hashes.

`build_repair_packet` must consolidate findings and route them to the original implementation owner. Include finding IDs, severity, affected requirement/test references, and private evidence references. Do not copy full private logs.

`workflow_status` must be read-only. It reports transition head, current candidate, blockers, required gates, and evidence freshness.

`record_transition` must append a hash-linked record. It must compare the supplied expected head with the current head before writing. Exact retries return the prior result. Reuse of an idempotency key with a changed payload fails. A stale expected head fails without a write. Keep earlier transition records unchanged.

Use a workflow-local canonical JSON profile. Encode UTF-8 JSON with sorted string keys, no insignificant whitespace, and unescaped Unicode. Reject floats, non-finite numbers, duplicate keys, and non-JSON values. Hash these bytes with SHA-256. Do not claim JCS compatibility or change existing fingerprints.

## Check adapter and evidence

The adapter may run only an exact declared argv in the declared cwd and environment. Capture actual process exit status. Support only explicit `unittest`, `command`, and `quality-suite` result kinds. Parse each declared report format. Retain a bounded, sanitized result. Keep raw logs private and reference them by path and digest. Block unknown formats.

Compute immutable fingerprints for source, tests, configuration, workflow runtime, commands, and declared environment inputs before and after every check. Fingerprint file contents and runtime identity. Do not use timestamps alone. If a fingerprint changes during a check, mark that evidence invalid. A check passes only when its process exits with code zero and its report is well-formed, supported, nonempty, and passing. Zero tests, missing reports, malformed reports, unsupported results, failed results, timeouts, and nonzero exits block completion.

Re-use evidence only when every bound fingerprint and the candidate revision match exactly. Any applicable input change makes evidence stale and requires a fresh check.

The five Luna reviews and Terra report must bind to the same exact current candidate hash. A report cannot count if its agent identity duplicates another required role or the implementation owner. Terra review is unavailable before all checks and five Luna reviews pass. Any candidate change requires all six reviews again.

## State and trust

Store only local cooperative audit state. Use a deterministic state schema and append-only hash-linked transition history. State is not authenticated host proof. A same-UID user can forge local files. Do not claim that this design prevents local forgery.

Keep credentials, unrestricted exception text, and raw command output out of telemetry and packets. Keep raw command arguments out of telemetry. Private worker packets must retain exact nonsecret command arguments and declared nonsecret environment values. Never put credential values in workflow inputs. Keep retry and resource limits at approved values. A retry limit change requires a separately recorded, bounded authorization reference. Never extend limits or scope automatically.

## Worker coding contract

Follow the repository's UB principles for this task:

- Make it Work: write semantic behavior tests before implementation where practical. Test valid flows, invalid inputs, boundary parsing, state transitions, stale evidence, conflicts, and failure cases. Test observable behavior, not private implementation details.
- Make it Right: keep domain logic pure where possible. Put filesystem access, subprocess execution, and persistence behind small boundaries. Parse JSON at the boundary with strict types and exact schema checks. Keep functions focused. Keep CRAP scores below 10. Avoid duplicate logic. Add focused mutation mappings for important branches when the available tooling supports them.
- Practice: use the same declared checks after changes. Do not weaken tests, quality rules, scope, or approved limits to get a pass. Keep evidence tied to the exact candidate.

Core tests must use `unittest` and the Python standard library. Run the test command in `context-packet.md`. Do not install dependencies. Keep all changes inside the exact scope below.

## Acceptance

- All five operations and the module entry point work with strict versioned JSON.
- Compilation blocks broken requirement/test/task links, cycles, bad or broad paths, missing approval, invalid context bindings, and incomplete commands or prerequisites.
- Identical valid inputs create identical packet hashes.
- Task packets and repair packets keep all mandatory context and identify missing or stale evidence.
- Check results reflect actual execution and immutable input fingerprints. A source change during a check invalidates it.
- The workflow enforces required review identities, ordering, candidate binding, and completion gates.
- Transition history is append-only, hash-linked, compare-and-swap protected, and idempotent only for exact retries.
- No model accepts its own work. No model may certify itself as accepted.
- Existing CLI/MCP definitions, defaults, saved policies, and saved runs remain unchanged.

## Owned files

- `src/ub_execute/workflow_v2/__init__.py`
- `src/ub_execute/workflow_v2/__main__.py`
- `src/ub_execute/workflow_v2/contracts.py`
- `src/ub_execute/workflow_v2/compile.py`
- `src/ub_execute/workflow_v2/packets.py`
- `src/ub_execute/workflow_v2/checks.py`
- `src/ub_execute/workflow_v2/state.py`
- `skills/spec-relay-workflow-v2/SKILL.md`
- `tests/test_workflow_v2_contracts.py`
- `tests/test_workflow_v2_packets.py`
- `tests/test_workflow_v2_state.py`
- `tests/test_workflow_v2_checks.py`

Do not add files outside this list. Combine modules if needed, but keep the package, skill, and four test modules in scope. Do not change existing package exports or project entry points.

## Required checks

Run core tests with:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests python3 -m unittest test_workflow_v2_contracts test_workflow_v2_packets test_workflow_v2_state test_workflow_v2_checks
```

Run the declared module-help check with `PYTHONPATH=src`. Reviewers must inspect the skill and standard-library imports. The orchestrator may repeat core tests with the existing project interpreter as a compatibility check. Do not install dependencies.
