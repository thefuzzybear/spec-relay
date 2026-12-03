# Delegation workflow v2 context packet

## Goal

Build a small opt-in workflow for one implementation task. Keep it outside the legacy UB run lifecycle. Use Python's standard library only. Do not change existing CLI or MCP tool definitions.

The path for the new Python module is `python -m ub_execute.workflow_v2`. The new package is `src/ub_execute/workflow_v2/`. The project skill is `skills/spec-relay-workflow-v2/SKILL.md`.

The flow is: Luna curates context. One Luna agent owns implementation. Five distinct Luna roles review the same candidate. Checks pass before one Terra agent performs adversarial review. The Luna owner handles repairs. Any candidate change makes prior checks and reviews stale.

## Source contracts inspected

- `skills/ub-execute/SKILL.md` requires accepted planning, exact task packets, TDD behavior tests, bounded retries, current checks, independent review, repair by the original owner, and a final review. This workflow keeps those obligations without invoking its run tools.
- `skills/ub-execute/references/ub-principles.md` defines Make it Work, Make it Right, and Practice. Translate these into the task-specific coding contract in `spec.md`.
- `skills/ub-execute/references/execution-contract.md` defines strict bundle validation, candidate identity, evidence freshness, review obligations, and saved limits. Preserve those ideas in the new input and state model.
- `src/ub_execute/context_bundle/context.py` binds deterministic task briefings to a frozen planning revision and SHA. It retains mandatory context, exact record references, completeness, and overflow. Keep all mandatory context in every task and repair packet. Block if any required item is absent or stale.
- `src/ub_execute/runtime.py::task_context` returns the frozen task requirements, required check definitions, review artifacts, model policy, constraints, decisions, instructions, and resource data. Packets must carry the applicable equivalent without depending on a legacy run.
- `src/ub_execute/quality.py` treats missing Crapper entries and empty Dryer or Mutator results as `unsupported`. It rejects missing coverage, CRAP scores at or above 10, duplicate scores at or above 0.8, and any mutation outcome other than `killed`. The new check adapter must also reject malformed reports, zero tests, unsupported checks, nonzero exit codes, and source changes during a check.
- `src/ub_execute/agent_policy.py` keeps requested and reported model provenance separate and records the source of reported model metadata. Preserve that distinction. A requested model is not proof of actual model use. Record costs as unknown unless an agent or host reports them.
- Retry handling in `src/ub_execute/recovery.py` requires explicit authorization for a bounded extension and preserves past attempts. Preserve approved retry and resource limits. Never increase either limit automatically.

The current repository default model policy names `gpt-6-luna` for implementation and existing review roles. The requested v2 policy is separate: Luna owns curation, implementation, and the five role reviews. Terra can review only after the current checks and all five Luna reviews pass. Do not edit saved policies or runs.

## Host and trust limits

This is local cooperative audit state. It is not authenticated host proof. A same-UID user can change files or forge local state. Do not claim otherwise. Do not add cryptographic host services or rebuild RAG.

No model may accept its own work or certify its own report. The implementation owner cannot review the candidate. The five Luna reports need five distinct agent identities. The Terra identity must be distinct from all six Luna identities. Every report must name the exact candidate hash.

Keep credentials, unrestricted exception text, raw command arguments, and raw command output out of telemetry. Private logs may be referenced by path and digest. Do not copy full logs into packets. Store bounded, sanitized report fields and exact exit status.

## Operations

Implement these five operations only:

1. `compile_workflow`: parse strict versioned JSON. Check requirement, test, and task links. Check exact file scope, acyclic task dependencies, spec approval reference, context SHA bindings, coding constraints, exact command vectors, environment, and prerequisites. Reject unknown keys and unresolved gates.
2. `build_task_packet`: produce a deterministic packet with all mandatory context and current evidence validity. Include requirements, tests, constraints, decisions, instructions, scope, commands, prerequisites, limits, and revision. Identical inputs must produce identical packet hashes.
3. `build_repair_packet`: send the consolidated findings to the original owner. Include all mandatory context, current candidate revision, finding references, and evidence validity. Do not dispatch a new owner.
4. `workflow_status`: report the current head, state, blockers, and evidence freshness without changing state.
5. `record_transition`: append a hash-linked transition with expected-head compare-and-swap. Exact retries are idempotent. Reject changed payload reuse and stale expected heads.

Add a minimal run-check adapter. It runs only a declared command vector in the declared working directory and environment. It captures the actual exit code and bounded report output. It records immutable input fingerprints before and after the run. Fingerprint source, tests, configuration, runtime, and declared environment inputs by content and runtime identity. Do not use timestamps as the cache key. A source change during the check invalidates the result. Support only explicit `unittest`, `command`, and `quality-suite` result kinds. Block unknown formats.

Use a workflow-local canonical JSON profile. Encode UTF-8 JSON with sorted string keys, no insignificant whitespace, and unescaped Unicode. Reject floats, non-finite numbers, duplicate keys, and non-JSON values. Hash these bytes with SHA-256. This profile is local to workflow v2. Do not claim JCS compatibility or change existing fingerprints.

## Completion gates

Completion requires all of the following for one exact candidate revision:

- Every requirement maps to tests and task scope. Tests cover declared behavior, including failure cases and boundary values.
- Five distinct Luna role reports pass. Use these roles: `intent_requirements`, `components_workflows`, `data_evidence`, `security_governance`, and `implementation_resilience`.
- Every required check has a fresh, supported, well-formed passing report. A command with zero tests, a nonzero exit code, malformed output, unsupported status, or failed status cannot pass.
- If the spec requires an app walkthrough, its current evidence passes.
- A separate Terra adversarial report passes after the checks and five Luna reviews pass.
- Requirement coverage, reviews, checks, and walkthrough evidence all bind to the same current candidate hash.

Any source, test, configuration, runtime, command, or environment input change invalidates affected evidence. A new candidate also requires all five Luna reviews and the Terra report again.

## Test environment

Global `python3` lacks pytest, coverage, tree-sitter, and psycopg. Do not install packages. The repository environment is `/Users/fuzzybear/backkr-coding/ub-execute/.venv/bin/python` (Python 3.14.7). It already has pytest, coverage, tree-sitter, and psycopg. Core tests must use only the standard library and run with:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests python3 -m unittest test_workflow_v2_contracts test_workflow_v2_packets test_workflow_v2_state test_workflow_v2_checks
```

Run the declared module-help check. Reviewers inspect the skill and standard-library imports. A project-interpreter rerun is an optional compatibility check. Do not run legacy UB workflow or MCP operations.

## Remaining decisions

The input example uses a pending spec-review reference. Compilation must block until an independent reviewer records spec approval and its exact reference. The implementation owner may choose the local state file layout and exact module split. Keep both choices inside the declared file scope. Treat app walkthrough evidence as required only when the input spec marks it required.
