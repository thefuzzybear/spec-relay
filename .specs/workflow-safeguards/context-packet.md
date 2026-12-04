# Workflow safeguards context packet

## Repository state

- Worktree: `/Users/fuzzybear/backkr-coding/ub-execute/.state/workflow-safeguards-20261204`.
- Base revision: `c9f69fa02dd4ba6f6827057afe55f7f523724f3b`.
- Current workflow v2 package: `src/ub_execute/workflow_v2/`.
- The current package already has strict JSON, exact task scope, local fingerprints, declared command checks, candidate-bound reviews, and a five-candidate recovery ceiling.
- This addendum proposes only an optional profile. Do not change current APIs, defaults, saved runs, core qualification, or legacy checks.

## Verified source anchors

- `src/ub_execute/workflow_v2/compile.py:56-94` checks exact check fields, allowed runner kinds, argv, cwd, environment, prerequisites, inputs, report formats, and timeouts.
- `src/ub_execute/workflow_v2/compile.py:97-165` binds the spec approval record and context SHA values to local files.
- `src/ub_execute/workflow_v2/compile.py:176-220` checks reciprocal requirement, test, and task links, exact test ownership, and DAG order.
- `src/ub_execute/workflow_v2/compile.py:223-247` enforces the Luna and Terra route and the canonical JSON profile.
- `src/ub_execute/workflow_v2/checks.py:96-129` fingerprints task files, tests, check inputs, spec, context, runtime files, command, environment, and executable digest.
- `src/ub_execute/workflow_v2/checks.py:132-163` parses current unittest, command, and quality-suite reports. The unittest report parser accepts printed summary text. It does not prove that the expected behavior assertion ran.
- `src/ub_execute/workflow_v2/state.py:152-197` binds recovery approval to a diagnosis, owner, candidate, policy, and bounded ceiling.
- `src/ub_execute/workflow_v2/state.py:235-295` requires current candidate checks, five distinct Luna reports, Terra, and an applicable walkthrough.
- `src/ub_execute/workflow_v2/state.py:374-420` enforces candidate identity, review separation, Terra order, original-owner repair, and bounded recovery.
- `src/ub_execute/quality.py:40-59` evaluates the three existing quality reports. Empty or unsupported suites do not pass.
- `src/ub_execute/quality.py:143-169` sets CRAP below 10, duplication below 0.8, and selected mutation outcomes to `killed`.
- `src/ub_execute/qualification_unittest.py` loads one exact committed unittest file and derives process exit from `TextTestRunner`.
- `src/ub_execute/qualification_runners.py` supports exact unittest and locked offline Cargo cases. It rejects zero passed tests, failures, and skipped-only results.
- `tests/test_workflow_v2_checks.py:18-28` checks actual exit and zero-test rejection. Its fixture also shows that a child can print a passing unittest summary. New proof checks must test that case as invalid behavioral proof.
- `tests/test_workflow_v2_checks.py:120-146` checks source-change invalidation and recomputation of existing quality policy results.
- `tests/test_workflow_v2_contracts.py` supplies the current temporary-repository fixture and negative schema cases. Reuse its fixture pattern.
- `pyproject.toml:9-16` declares Python 3.11+, no core dependencies, and optional pinned quality tools. It declares no TypeScript or SQL tooling.
- Repository search found no root `package.json`, TypeScript config, lint config, or SQL test runner. It found one SQL fixture: `tests/fixtures/context_app/task_status_dashboard/schema.sql`.

## Existing verification commands

The current Python package uses `unittest` and the standard library. The spec names new test modules. They do not exist at this base revision.

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:tests python3 -m unittest test_workflow_v2_contracts test_workflow_v2_packets test_workflow_v2_state test_workflow_v2_checks
```

The current check adapter accepts explicit `unittest`, `command`, and `quality-suite` formats. Use those only when their declared report matches the check. Do not infer support from a command exit code.

## Planning guidance

The Bog Forge TDD planner v2 requires exact requirement links, verified paths and commands, test-first contracts, explicit baselines, open decisions, and no approval claim. The decision policy treats high-confidence reversible technical choices as agent-selected. It keeps them separate from user-stated requirements. Use it as planning guidance only. Do not create a TaskPack or execute product tests here.

The ASD-STE100 skill applies because this spec defines agent and tool behavior. The draft uses short instructions, active voice, and explicit blockers. The STE lint script can check the final prose. Do not weaken technical meaning to meet a sentence limit.

## Historical curator assignment

These limits applied to the context curator only. The user later authorized direct implementation. The current spec defines that implementation scope. Do not use the old UB execution workflow to authorize development of this tool.

- Do not edit implementation, the frozen core worktree, tests, installed skills, accounts, services, credentials, Keychain, Spark, or global settings.
- Do not run product tests, install tools, spawn agents, or ask the user.
- Own only `.specs/workflow-safeguards/spec.md`, `.specs/workflow-safeguards/context-packet.md`, and `.specs/workflow-safeguards/decisions.json`.
- Keep the feature plan separate from core qualification. This packet does not authorize execution.
