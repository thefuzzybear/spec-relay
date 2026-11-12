# Execution bundle version 1

The agent derives the bundle from a reviewed specification. Python checks the structure and dependency graph. Python does not infer requirements from prose.

Use absolute paths for `spec` and `repository`. Use repository-relative paths for task scope and test paths. Each requirement needs an ID and observable text. Each task needs requirement references, acceptance criteria, dependencies, scope, test paths, and check IDs.

```json
{
  "version": 1,
  "spec": "/absolute/project/spec.md",
  "repository": "/absolute/project",
  "readiness": {"status": "ready", "open_findings": []},
  "requirements": [{"id": "REQ-1", "text": "Add two integers."}],
  "decisions": ["Use the existing integer representation."],
  "constraints": ["Preserve existing public interfaces."],
  "checks": {
    "unit": {
      "kind": "test",
      "argv": ["{python}", "-m", "unittest", "discover", "-s", "tests"],
      "timeout_seconds": 300
    }
  },
  "tasks": [{
    "id": "addition",
    "title": "Add two integers",
    "requirements": ["REQ-1"],
    "acceptance": ["Adding 2 and 3 returns 5."],
    "depends_on": [],
    "scope": ["src/calc.py", "tests/"],
    "test_paths": ["tests/"],
    "checks": ["unit"]
  }],
  "final_checks": ["unit"]
}
```

The example uses only a unit check. Configure quality checks and end-to-end checks required by the target repository. Available check kinds are `test`, `command`, `crapper`, `dryer`, and `mutator`.

## Baseline and task graph

Before `plan_validate` and `run_create`, check that every configured final check passed on the exact base commit. Reuse current evidence when its commit matches. Otherwise, run the checks once and record the commit and results in the execution plan.

If a required check already fails on the base commit, identify the cause before you create the run. Add a prerequisite task when the run must repair the failing behavior. Keep baseline failures separate from failures caused by a task. Do not hide a baseline failure by weakening a required final check.

Design the task graph around coherent changes:

- Keep one owner for each change that can be implemented, tested, reviewed, and integrated together.
- Include that change's documentation and metadata in its ownership.
- Do not split tasks solely by file, module, or execution stage.
- Split independent deliverables when the expected saving exceeds the extra dispatch, review, and integration work.
- Use `depends_on` only for a real prerequisite. Do not use it to impose phase order, task number order, or review order.
- Define shared types, service contracts, and data ownership before you split work that must use them.
- Give concurrent tasks separate file ownership. If two tasks need the same file, serialize them or add a small prerequisite task that establishes their shared contract.
- Serialize tasks that write to the same database state or service. Allow read-only checks to run together when their environment supports it.
- Keep each task complete enough to test, review, and integrate on its own.

Estimate the dependency graph's critical path during intake.
Include dispatch, review, repair, and integration work in that estimate.
State which tasks can run in parallel and why.
Set `max_parallel_tasks` for useful independent work within host and environment capacity.
Use one worker for one coherent change.
Do not create more tasks to fill available agent slots.

Define acceptance criteria, ownership, required checks, and delivery boundaries before dispatch.
Record optional improvements separately unless they block correctness or required acceptance.
Honor explicit user changes through the supported workflow.
Keep existing runs within their saved contracts.
Do not recreate an existing run solely to change task grouping.

The runtime permits independent tasks to use isolated worktrees at the same integration revision. It integrates accepted tasks one at a time. After each integration, recompute the ready tasks and dispatch newly unblocked work without waiting for unrelated active tasks to finish. A task becomes ready only after every declared dependency integrates.

Keep task checks focused on the task's behavior and changed package. Put full-project checks in `final_checks`. Run a full check on a task only when its change needs that result. The combined revision must still pass every final check before run completion.

Complete code, tests, documentation, and metadata before final checks and benchmarks.
Keep the candidate unchanged during each benchmark series.
Repeat checks when evidence becomes stale, a failure needs diagnosis, or a specific concern remains unresolved.
Do not repeat valid checks solely because responsibility changes between agents.
Preserve all configured checks, evidence rules, and independent review gates.

Collect all observed material findings in each task review.
Return them to the same implementation owner for a consolidated repair.
Use a fresh reviewer after candidate changes, as required by the runtime.
Focus that review on prior findings, changed areas, and requirement impact.
Use the final review for combined behavior and requirement coverage.

The runtime executes argument vectors without a shell. `{python}`, `{worktree}`, and `{artifacts}` expand only when they occupy a complete argument. Use the target project's interpreter when its dependencies differ from the runtime interpreter.

For a quality check, execute the installed launcher with `quality`. Supply `--tool`, `--root`, and `--paths`. Crapper and Mutator require `--coverage-json`, a JSON array of command argument vectors. Those commands must regenerate every report named in `--coverage-files`. Mutator accepts `--test-json` as the fallback test command. To select a relevant subset for each source file, pass `--test-plan-json` as an object from every selected repository-relative source path to its test command argument vector. The map must cover all selected source files. Mutator reuses a killed mutation only when the full source tree, that file's test command, and the worker count match. It reruns survivors. Mutator allows at most two workers until each worker has an isolated test database. Do not benchmark a higher worker count against a shared test database.

Example arguments for a Crapper adapter:

```json
["/absolute/ub-execute/.venv/bin/python", "/absolute/ub-execute/skills/ub-execute/scripts/ub.py", "quality", "--tool", "crapper", "--root", "{worktree}", "--paths", "src/", "--coverage-json", "[[\"/absolute/project-python\",\"-m\",\"coverage\",\"run\",\"-m\",\"unittest\",\"discover\",\"-s\",\"tests\"],[\"/absolute/project-python\",\"-m\",\"coverage\",\"lcov\",\"-o\",\"coverage/lcov.info\"]]"]
```

Configure meaningful scopes. Dryer compares the supplied source tree, so include relevant existing code when checking new duplication. All reported duplicate candidates at or above 0.8 fail the default policy. Crapper requires a score below 10. Mutator requires executed kills for every selected site. Unsupported scopes and unresolved equivalent mutants require a policy decision. Workers must not silently omit required checks.

An optional task `tdd_exception` records why an honest automated behavior test is impractical. Such a task still needs passing configured checks and independent review. Use this exception only when the spec or task plan justifies it.

`max_attempts` defaults to three. `max_parallel_tasks` defaults to two. Configure these values during intake.
Use the audited recovery operations below for supported task-specific amendments. Other requirement or policy changes require a new bundle and run.
Existing worktrees remain available for deliberate reuse.

Standalone execution preserves the original branch and integrates into a runtime branch. Attached execution integrates into the prepared parent branch. Each final check must pass against the current combined source. A final review must cover every requirement before completion.

The append-only event record contains completed operations and their reasons. It is an operational audit record. It is not a tamper-proof record of every shell action.


## Optional workspace and cleanup policy

Use `workspace_mode: "attached_parent"` with the `workspace_id` returned by `workspace_attach`.
Set `repository` to the prepared parent root. Standalone mode remains the default.
See [parent operations](../../../docs/workspace-operations.md) for private configuration, schema proposals, services, and environment generations.

Each check can declare `environment_dependencies`: `source`, `dependencies`, `database`, `data`, or `http`.
Use an empty list only for checks that do not depend on the shared environment.
Attached checks otherwise depend on the prepared dependencies and configured database.

Use `cleanup_policy: {"authorized": true, "on_complete": true}` when the user authorizes automatic completed worktree cleanup.
The orchestrator must also release actual native writers, reviewers, and owned services for each exact resource revision.
See [cleanup operations](../../../docs/cleanup-operations.md) for preservation, authorization, and restoration.
Existing runs without creation manifests remain protected.


## Native model policy

New bundles receive this default policy when `model_policy` is absent:

```json
{
  "implementation": "gpt-6-luna",
  "task_review": "gpt-6-luna",
  "schema_review": "gpt-6-luna",
  "final_review": "gpt-6-luna"
}
```

An explicit `model_policy` must preserve these role defaults. Unknown fields and model substitutions fail validation.
The orchestrator keeps its selected model. The MCP does not select that model.

Call `agent_requirements` before native dispatch. Register the returned native agent ID and exact requested model with `agent_register`.
Claims and reviews require an assignment for their current target. Changed review targets require a fresh native reviewer.
A registration records a request. It does not authenticate native identity or establish the actual model.
Optional model reports retain their source and reference. Missing host information stays unknown.

`task_escalate` changes one pending coding task from Luna to Terra with an explicit reason.
The replacement uses `gpt-6.1-terra`. Record the observed Luna blocker and why Terra is necessary.
Task size or complexity alone does not justify escalation.
Stop and abandon any active attempt before escalation. The replacement receives a new worktree and must produce current evidence.
Escalation preserves prior attempts and the attempt limit. Reviews remain on Luna.

Stored runs without `model_policy` retain legacy behavior. Create a new run to require model assignments.
Read [native model operations](../../../docs/model-policy.md) for dispatch, provenance, and unavailable-model handling.

## Audited task scope amendments

Runtime 0.5.1 adds `task_scope_amend(run_id, task_id, paths, expected_scope, orchestrator_id, authorization, reason)`.
The generic CLI exposes the same operation. Existing tool definitions remain unchanged.
`paths` contains additional exact repository-relative file paths. `expected_scope` must equal the current task scope, including its order.
The authorization reference identifies existing user or reviewed-spec approval. It is a cooperative audit claim, not authenticated permission.
The operation cannot change requirements, acceptance criteria, checks, test paths, dependencies, models, or attempt limits.

The run must be active, with no cleanup lease, pending schema staging, or integration intent.
The parent environment must remain ready. The target task must be pending, running, submitted, or accepted.
Finish or cancel task checks and reconcile surviving workers before amendment.
Added paths cannot escape the worktree, identify directories, contain patterns, or repeat existing scope.
Another task can share an added path only when the existing dependency graph orders both tasks.
The operation does not transfer ownership or change dependencies.

The transaction records the authorization, actor, prior scope, added paths, effective scope, revision, and candidate commit.
It preserves the original bundle snapshot and all jobs, reviews, attempts, worktrees, and commits.
`task_context` returns the effective scope. The saved bundle remains the original planning record.
Submitted or accepted candidates return to running status on the same attempt.
Each amendment requires new passing task checks and a new independent review after resubmission.
Review assignments and passing jobs from earlier scope revisions cannot satisfy the new revision.
Existing red evidence can remain valid when its test fingerprint still matches.
Submission, acceptance, schema, integration, environment, lease, and final validation gates remain authoritative.

Concurrent requests use `expected_scope` to prevent lost updates. A stale request fails without changing task state.
Read `task_context` after a stale request or uncertain response. Inspect `run_events` for `task_scope_amended` before retrying.
The audit record identifies runtime 0.5.1 as the minimum supported runtime for amended runs.
Do not resume an amended run on an older runtime. Unamended runs retain their existing record shapes and behavior.

## Bounded attempt recovery

Runtime 0.6.0 adds `task_attempt_extend` and the read-only `task_dispatch_ready` operation.
Both operations use the generic CLI. Existing tool definitions remain unchanged.
Dispatch readiness returns `ready`, `blockers`, `required_model`, and an `attempt_budget` with used, limit, and remaining counts.
It checks pending state, dependencies, concurrency, model availability, run state, schema staging, integration, and parent readiness.
The result is advisory. Claims recheck their authoritative gates. Inspect it before native dispatch and model escalation.
Proceed only when `ready` is true. An unavailable or malformed preflight result blocks dispatch.

`task_attempt_extend` requires `run_id`, `task_id`, `additional_attempts`, `expected_limit`, `expected_attempts`, `orchestrator_id`, `authorization`, `diagnosis`, and `reason`.
The task must be pending with an exhausted budget. All prior attempts must be abandoned, with no surviving check commands.
The active-run, cleanup, schema, integration, and parent environment gates apply.
Each extension adds one to three attempts. The total cannot exceed 64.
Expected limit and attempt IDs must match current state. Stale or concurrent duplicate requests fail without another extension.
The transaction saves the previous limit, new limit, prior attempts, authorization claim, actor, and failed-premise diagnosis.
The original bundle and all historical attempts remain unchanged. Only the selected task receives the additional budget.
Models, scope, dependencies, checks, TDD, independent review, and final gates remain unchanged.

## Evidence-only qualification

`task_qualification_configure` requires `run_id`, `task_id`, `config`, `expected_attempts`, `orchestrator_id`, `authorization`, and `reason`.
Use it for a pending task whose approved requirements require qualification of existing source.
All previous attempts must be abandoned with their checks stopped. Existing requirements and acceptance criteria remain authoritative.
For an authorized configuration refresh, supply `expected_qualification` with the current revision from `task_context`.
The operation preserves the prior audit record and creates a new revision. A stale configuration reference fails without changes.
The operation does not extend an exhausted budget. Use a separate authorized attempt extension when required.

The configuration contains `manifest`, `milestone`, and `cases`.
`manifest` identifies a committed repository-relative JSON file with `milestones`, each containing an `id` and `cases` list.
The configuration must include every registered case exactly once. It cannot omit a difficult case or invent a passing result.
Each case selects a supported test runner. Arbitrary command arguments and child-authored success reports are not accepted.

```json
{
  "manifest": "qualification/manifest.json",
  "milestone": "Q-00",
  "cases": {
    "contracts": {
      "runner": "cargo_test",
      "package": "spec-relay",
      "features": ["qualification-core"],
      "timeout_seconds": 3600
    }
  }
}
```

This shortened example applies only when the selected milestone registers `contracts` as its sole case.
Cargo runners require `tests/<case>.rs`. The runtime selects that exact target with offline and locked execution.
It disables default features and runs tests serially. Explicit features must match the reviewed qualification plan.
For Python, use `runner: "unittest"` and `test_path: "tests/test_<case>.py"`.
The runtime loads only that exact committed test file through its unittest runner.
Both runners accept `timeout_seconds` and optional existing `environment_dependencies` categories.
Optional `cargo_home` and `cargo_target_dir` paths must remain inside the private runtime state directory.

The operation retains existing checks and adds one check per case, visible through `task_context`.
Use phase `quality` with `check_start`. Each current job binds the registered command, case, source, runtime, and environment evidence.
The worker derives test counts from actual runner summaries and retains command, output, and error digests.
Failed commands, zero tests, ignored tests, skipped tests, unsupported runners, and malformed summaries cannot pass.
Independent review must still assess test meaning, approved access, and complete requirement coverage.
Authorization references remain cooperative audit claims. They do not authenticate identity or confer additional execution permissions.

The configuration records its integration revision. A changed revision requires an authorized configuration refresh before dispatch.
The candidate must remain clean and equal the current integration revision and source fingerprint.
The committed manifest must match its recorded digest. Source changes and stale integration revisions block qualification.
This explicit mode replaces the source-change and red/green requirements only for the configured qualification task.
All original passing checks, freshness checks, leases, independent reviews, submission, acceptance, and final validation remain required.
Results from abandoned attempts cannot satisfy a current attempt. Runtime changes require current jobs.
Integration rechecks qualification evidence and independent review before recording completion without source commits.
The original bundle, prior attempts, and profile files remain unchanged. Evidence completion does not promote or qualify a profile.
The complete specification and full host qualification retain their separate acceptance gates.
