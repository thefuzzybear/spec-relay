---
name: ub-execute
description: Execute a reviewed specification through native Codex sub-agents, isolated worktrees, UBMode checks, and durable evidence. Use for implementation from an existing spec, including EGM output.
---

# Execute a reviewed specification

Spec Relay release: **0.5.1**.

Use this skill to implement an existing specification. Use EGM separately when the user needs to create or revise the specification.

Read [UBMode principles](references/ub-principles.md). Apply Make it Work, Make it Right, and Practice to each task.

## Choose the smallest execution process

Use this sequence: plan, implement, review, repair, check, and deliver.
Keep one implementation owner for each coherent change, including its tests, documentation, and release metadata.
Do not create separate tasks solely for files, modules, or process stages.
Split work when a real prerequisite or an independently testable deliverable justifies another owner.
Compare the expected time saving with the extra dispatch, review, and integration work.
Available agent slots do not create a reason to split work.

Define acceptance criteria, ownership, required checks, and delivery boundaries before dispatch.
Keep that scope unchanged during implementation.
Record additional improvements for later unless they block correctness, required acceptance, or an explicit user instruction.
Do not add another audit, benchmark, or smoke run without a requirement or a specific unresolved risk.

Apply task grouping when planning new runs.
Keep existing runs within their saved contracts and model policies.
Do not recreate a run solely to apply this guidance.

## Establish the run

1. Read the specification, repository instructions, and saved project preferences.
2. Inspect the repository before selecting commands or implementation boundaries.
3. Read [the execution contract](references/execution-contract.md).
4. Check the repository's current base commit with every configured final check. Record existing failures before task planning.
5. Build an execution bundle from the reviewed spec and recorded decisions. Include a prerequisite task for any base failure that the run must repair.
6. Group each coherent change under one owner. Define shared interfaces and true prerequisites before splitting independent deliverables.
7. Set `max_parallel_tasks` for useful independent work within host and environment capacity. One worker is appropriate for one coherent change.
8. Call `plan_validate`. Check that the repository still has the recorded base commit. Then call `run_create`.

Use the connected `ub-execute` MCP tools. If they are unavailable, use `scripts/ub.py` through the installed interpreter. The CLI exposes identical operations:

```text
<python> <skill>/scripts/ub.py --state <state-directory> call <tool> --args-file <arguments.json>
```

Use `tools` to inspect argument schemas. The runtime source and interpreter paths appear in the installation receipt.

The bundle must preserve requirements, constraints, decisions, unresolved findings, and the authorized delivery outcome. Resolve material ambiguity before implementing dependent work. Continue independent work when possible. Do not invent product decisions or mark an incomplete EGM review as ready.

## Use a prepared parent

When execution starts in a prepared feature worktree, read [parent workspace operations](../../docs/workspace-operations.md).
Attach that worktree with `workspace_attach`. Select `attached_parent` in the bundle and use the returned workspace ID.

Children borrow the parent's dependencies and restricted database credential. Run checks through `check_start` to use the generated environment and leases.
Configure each tool's outputs and caches inside its child. Require an adapter before checks can write into borrowed dependencies.
Keep schema pushes and dependency installation with the parent coordinator. Do not run the repository's environment preparation command for each child.

For schema-only proposals, use role `schema_review` and the proposal ID with the same native dispatch and registration procedure.
Apply reviewed proposals through the coordinator CLI before affected database checks.
Reconcile clean child branches with the updated parent, then call `workspace_refresh`. Preserve dirty work for reconciliation.

Register owned child services before dependent checks. Stop them through the repository workflow before `service_release`.
Check that child HTTP checks exercise child code. Restart a registered server after its source changes.

## Orchestrate native sub-agents

Act as the orchestrator. Explicitly spawn native sub-agents for bounded implementation tasks and independent reviews. Use the host's available spawn, message, wait, and interruption tools. Do not simulate independent agents in the main context.

Keep the main context focused on requirements, decisions, task dependencies, and results. Store detailed evidence through the runtime. Record shell actions and their reasons with `action_record`. The other runtime tools record their own completed operations.

Give each worker one complete task packet before implementation starts.
Include acceptance criteria, ownership, baseline evidence, check commands, runtime location, and completion conditions.
Let that worker complete the change and prepare the review evidence.
Avoid intermediate handoffs for routine implementation decisions.
Use helpers only when independent work can reduce elapsed time without duplicate ownership or repeated analysis.
Do not create another orchestration layer for a bounded task.

Read [native model policy](../../docs/model-policy.md) before dispatch.
New runs require `gpt-6-luna` for coding and all task, schema, and final reviews.
Use Luna for detailed specifications. Task size or complexity alone does not justify escalation.
Use `gpt-6.1-terra` only when a documented Luna blocker requires a more capable coding model.
Keep the orchestrator's selected model.
For stored legacy runs, preserve their original dispatch instructions. Skip the new registration and escalation operations.
Never dispatch a model outside Luna and Terra. Report a blocker if a saved policy requires another model.

Keep a live ready queue. Start as many independent ready tasks as `max_parallel_tasks` allows. After each task integrates, recalculate the ready queue and start newly unblocked work. Do not wait for unrelated active tasks to finish. The runtime integrates accepted tasks one at a time.

For each ready task:

1. Call `agent_requirements` with role `implementation` and the task ID.
2. Spawn a native worker with the returned model and `fork_turns: "none"` when supported.
3. Supply its run ID, task ID, state directory, specification references, and this skill path.
4. Call `agent_register` with the actual returned agent ID, requested model, role, target, and reason.
5. Tell the worker to claim the task using that native agent ID.
6. Require the worker to read `task_context` and work only in its assigned worktree.
7. Wait for actual completion before assigning review or integration.

Report a blocker when the host cannot select or access the required model. Do not silently substitute another model.
Record optional reported model information only from its stated source. Do not infer actual execution from a model request.

Before coding escalation, record the observed Luna blocker and why Terra is necessary.
Stop the native worker and its owned services before `task_abandon`.
Call `task_escalate` for the pending task with the orchestrator ID and a specific reason.
Read the new requirements. Spawn and register a new Terra worker, then claim a new attempt.
Preserve prior worktrees. Require current checks and fresh review. Escalation does not reset the attempt limit.

Workers must not spawn additional implementation workers. Limit concurrent workers to the host capacity and run policy. Assign dependent tasks after their dependencies integrate. Assign independent tasks in parallel when their contracts permit it. Keep concurrent tasks on disjoint files and isolated mutable resources. Serialize tasks that need the same file, database state, or service.

Follow the target repository's instructions for staging, app servers, ports, and databases. The runtime creates Git worktrees. Use the repository's tools to start and stop its services.

## Worker procedure

1. Claim the task with `task_claim`.
2. Read `task_context`, the spec snapshot, and applicable `AGENTS.md` files.
3. Add or change a behavior test within the assigned test paths.
4. Call `check_start` with phase `red` and the configured test check ID.
5. Inspect the completed job through `job_status`.
6. If the assertion fails for the intended reason, record that reason with `red_confirm`.
7. Implement the smallest sufficient change.
8. Run the same test check with phase `green`.
9. Refactor and resolve configured quality checks using phase `quality`.
10. Stage only assigned source and test changes. Commit them in small ordered commits.
11. Call `task_submit`.

Define behavior tests before implementation where practical.
Complete discovered test cases before the final green check.
Repeat the red-to-green cycle when tests change. Existing tests and smoke tests remain required where relevant. Do not change tests to manufacture a passing result.

Use the bundle's recorded TDD exception only when an honest automated test is impractical. Preserve the reason and require independent assessment of the alternative evidence.

Checks return job IDs. Inspect bounded log tails while a job runs. Missing dependencies, timeouts, invalid reports, and unsupported checks do not count as passing evidence.

Use focused tests during implementation and repair.
Complete code, tests, documentation, and metadata before the final verification pass.
Run required full checks on the stable combined candidate.
Repeat a check when a change invalidates its evidence, a failure needs diagnosis, or a specific concern remains unresolved.
Do not repeat a completed check solely because another agent takes responsibility.
Preserve every configured check and runtime freshness requirement.
Schedule benchmarks after the candidate is stable.
Keep source files unchanged during each benchmark series.
Choose polling intervals that match the expected job duration.
Increase the interval after unchanged status responses.

## Review and integrate

Call `agent_requirements` with role `task_review` and the submitted attempt ID.
Spawn a reviewer with the model returned by `agent_requirements` and a fresh context. Use `fork_turns: "none"` when supported.
Register its actual native ID and returned requirements through `agent_register` before `review_record`.
Supply the spec references, task packet, candidate revision, and evidence.
Do not supply the worker's conversation or private reasoning. Do not reuse review agents for changed targets.
Keep each native ID on one model. Use separate IDs for coding and review roles.

Require the reviewer to inspect behavior, test quality, TDD explanations or exceptions, scope, and current evidence. A reviewer must return concrete findings or an acceptance reason. Record the result with `review_record` using its actual native agent ID.

Use one reviewer for each completed task candidate.
Ask that reviewer to complete the relevant review pass and return all observed material findings together.
Stop the review early only when a missing prerequisite prevents reliable review of the remaining work.
Keep task review focused on the declared acceptance criteria and affected behavior.
Record unrelated improvements separately.

Return the consolidated findings to the existing implementation owner.
Repair related findings together before another submission.
Do not abandon an attempt solely because an ordinary review requests an in-scope correction.
After a candidate change, obtain current checks, submission, and a fresh independent review.
Give the fresh reviewer the prior findings and current evidence.
Focus the follow-up review on those findings, changed areas, and their effects on the requirements.
Do not repeat unchanged analysis without a concrete reason.

Call `task_accept` only after the latest review accepts the candidate. Integrate accepted tasks with `task_integrate`. Preserve conflicts and consult the repository's integration workflow. Use `run_recover` and `integration_reconcile` after an interrupted integration.

Run configured final checks against the combined integration worktree. Use role `final_review` and the run ID to dispatch and register a fresh reviewer with the returned model against the spec.
Record its findings with `run_review_record`. Call `run_complete` only after every requirement has current evidence.

Keep the runtime-required final review.
Use it to assess combined behavior, cross-task interactions, and requirement coverage.
Use current accepted task evidence without duplicating unchanged task reviews.

Completion produces an integration branch. Perform a push, PR, merge, or deployment only within the user's authorization and repository workflow. Upstream UBMode's main-line instruction does not override those boundaries.

## Continue and recover

Continue through all available tasks during an active execution request. If the user explicitly requests a Codex Goal, use the host's Goal tools. Define success as runtime completion plus the authorized delivery outcome. Do not infer permission to create a Goal from ordinary work.

For automatic continuation through a separate controller, read [supervisor operation](references/supervisor.md). Use one continuation owner per run. A supervisor and an active Goal must not dispatch concurrent turns.

After an interruption, call `run_recover`. Inspect native agents and preserved worktrees before resuming. A task claim does not prove that its agent remains alive. Stop a previous worker before abandoning its attempt. A replacement receives a new worktree.

After two approaches fail at the same gate, record their shared premise and reconsider it. Use the attempt limit to prevent repeated replacement without diagnosis. Preserve unresolved decisions and request only the input needed to continue.

Stop a repair loop after two cycles repeat the same cause, including cycles within one attempt.
Record the shared premise and change the implementation approach before further edits or dispatch.
Change a task contract or dependency only through the supported workflow and existing authorization.
Preserve useful work and current evidence.
Do not replace a worker simply to repeat the same approach.

### Recover a task with incomplete file scope

Use `task_scope_amend` when approved task requirements need files outside the saved task scope.
Read `task_context` and identify the exact additional files before amendment.
Use existing user or reviewed-spec authorization. Request input only when the work would expand the approved requirements.
Stop candidate edits and reviews. Finish or cancel task checks and reconcile their workers before amendment.
Keep the same run, task, attempt, owner, and worktree.
Call `task_scope_amend` with the current `expected_scope`, added `paths`, orchestrator ID, authorization reference, and reason.
Add exact file paths. Do not use directories, patterns, or direct state edits.
The tool rejects unordered ownership conflicts. Existing dependencies must order any shared ownership.
After a conflict, resolve task ownership through the approved planning process. Do not invent dependencies to pass the gate.
Read the updated `task_context`. Complete the candidate before starting fresh required checks.
Use `task_readiness`, resubmit, and obtain a fresh independent review before acceptance and integration.
Prior checks and reviews remain in the audit history. They do not satisfy the amended scope.
An unchanged test set can retain its valid red evidence. A current green check remains required.
Do not abandon the attempt or restart the run solely to repair scope.
Runs with scope amendments require runtime 0.5.1 or later.

Honor user pauses and cancellations. Report completion, a failure that needs action, or a material decision. Avoid repeated updates when the state does not change.

## Use optional workflow coordination

Inspect the runtime catalog before using these APIs.
When available, use `workflow_activity` to record explicit phase starts and finishes.
Finish with the returned activity ID. Do not include private reasoning in the reason.
Use `workflow_report` for measured intervals, historical estimates, and unknown gaps.
Use `workflow_status` for one task's current evidence and next guarded action.
Status advice does not replace the mutation tool's checks.

Use `coordination_batch` for 1 to 20 allowed coordination calls.
The batch invokes each public tool in order.
It stops at the first failure and preserves completed results.
Inspect the failed index and snapshot before selecting the next action.
Never replay completed operations automatically.
Native agent creation stays with the host.
If these APIs are absent, use the existing individual calls.

## Explain elapsed time

Use existing runtime events, check timings, and available host records before adding measurement work.
Separate implementation, review, repair, checks, and time between handoffs when the records support that distinction.
Report unmeasured intervals as unknown.
Do not infer model generation time from tool timings or unexplained gaps.
Do not explain total elapsed time from MCP service time alone.

Keep detailed logs and evidence in the task packet or evidence files.
Use concise progress updates required by the host.
Report completed milestones, blockers, material decisions, and the next verification step.
Do not narrate routine tool calls or agent routing.

## Release completed worktrees

Read [cleanup operations](../../docs/cleanup-operations.md) before enabling cleanup.
Include an authorized `cleanup_policy` only when the user's instructions permit completed managed worktree removal.
Otherwise, present the exact cleanup plan and obtain the required authorization before `cleanup_authorize`.

Check actual native worker and reviewer completion. Stop owned child services and release their leases.
Call `writer_release` for each exact resource revision after those actors finish.
Record generated outputs through `artifact_register` after the producing operation. Do not adopt unknown files by filename pattern.

After `run_complete`, inspect the separate cleanup result. Use `cleanup_status` or `run_recover` to continue unfinished cleanup.
Report removed resources, blocked resources, retained branches, and private archive references.
The runtime never removes a borrowed prepared parent or its database. The parent PR workflow owns their retention.

## Evidence limits

The runtime checks recorded state and source fingerprints. Agent IDs are audit labels. They do not authenticate native agent identities. Agents with shell access can bypass tool procedures or edit state. Enforce acceptance through these tools and independent review. Do not describe the runtime as a security sandbox.

Fingerprinting includes tracked files and non-ignored source files. It excludes common untracked build artifacts. Runtime acceptance does not replace browser, service, database, or performance checks required by the spec.
