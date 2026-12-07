---
name: ub-execute
description: Execute a reviewed specification through native Codex sub-agents, isolated worktrees, UBMode checks, and durable evidence. Use for implementation from an existing spec, including EGM output.
---

# Execute a reviewed specification

Spec Relay release: **0.6.0**.

Context bundle integration is in development. Read [context bundle runtime status](../../docs/context-bundle-runtime.md) before using its planning, retrieval, or walkthrough features. The public `context_bundle_capabilities` tool reports current wiring and unavailable backends. Do not treat contract availability as host authority, an admitted retrieval service, a completed pilot, or release qualification.

Use `context_bundle_validate` for draft inspection only. It does not establish source authority or freeze readiness. Use `context_planning_state` only when the host supplies the configured authority provider. Use the typed planning store methods for authorized transitions. `context_retrieve` requires an injected authorized retriever. Keep existing run tools as the run lifecycle until a configured context-profile adapter is available.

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
Before dispatch, include the task's applicable quality checks, source selection, thresholds, and test commands in that packet.
State which rules come from the saved bundle and which are guidance. Do not change a saved check or threshold.
For Crapper, tell the worker to keep functions focused and test each meaningful branch. The default gate requires each score below 10.
For Dryer, tell the worker to inspect related code before adding similar logic. The default gate rejects duplicate candidates at or above 0.8.
For Mutator, tell the worker to test observable behavior and its important failure cases. The default gate requires a kill for every selected mutation.
Tell the worker to use the configured focused checks during implementation when useful. Run the required full checks on the stable candidate.
Do not add tests solely to satisfy a metric. Do not remove behavior, change scope, or weaken a check to make it pass.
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

1. Call `task_dispatch_ready` before implementation dispatch. Spawn only when `ready` is true. Treat unavailable results as blockers.
2. Call `agent_requirements` with role `implementation` and the task ID.
3. Spawn a native worker with the returned model and `fork_turns: "none"` when supported.
4. Supply its run ID, task ID, state directory, specification references, and this skill path.
5. Call `agent_register` with the actual returned agent ID, requested model, role, target, and reason.
6. Tell the worker to claim the task using that native agent ID.
7. Require the worker to read `task_context` and work only in its assigned worktree.
8. Wait for actual completion before assigning review or integration.

Report a blocker when the host cannot select or access the required model. Do not silently substitute another model.
Record optional reported model information only from its stated source. Do not infer actual execution from a model request.

Before coding escalation, record the observed Luna blocker and why Terra is necessary.
Check the remaining attempt budget before dispatching a Terra replacement. Model escalation does not extend that budget.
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
Continue ordinary review repairs in the same attempt. Submit the repaired candidate and obtain a fresh review.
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

### Recover an exhausted attempt budget

Read `task_dispatch_ready` and `task_context` before requesting another implementation worker.
At an exhausted budget, diagnose the failed premise from the preserved attempts and consolidated review findings.
Use `task_attempt_extend` with the current limit, exact attempt IDs, a bounded increment, authorization reference, and diagnosis.
An extension adds one to three attempts for one pending task. Its total limit cannot exceed 64.
Use existing user authorization when it covers the diagnosed recovery. Do not grant automatic or unlimited retries.
Prior attempts must be abandoned and their checks stopped. Preserve their worktrees and evidence.
The operation preserves the bundle defaults, models, requirements, dependencies, and every acceptance gate.
Read dispatch readiness again before spawning. Do not recreate tasks or runs to evade the attempt limit.

### Complete an evidence-only qualification task

Use `task_qualification_configure` only when approved requirements call for qualification of existing source without implementation changes.
Keep coding tasks on their existing TDD path. Do not convert coding repairs into qualification tasks.
Configure a pending task against its committed milestone manifest and every registered case.
Use supported `unittest` or `cargo_test` runners. The runtime generates their commands and derives results from runner summaries.
Declare exact test paths or Cargo package and features. Cargo runs remain offline and locked, with default features disabled.
Use only approved Cargo caches inside the private state directory. Keep existing credential and Keychain restrictions unchanged.
Read the [qualification contract](references/execution-contract.md#evidence-only-qualification) for configuration fields.

Keep the integration revision unchanged during qualification. Complete qualification before integrating tasks that would change its recorded revision.
Run all existing task checks and every registered case through `check_start`.
Use phase `quality`. Complete source, runtime, environment, and lease checks at their existing boundaries.
Abandoned-attempt results remain historical. Current qualification requires new jobs on the current attempt and runtime.
Skipped, unsupported, empty, failed, or unexecuted cases cannot pass.
The runtime records observed test counts, command and log digests, source identity, runtime identity, and process results.
Reviewers must assess test meaning and complete requirement coverage. Runner summaries do not certify test completeness.

Use readiness, submission, fresh independent review, acceptance, and integration as usual.
This explicit mode requires unchanged source instead of a coding red/green cycle. It does not permit dummy source edits.
Acceptance records evidence completion only. It does not qualify or activate a profile, satisfy full Q-00, or complete the specification.
Keep required combined-revision checks and final review. Recovery tools and amended qualification runs require runtime 0.6.0 or later.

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

## Release completed worktrees

Read [cleanup operations](../../docs/cleanup-operations.md) before enabling cleanup.
For new runs under this user policy, call `task_cleanup_enable` immediately after run creation. Retain the aggregate. Accepted integration and writer release then trigger task cleanup.
The cleanup policy authorizes only resources that meet every supported eligibility check.
Otherwise, present the exact cleanup plan and obtain the required authorization before `cleanup_authorize`.

Check actual native worker and reviewer completion. Stop owned child services and release their leases.
Call `writer_release` for each exact resource revision after those actors finish.
Record generated outputs through `artifact_register` after the producing operation. Do not adopt unknown files by filename pattern.

After each task release, inspect `task_cleanup_status`. Resolve blockers and call `task_cleanup_sweep`. At closeout, finish all existing aggregate gates and require cleanup completion separately. Use `run_recover` after interruption.
Report removed resources, blocked resources, retained branches, and private archive references.
The runtime never removes a borrowed prepared parent or its database. The parent PR workflow owns their retention.

## Evidence limits

The runtime checks recorded state and source fingerprints. Agent IDs are audit labels. They do not authenticate native agent identities. Agents with shell access can bypass tool procedures or edit state. Enforce acceptance through these tools and independent review. Do not describe the runtime as a security sandbox.

Fingerprinting includes tracked files and non-ignored source files. It excludes common untracked build artifacts. Runtime acceptance does not replace browser, service, database, or performance checks required by the spec.
