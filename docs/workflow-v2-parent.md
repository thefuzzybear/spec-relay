# Approved package execution

These additive commands connect an approved Bog Forge package to bounded V2 child workflows.
They do not change preceding commands, tool definitions, or saved child journals.
The parent stores cooperative local audit records. It does not authenticate the user or attest model identity.

## Admit the original package

Use `package-compile --package-dir ABSOLUTE_PACKAGE --repo-root ABSOLUTE_REPOSITORY --options OPTIONS_JSON`.
The options contain the original approval, host authority receipt, finite policy, and exact baseline.
Compilation hashes the package bytes and checks requirements, scope, dependencies, and acceptance links.
It does not grant product dispatch or certify execution readiness.
Preserve the compiled output as the parent admission input.

Use `parent-action --state-dir ABSOLUTE_PRIVATE_DIRECTORY --operation create --request REQUEST_JSON`.
The request contains `package`, which is the complete compiler output.
Exact retries preserve the original graph, package, owner records, counters, and events.
An incompatible request fails.

The approved policy contains a dispatch ceiling and host-assignment ceiling for every canonical task.
An optional integration ref names a dedicated ref that no working tree checks out.
The final acceptance contract names exact combined checks and permitted output directories.
Do not use a task branch as the integration ref.

## Prepare and dispatch a child

1. Claim a dependency-ready task through the parent `claim` operation.
   If preparation needs missing paths, use `scaffold_planned` before preparation.
   Supply `task_id`, `owner`, `fence`, `repository_root`, and `paths`.
   Each path must have status `planned` in the approved task and be absent.
   The operation creates audited empty files and adds Git intent-to-add entries.
   It does not create tests, implement behavior, or satisfy an acceptance gate.
   An exact retry can recover unchanged empty files from its durable intent.
2. Prepare the exact bounded input through the existing `prepare` command.
3. Resolve all preparation blockers. Retain successful dense retrieval as discovery evidence only.
4. Read every unsupported parser span through `source-span`.
5. Adopt the profile with the actual owner and original journal head.
6. Obtain an independent requirement-to-oracle contract review.
7. Register the original compiled workflow through `register_prepared`.
8. Dispatch through the parent `dispatch` operation.

The registration request contains `task_id`, `child_id`, `workflow`, `state_path`, `owner`, `contract_review`, and `source_reads`.
Use the original compiled workflow. Do not register the derived effective workflow as its replacement.
The parent checks exact requirement statements and task scope.
It rechecks current adoption, retrieval, source spans, and ownership before dispatch.

The contract review identifies the task, original owner, independent reviewer, profile revision, requirement hashes, and approved proof contracts.
The review must approve the mapping from requirement text to oracle observations.
An implementation test alone cannot establish the intended behavior.

The parent dispatch reserves one implementation assignment.
Use `reserve_call` before each additional implementation assignment or independent review assignment.
The request identifies the task, unique call key, role, agent, requested model, and resource reservation.
Repeat a key only for an identical retry.
Optional token, cost, and time ceilings require explicit conservative host reservations.
Unknown measurements remain unknown.

## Seal and integrate

Use the original V2 proof, check, standards, review, and transition commands for child work.
Keep all nine adopted gates. Keep the required application walkthrough.
If a native runner needs omitted setup files, use the separate `native-proof-bound` command.
Supply exact tracked support files through `--support-inputs`.
Keep the original workflow, runner, cases, and journal.
Use the same support files for red, green, known-good, and known-bad phases.
The verifier must reject changed support files and inconsistent phase bindings.
An import or collection error is not a semantic red result.
Commit only the task's permitted source paths.

Use the parent `integrate` operation with the exact task claim, child commit, and expected integration commit.
The operation creates the actual combined Git candidate before acceptance.
It captures the source and explicit evidence references in a private frozen snapshot.
It verifies the original journal against that snapshot without replacing its workflow identity or history.
If combined inputs invalidate evidence, collect fresh evidence through the original child workflow.
Do not change a gate or substitute an observational status response.
An incomplete snapshot remains provisional. It cannot bind the child or authorize acceptance.
Fresh evidence creates a new snapshot. A changed candidate creates another immutable integration intent.

The ref update uses an expected-old comparison.
A successful verification record is durable before the ref comparison.
A retry reuses that exact record after a lost response.
The parent publishes the child binding after the verified commit reaches the approved ref.
It cannot replace an accepted candidate or move the ref backwards.
Later changes to the owner's working copy do not change accepted Git objects.

Source snapshots enforce command writes through the local sandbox.
Declared build outputs use separate private output directories.
Source, evidence records, and dependencies remain subject to their content checks.
The sandbox prevents network access for these verification commands.
It does not prevent a same-user editor from changing audit records outside the command.

## Recover and finish

Mark an uncertain dispatch through `mark_uncertain`.
Keep its path locks until trusted reconciliation establishes completion or local quiescence.
This runtime cannot prove implementation-worker quiescence from a completed check receipt.
Failed-quiescent and not-dispatched recovery retain their locks until a trusted host adapter can prove the exact dispatch ended.
Current verified integration evidence can still establish completed recovery.
Do not reuse a stored PID to terminate an unrelated process after restart.

Retry a reconciled failure only after a classified diagnosis and changed strategy.
Preserve the original owner, dispatch count, claim history, and child journals.
An exhausted ceiling remains a blocker.
Use `recovery-authorize --workflow ORIGINAL_COMPILED --state ORIGINAL_JOURNAL --request REQUEST_JSON` for a second diagnosed recovery.
It requires the original workflow, state path, expected head, owner, and orchestrator identities.
Supply the existing policy reference, fresh diagnosis references, findings, and an idempotency key.
The operation verifies the prior recovery and preserves the same approved policy.
It cannot exceed four repairs or five candidate cycles.
Version 1 authorizations retain their preceding single-increment behavior.
An exact retry returns the original acknowledgment, including after later journal events.

After every canonical task passes, create the registered `final_snapshot`.
Run every approved combined check through `final_check`.
Run the application walkthrough on the served candidate build.
Retain private artifacts for every canonical acceptance criterion.
Collect five distinct Luna reviews before the distinct Terra challenge.
Bind reviews to the source commit, source digest, check receipts, and walkthrough evidence digest.
Each reviewer must inspect the criterion artifacts and record the observation source.
Record requested model, reported model, report source, and reported cost separately.
Submit these records through `finalize`.
The parent checks them again before reporting full acceptance.
`parent-status` opens the database read-only and checks saved final acceptance.
Focused tests or accepted child counts do not establish full specification completion.

## Automatic task cleanup

For new parent runs, use the additive `parent-action` cleanup operations:

1. Call `task_cleanup_configure` once with `aggregate_worktree` and `reason`. Use a separate registered branch worktree in the same repository. Its branch must differ from the integration ref. Keep the parent state outside all task checkouts.
2. After `register_prepared`, call `task_cleanup_track` with the current `task_id`, `owner`, `fence`, and `child_id`. Record ownership before `dispatch`. Configured parents reject dispatch without this manifest.
3. Complete every original proof, check, review, walkthrough, and integration gate. Integration can advance the aggregate with a clean fast-forward. It never resets local edits.
4. Wait for the task owner, reviewers, and checks to finish. Stop owned services. Call `task_cleanup_release` with the same claim fields, plus `agent_id` and `reason`. This declaration records release; it does not stop processes.
5. Register exact generated files with `task_cleanup_artifacts` after their producing operation. Supply the current claim fields, `paths`, and `reason`. Unknown files and changed registered bytes block removal. Never adopt files by a filename pattern.
6. Cleanup starts automatically when accepted integration and writer release both exist. Use `task_cleanup_status` with an empty request to inspect it. Use `task_cleanup_sweep` with an empty request to retry after resolving a blocker.

These operations use the existing generic CLI and MCP parent action. Preserve the original parent directory, child journal, owner, fence, counters, and runtime pin.
The cleanup bridge records policy, ownership, release, archives, and jobs in private parent state. It does not replace acceptance evidence.
Before each removal it rechecks the current accepted claim, frozen evidence, aggregate identity, commit reachability, child inventory, releases, and cleanup lease.
It verifies a complete archive and Git bundle through restoration before ordinary Git worktree removal. Branches remain retained.

Check `cleanup_complete` separately from spec acceptance. It requires every parent task accepted, every prepared child tracked, every tracked checkout removed, all cleanup jobs settled, and the aggregate present.
Dirty, abandoned, superseded, unmerged, unknown, or active checkouts remain preserved and can prevent cleanup completion. Resolve their disposition separately. Do not force removal.
An existing run without this policy keeps its original behavior. Do not reconstruct historical ownership or change a saved run silently.
