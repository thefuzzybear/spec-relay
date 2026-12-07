# Worktree lifecycle and cleanup

Use one aggregate worktree for each specification. Integrate every accepted task into that checkout.
Task worktrees are temporary resources. A successful implementation is not a reason to retain its task checkout indefinitely.
At specification closeout, retain one aggregate worktree containing all accepted changes.
The repository's main checkout, immutable runtime releases, and unrelated specifications are outside that count.

## Authorization and scope

The user authorizes routine removal of completed, owned task worktrees when all conditions below hold.
This standing authorization does not cover dirty, unmerged, active, foreign, or uncertain worktrees.
It does not authorize deletion of branches, Git objects, canonical history, evidence, databases, or model files.
Spec Relay tool maintenance still requires its separate explicit authorization.
Existing bundles, run identities, ownership, counters, and acceptance rules remain unchanged.

## Plan before dispatch

Name the aggregate checkout in the execution plan and cleanup ledger before creating task worktrees.
Use an existing approved aggregate parent when available.
For new legacy executions, prefer the supported `attached_parent` profile and an authorized on-complete cleanup policy.
The existing cleanup operation retains the borrowed prepared parent.
Do not change an existing saved bundle to select this profile.
Keep journals, sealed evidence, and cleanup records outside temporary task worktrees.
Record each task worktree's spec, task, owner, branch, base SHA, purpose, and cleanup state.
Use existing checked scope boundaries when reusing a task worktree for repairs.
Read-only reviewers should use the accepted snapshot without creating extra writable worktrees.
Do not create another worktree solely for routine checks or review when existing isolation supports them.

## Remove a completed task worktree

Perform cleanup promptly after accepted integration, before dispatching its replacement when practical.
Require every condition:

1. The authoritative run records the task as accepted and integrated.
2. The exact task commit is reachable from the aggregate revision. Verify the complete diff and approved scope.
3. The task owner, reviewers, checks, services, and other writers have finished or released that checkout through supported operations.
4. A current inventory finds no staged, conflicted, modified, unknown untracked, or unexplained ignored files.
5. Required source snapshots, evidence, journals, and recovery material remain readable outside the task checkout.
6. Required archives and retained Git references pass the supported integrity and restore checks.
7. Subsequent acceptance, combined checks, and recovery can operate without the original checkout.
8. The supported cleanup plan identifies this exact owned path, commit, branch, and resource revision.

Acceptance alone and a clean Git status are insufficient proof of eligibility.
Use the supported cleanup operation. Remove the worktree before pruning its stale Git registration.
Never use force removal, recursive deletion, `git clean`, or Git object pruning as a shortcut.
Never delete the aggregate checkout while closing its specification.
Record the removed path, task commit, aggregate commit, archive references, and cleanup result outside the removed checkout.

When an existing runtime requires a live task checkout, retain it until supported cleanup becomes safe.
Record that condition as cleanup pending. Report the missing capability to the user.
Do not bypass retained-evidence gates or implement a tool repair without authorization.

## Close the specification

Complete all existing combined checks, independent reviews, and acceptance walkthroughs on the aggregate revision.
Then finish authorized task-worktree cleanup through the supported lifecycle.
Inspect Git's actual worktree registry and owned filesystem paths.
Confirm that one aggregate worktree remains for this specification and that all accepted task commits are reachable from it.
Report execution acceptance and cleanup completion separately.
Do not report cleanup complete while task worktrees or blocked cleanup resources remain.
A cleanup blocker does not change an existing runtime's acceptance rules or erase its accepted result.

## Historical backlog

Inspect older worktrees individually. Do not infer acceptance or ownership from age, directory names, or branch names.
A clean ancestor is only a review candidate until the other removal conditions are proved.
Preserve dirty and unmerged work and present its exact disposition to the user.
Historical worktrees without creation manifests require a separate reviewed cleanup disposition.
This policy does not authorize a blanket deletion of the existing archive.

## Supported task cleanup

The source implementation supports automatic cleanup after each accepted integration and writer release.
Use V2 parent operations `task_cleanup_configure`, `task_cleanup_track`, and `task_cleanup_release`.
For legacy runs use the separate `task_cleanup_enable` policy and existing `writer_release`.
Read [cleanup operations](../cleanup-operations.md) for exact arguments and preservation rules.
An older installed runtime can lack these additive operations. Check its catalog and recorded release before use.
Source implementation does not authorize deployment or changes to a run's runtime pin.
