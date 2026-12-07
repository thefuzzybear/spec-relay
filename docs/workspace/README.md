# Spec Relay workspace

Start here: `/Users/fuzzybear/backkr-coding/spec-relay`.

This directory contains the tool source, installed runtime, exact releases, environment, evidence, and preserved history.
Feature implementation remains paused. This consolidation does not accept or resume a run.

| Location | Purpose |
| --- | --- |
| `source/` | The current development checkout. Use only for explicitly authorized tool maintenance. |
| `repository/` | Shared Git storage, the legacy main checkout, and its preserved private state. |
| `bin/workflow-v2` | The default CLI for the installed release recorded below. |
| `runtime/` | Installed launchers, model profile, MCP state, and installation records. |
| `releases/<SHA>/` | Exact release directories. Keep their contents unchanged. |
| `skills/` | The discoverable workflow skill and the safeguards instructions. |
| `plans/` | Links to specifications, source designs, and the preserved earlier planning draft. |
| `evidence/geo-recovery/` | GEO handoff, `result.json`, `before.json`, `prepare.json`, and source-span receipts. |
| `evidence/tool-validation/` | Existing tool validation records from the current source checkout. |
| `runs/` | Links to application-owned GEO and Newton journals. Their original locations remain authoritative. |
| `environment/` | Links to the existing Python environment, parser cache, and local embedding engine. |
| `history/legacy-state/` | Preserved historical runs, worktrees, model assets, and qualification records. |
| `archive/` | Older tool checkouts, rollout records, and planning reviews. See `pending-work.md` for unmerged edits. |
| `management/consolidation-20261208/` | Before/after inventories, file hashes, moves, and verification results. |

Read [the maintenance authority policy](tool-change-policy.md) before proposing a tool change.
Application agents must pause an affected spec and report a tool blocker. They cannot authorize their own repair.
Read [the workspace rules](AGENTS.md) before authorized maintenance.
Read [the task worktree lifecycle](worktree-cleanup-policy.md) for temporary checkout removal and aggregate retention.
Read [the pending work list](pending-work.md) before selecting work from an older branch.
Read [the location registry](locations.json) for exact component identities.

## Runtime identities

The installed default is `c8601f627083789a895c301f37171392622af5df`.
The previous default `02ee0a24242f26ec00ee49d186026126eb280a5c` remains available for rollback and explicit saved pins.
The tested recovery candidate remains `dcb106cb80d44b03fcfd690d2c34b95cf91e2f8b`.
The development branch is `spec-relay/consolidated`.
It includes that candidate and this workspace documentation.
Deployment of the tested source was explicitly authorized after consolidation. Exact saved release pins remain authoritative.

Use `bin/workflow-v2` for a run that uses the installed default.
Use `releases/<SHA>/workflow-v2` when an existing run has an explicit qualified recovery pin.
Keep that pin consistent for status, proofs, checks, and transitions.
The project MCP configuration uses the installed release and enables all 26 V2 workflow tools. Legacy MCP configuration remains unchanged.
Deployment checks passed MCP initialization, ping, tool discovery, tool invocation, and the 768-dimension local embedding probe.
An existing loaded chat can retain an earlier tool catalog until its MCP connection is refreshed.
The live chat refresh remains pending because native app automation is blocked and no running app-server control socket is available.
Use the app's MCP reconnect control to finish that step. The updated default CLI is available immediately.
An app restart is not required for CLI execution. Use one exact release for an existing run after its audited rebind.
The combined release includes the EAW receipt fix, native contract amendments, and the efficiency tools.
Read [the EAW recovery procedure](../workflow-v2-eaw-recovery.md) before a runtime rebind.

## Preserved paths and application boundaries

Old tool paths are compatibility links to this workspace.
Saved journals, interpreter entry points, and the existing MLX process can still use those paths.
Keep these links while saved contracts depend on them.
No historical bundle, journal, report, or proof snapshot was rewritten during consolidation.

GEO and Newton application code remains in the application repositories.
The `runs/` links provide navigation without moving their Git roots or changing task ownership.
Earlier application pilots are linked through `history/application-pilots/`.
One older tool checkout under `.codex/worktrees` remains externally managed. The archive contains a link to it.
The consolidation did not modify files outside the project directory.

The local embedding service remains user-managed on `127.0.0.1:18080`.
Its existing environment and model files were moved intact with compatibility paths.
No model was downloaded and no service restart was required.
