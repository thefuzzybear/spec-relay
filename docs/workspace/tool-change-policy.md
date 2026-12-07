# Spec Relay maintenance authority

Application agents may use Spec Relay. They must not repair or change it without explicit user authorization for that maintenance task.
General approval to implement, finish, unblock, or review an application specification does not authorize tool maintenance.
An orchestrator, reviewer, sub-agent, or generated task cannot grant this authorization.
This boundary applies through canonical paths, compatibility links, copied files, and temporary directories.

## Protected components

Protect Spec Relay source, tests, skills, documentation, releases, launchers, MCP configuration, and environment configuration.
Protect its dependencies, parser cache configuration, embedding service configuration, and compatibility links.
Do not create a tool fork, repair checkout, patched runtime copy, executable wrapper, or monkey patch to avoid this boundary.
Do not modify permissions, install dependencies, restart services, or change a run's release pin as a tool workaround.
Existing user authorization for a specific release pin remains valid. Preserve that pin.

## When a tool change appears necessary

1. Pause implementation and new dispatch for the affected specification.
2. Preserve the original input, owner, journal, evidence, counters, budgets, and current release pin.
3. Use bounded read-only diagnosis to identify the blocker. Do not enter a repeated retry loop.
4. Save a checkpoint through an existing supported operation, or an application-owned checkpoint file when no operation exists.
5. Report the blocker to the user and wait for their disposition before continuing the affected specification.

The report must identify:

- The specification, task, run, original owner, and journal location.
- The exact runtime SHA, CLI or MCP operation, and failed gate.
- The expected result, actual result, and smallest available reproduction.
- Evidence paths and hashes. Exclude credentials and unrestricted command output.
- Why approved application-scope work cannot resolve the blocker.
- The proposed maintenance scope and which work remains paused.

A proposal may describe a change. It must not implement the change or create a patched tool copy.
Do not change acceptance criteria, remove a contract, substitute a runner, reset history, or claim completion to bypass the blocker.
Do not invent a pause API or edit journal records directly.
Independent application work may continue only when its own approved scope and gates permit it.

## Normal execution remains permitted

Use the approved installed or pinned runtime through its documented CLI and MCP operations.
Those operations may write ordinary run state, logs, evidence, and generated index or cache data as designed.
This permission does not allow manual changes to protected components or evidence.
Application-owned verifier edits require their own approved task scope. They cannot conceal a tool repair.

## Authorized maintenance

After the user explicitly authorizes a bounded Spec Relay maintenance task, use the consolidated `source/` checkout.
Preserve existing changes and validation gates. Keep release directories immutable.
Implementation authorization does not authorize deployment, a default-runtime change, or unrelated maintenance.
Agents must apply this policy to every delegated task.

These instructions define agent authority. They are not an operating-system access-control boundary.
