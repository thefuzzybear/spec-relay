# Safeguards validation

Base source: `c9f69fa02dd4ba6f6827057afe55f7f523724f3b`.
The containing Git commit versions the implementation, decisions, instructions, and tests.

## Execution method

The user stopped the old UB execution workflow for this development.
One native Luna owner implemented the changes directly.
One independent Luna reviewer checked the source.
The root resolved findings through source inspection and focused behavioral tests.
No legacy run, claim, submission, attempt extension, or implementation approval gate managed this work.

## Final checks

| Check | Result |
|---|---|
| Workflow v2, safeguards, and real MCP transport | 95 tests passed, no skips |
| Existing CLI, MCP, quality suite, workflow control, and model policy | 74 tests passed, no skips |
| Both skill package validators | Passed |
| Changed source and workflow module syntax | 11 modules parsed |
| Documentation STE lint | No hard violations |
| Git whitespace check | Passed |

The final test runs used the existing project virtual environment. No dependencies were installed.

## Verified behavior

- The original 90 MCP definitions match the frozen catalog exactly. Five new tools follow those definitions.
- Inputs without the optional profile retain the original gates, packet fields, and command-report rejection.
- A real stdio MCP subprocess returns compiled context, task instructions, and current blockers.
- The proof adapter executes the declared supported Python unittest command. It records the actual invocation and target trace.
- Red, green, known-good, and isolated killed-fault evidence must agree on the frozen test and profile.
- Always-pass tests, mocked targets, import failures, stale evidence, and surviving faults block proof.
- An uncaught target exception can be semantic red. A caught target exception cannot turn a later import error into semantic red.
- Repeated behavioral failures remain detectable across comment edits, candidate hashes, and strategy labels.
- Recovery needs a fresh independent diagnosis. An earlier recovery cannot clear a later repeated failure.
- Required Python and TypeScript safety rules cannot disappear from a profile. Existing TypeScript, lint, and typecheck tools run in disposable fixtures.
- SQL fixtures use bound values, authorization cases, bounded work, and optional plans. External database access is denied.
- SQL schema and data sources affect candidate identity. Fixture statement counts do not claim application query counts.
- Task and repair packets include applicable proof contracts and code standards before worker handoff.
- A guarded lifecycle reaches completion with explicit test review artifacts. Later source changes invalidate its evidence.

The lifecycle test uses simulated reviewer reports. It does not represent a live approved application run.

## Review dispositions

The independent review identified three material defects.

1. Proof receipts claimed a command that the adapter did not execute. The adapter now runs the declared supported command and records its invocation.
2. Profiles could omit required safety rules. Validation now requires the language's mandatory rule set.
3. SQL reports described fixture executions as application query counts. Reports now separate these counts and require current repository query-count evidence.

Additional integration tests exposed ignored standards reports and stale SQL fixture identities. The implementation now handles both cases.

## Scope and limits

This release provides local cooperative audit records. It does not authenticate agents or prevent a local account from editing evidence.
Independent review must assess the meaning and coverage of tests.
The proof adapter supports Python unittest. Unsupported wrappers and runners block proof.
TypeScript needs configured tools. SQL application behavior needs repository checks beyond the in-memory fixture adapter.
Application acceptance still requires the existing running-app walkthrough and current build evidence.
These checks do not guarantee that a model cannot stall.

The installed runtime, global skills, host services, Keychain, Spark, and Backkr source remain unchanged.
No latency or cost improvement is claimed without a measured application run.

## Fixture identities

- Independent oracle: `f0c335976894b0cebfeecaa70cecdbd8cce24e457e155074127aa546639bbb4a`.
- Original MCP catalog: `2752ac418b5b43011957efed780ce1a0266a529080b9f18cafe826fed9958adc`.
