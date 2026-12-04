# Workflow v2 safeguards

Workflow v2 safeguards are optional. Add `safeguards_profile` to a workflow input to enable them. Inputs without this field keep the current gates and packet shape.

## Profile shape

The profile has these fields:

- `schema`: `workflow-v2-safeguards-profile`
- `version`: `1`
- `profile_id`: a stable profile name
- `profile_revision`: the SHA-256 digest of the profile without this field
- `ruleset_sha256`: the digest of the supported proof rule IDs
- `proof_contracts`: one contract for every requirement
- `progress`: the fixed repeat and candidate limits
- `standards_profiles`: exact language rules, files, and runner checks

Each proof contract links one requirement, one test, and one named unittest case. It binds exact target paths, a fixture, an independent oracle, expected behavior, and a selected fault. The contract names known-good, known-bad, and stale calibration fixtures.

Each standards profile names task IDs, exact paths, rule IDs, current check IDs, and approved exceptions. A TypeScript profile also names an absolute existing TypeScript parser module. A SQL profile names positive and negative fixture cases, row bounds, and a plan requirement.

See [`test_workflow_v2_proofs.py`](../tests/test_workflow_v2_proofs.py) for a working profile fixture. See [`workflow_safeguard_oracles.json`](../tests/fixtures/workflow_safeguard_oracles.json) for independent expected observations. The oracle file is test data. It does not certify arbitrary behavior.

## CLI operations

Resolve the source root from the installed skill path. Set `PYTHONDONTWRITEBYTECODE=1` and add the source root `src` directory to `PYTHONPATH` for each CLI call.

```sh
python3 -m ub_execute.workflow_v2 compile --input INPUT.json --repo-root CALLER_ROOT
python3 -m ub_execute.workflow_v2 task-packet --workflow COMPILED.json --task-id TASK_ID --candidate-revision CANDIDATE_SHA
python3 -m ub_execute.workflow_v2 status --workflow COMPILED.json --state STATE.jsonl
python3 -m ub_execute.workflow_v2 run-check --workflow COMPILED.json --check-id CHECK_ID --repo-root CALLER_ROOT
python3 -m ub_execute.workflow_v2 proof-run --workflow COMPILED.json --contract-id CONTRACT_ID --phase red --repo-root CALLER_ROOT
python3 -m ub_execute.workflow_v2 proof-check --workflow COMPILED.json --evidence PROOFS.json --repo-root CALLER_ROOT
python3 -m ub_execute.workflow_v2 progress-check --workflow COMPILED.json --history HISTORY.json --candidate-cycles 1 --repo-root CALLER_ROOT
python3 -m ub_execute.workflow_v2 standards-check --workflow COMPILED.json --task-id TASK_ID --repo-root CALLER_ROOT --check-evidence CHECKS.json --candidate-cycle 1
python3 -m ub_execute.workflow_v2 transition --workflow COMPILED.json --state STATE.jsonl --expected-head HEAD_SHA --idempotency-key KEY --event EVENT.json
python3 -m ub_execute.workflow_v2 repair-packet --workflow COMPILED.json --task-id TASK_ID --candidate-revision CANDIDATE_SHA --state STATE.jsonl --findings FINDINGS.json
```

The MCP catalog adds `workflow_v2_context`, `workflow_v2_proof_run`, `workflow_v2_proof_check`, `workflow_v2_progress_check`, and `workflow_v2_standards_check`. The context tool returns the compiled input, task packet, and current status.

The proof adapter runs the declared Python unittest command. It records the named case result and target source trace. It rejects import and setup errors, skipped cases, zero runs, stale test files, stale builds, and surviving fault challenges.

The proof checker reports evidence provenance. It does not prove that an arbitrary test matches its requirement. Independent review must check the expected behavior.

The progress guard preserves every event. It detects the same behavioral failure across candidates and strategy labels. It consumes a diagnosis after recovery. It requires a new diagnosis after a later repeated failure.

Python rules use Python's AST. TypeScript rules use the configured TypeScript compiler parser module. SQL cases use an in-memory SQLite database with file access denied and a fixed instruction budget.

The SQL fixture statement count covers fixture queries and the optional plan query. It does not measure application query count. Use the current configured query-count runner to check application behavior.

These records provide cooperative audit evidence. They do not authenticate agents or enforce operating-system write isolation.
