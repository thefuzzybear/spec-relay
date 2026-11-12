# UB Execute runtime performance review

Date: 2026-11-12. Scope: the execution framework and every public tool.

## Measurements and limits

The local state has service timings for eight public tool names. Other tools remain unmeasured. Existing check records include command execution and validation. Native agent generation and approval waits need host records.

The benchmark compares the working code with commit `90588d7ef401895a259d210cb048b4bf47a7a896`. Results are medians of five local repetitions. Synthetic results do not predict full workflow speedups.

| Workload | Before | After | Speedup |
| --- | ---: | ---: | ---: |
| Dryer: 500 forms, threshold 0.8 | 1040.66 ms | 149.56 ms | 6.96× |
| Crapper: 100 files, 2,000 functions | 102.34 ms | 52.11 ms | 1.96× |
| Source and test fingerprints: UB repository | 44.60 ms | 27.89 ms | 1.60× |

## Changes applied

- Crapper parses each file once for coverage validation and score calculation.
- Dryer rejects pairs whose maximum possible score is below the threshold. Jaccard scoring avoids a union allocation.
- Source and test fingerprints share one file scan and content read. Digest byte formats remain compatible.
- Run status, events, task context, and timing reports use read transactions. They do not claim the database writer lock.
- Events and tool timings have indexes for run filtering and ordered reads.
- Detached jobs record start, finish, and duration for preflight, command execution, and postflight.
- Earlier Mutator changes share baselines, support per-source test commands, and cache compatible killed mutants. The worker limit remains two until database isolation exists.

## Public tool inventory

Every catalog tool appears below. Shared improvements apply where a tool calls the changed component. Unmeasured tools have no latency claim.

| Tool | Calls | Median service time | Cost and action |
| --- | ---: | ---: | --- |
| `agent_requirements` | 0 | Unmeasured | Read and check. Four status readers now use read transactions. |
| `agent_register` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `task_escalate` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `workspace_attach` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `workspace_context` | 0 | Unmeasured | Read and check. Four status readers now use read transactions. |
| `workspace_refresh` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `schema_change_request` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `schema_review` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `cleanup_plan` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `cleanup_authorize` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `cleanup_apply` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `cleanup_status` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `cleanup_restore` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `writer_release` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `artifact_register` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `service_register` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `service_release` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `action_record` | 5 | 3.18 ms | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `plan_validate` | 0 | Unmeasured | Read and check. Four status readers now use read transactions. |
| `run_create` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `run_status` | 2 | 2.10 ms | Read and check. Four status readers now use read transactions. |
| `run_events` | 0 | Unmeasured | Read and check. Four status readers now use read transactions. |
| `run_control` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `task_claim` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `task_context` | 3 | 75.68 ms | Read and check. Four status readers now use read transactions. |
| `check_start` | 9 | 1200.63 ms | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `job_status` | 16 | 2.64 ms | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `job_cancel` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `red_confirm` | 2 | 188.26 ms | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `task_submit` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `review_record` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `task_accept` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `task_integrate` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `task_abandon` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `run_recover` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `run_complete` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `integration_reconcile` | 0 | Unmeasured | Git, files, databases, or external services. Preserve ownership and recovery checks. |
| `run_review_record` | 0 | Unmeasured | State, evidence, or process validation. Shared scan improvements apply at check creation and task evidence validation. |
| `tool_timing_report` | 0 | Unmeasured | Read and check. Four status readers now use read transactions. |

## Largest accumulated check costs

These records include validation and command execution. Counts include retries and failures. They identify priorities, not avoidable waste.

| Check | Kind | Runs | Median | Total |
| --- | --- | ---: | ---: | ---: |
| `P03-mutator` | mutator | 18 | 2470.60 s | 620.6 min |
| `typecheck` | command | 279 | 29.13 s | 166.6 min |
| `P06-mutator` | mutator | 26 | 92.15 s | 99.2 min |
| `root_typecheck` | command | 113 | 29.20 s | 65.9 min |
| `strict-typecheck` | command | 60 | 36.60 s | 50.3 min |
| `P04-mutator` | mutator | 13 | 182.33 s | 48.8 min |
| `P03-tests` | test | 81 | 33.21 s | 41.1 min |
| `P02-mutator` | mutator | 6 | 265.35 s | 37.4 min |
| `P07-mutator` | mutator | 26 | 75.00 s | 33.1 min |
| `repo_check` | command | 14 | 127.56 s | 30.2 min |
| `P08-mutator` | mutator | 16 | 110.48 s | 25.9 min |
| `lint` | command | 22 | 61.81 s | 24.2 min |

## Remaining work

1. Collect representative timings for each unmeasured public tool. Use job phase records to distinguish command cost from validation cost.
2. Configure focused Mutator commands in execution bundles. Without the per-source map, Mutator uses the full fallback command.
3. Measure package checks for types and lint. Keep required full-project checks on the combined revision.
4. Implement and check isolated worker databases before benchmarking more Mutator workers.
5. Measure agent generation and approval waits through host records. Public tool timings do not measure those delays.

Acceptance evidence must remain current for source, test, runtime, and environment changes. Preserve lease, recovery, and independent review checks.

## Reproduce

Run `.venv/bin/python scripts/benchmark_runtime.py --baseline 90588d7ef401895a259d210cb048b4bf47a7a896 --repeats 5` from this repository. The script checks result equivalence before timing. It uses temporary synthetic files and repository reads. It does not contact live services.

## Verification

The runtime suite passed 167 tests and five subtests. The suite skipped ten PostgreSQL tests because they require a disposable database DSN. Dryer passed 80 vendor tests. A follow-up run passed all 95 selected Mutator, performance, quality integration, and worker tests after the compatibility correction. Compilation and diff whitespace checks passed.
