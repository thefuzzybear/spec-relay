# Verification record

The latest verification appears first. Earlier release evidence remains below.

## Partition and sandbox diagnostics, 2026-12-03

The source changes are at `3b6bd37` and `09baf3c`. They are not installed.
The partition reader passed nine focused tests, including corrupt file rejection.
A test-policy Spark baseline contained 9,689 inventory entries. A planner split
the eligible regular files into 23 bounded partitions. One test partition indexed
and queried 2,866 chunks with the user-managed MLX server in 444 seconds. The
server is not qualified, the test policy is not production admission, and the
result does not establish complete repository coverage. Cross-partition queries
and repository-chunk delivery in task packets are not complete.

The ad-hoc XPC canary built and passed its static signature and entitlement
check. With the user's permission, the synthetic canary passed a loopback listener
transfer and one-byte exchange. It denied a new bind and an outbound connection.
The service checked the loopback address and stream socket type and accepted the
test connection. macOS returned `ENOPROTOOPT` for `SO_ACCEPTCONN` on both the
sandboxed and unsandboxed test sockets. The passing build receipt SHA-256 is
`ab9ba49cb027e20aad1d87eefd1c0d0fbae3be83c3c0d3f7fa806db938aec985`;
the launch result SHA-256 is
`cc14414c7695c08a9de58cc2a37e3440b784870eedb4c084013c15a4e04ab692`.
The canary does not authenticate callers or include an engine. Model qualification,
the Spark application walkthrough, and installation remain open.

A full regression run executed 1,018 tests in 783 seconds. It failed with one
Chrome fixture error and 35 skips. Chrome closed its isolated pipe; the cleanup
then received a process permission error. A separate rerun skipped because Chrome
could not initialize its renderer sandbox under the network sandbox. The browser
gate remains open. The private full-run log SHA-256 is
`6c0980bd827acd19a703653e5135f6230b9ec20d7eeec5090d578901cb7856fa`.
The run began before the lease-test timing correction and the added corruption
test. Those two tests passed separately after the changes.

The native browser cleanup now checks that its process group is absent before
it reports success. If graceful shutdown times out, it sends a kill signal only
to the owned `Popen` leader and checks the group again. `Popen.kill()` uses a
PID, not an identity-bound macOS process handle. A narrow PID-reuse race remains.
If the group remains or cannot be checked, cleanup fails and retains the handle.

The later isolated regression run executed 1,042 tests with no failures and 36 skips. It used
separate temporary lease storage and a Git ceiling for the test fixtures. The
log SHA-256 is `f30ca8a2284bd459bd028f781c6c8ff808153f4a682b4980c9fa7bcc018a0099`.
This run preceded the final browser cleanup change. Five focused cleanup tests
passed after that change. The native Chrome capture remained skipped because
its renderer sandbox could not initialize under the network sandbox. Three
separate Docker browser fixture tests passed. The PostgreSQL suite passed 68
tests against an owned disposable database with separate lease storage. Vendor
tests passed 146 Crapper, 80 Dryer, and 76 Mutator cases with the pinned local
grammar cache and Babashka binary. These results do not complete model or Spark
application qualification.
The vendor input manifest SHA-256 is
`0029a33bfbc704bbcbd6c15c861f803cd4787651c91819e3b42dfab20ee72bf3`.

## Local MLX and repository diagnostics, 2026-12-03

These diagnostics do not qualify the engine or complete the release gates.
They used the user-managed server and a test capture policy.

The local reference comparison used 64 synthetic inputs based on eight patterns.
The pinned FP32 reference and the running MLX server returned 768-dimensional vectors.
The minimum cosine was 0.9997283650. The maximum component difference was 0.0029140264.
The maximum norm error was 0.0000000690. The comparison did not cover all Q-03 cases.
An input with 1,600 tokens returned HTTP 200. An input with 1,601 tokens returned HTTP 400.
The reference-comparison script SHA-256 is `fc85a922f154461dd6dbedf01109ab7400d0593fe810fff63f95a721e468b1ae`.
Its private log SHA-256 is `45bcec8d751f8af4117db608f774af28b231da664e841dd6f7c2a815724a6a2c`.
The boundary-test script SHA-256 is `a72e3c4ce8ba65e9e8ed63e7b4fc40deb9a7bd55b63e5997c85cd0107e032859`.
Its private log SHA-256 is `b2164b35e0f46838291f44ff751af7596f1c031c815b70018e3577532f81fd86`.

A repository capture and readback retained 264 tracked file artifacts.
It used a test policy, not a signed host admission.
The Git head was `7dc54f71f265f103e926e5baf35059847ae10339` with a local skill edit.
The baseline SHA-256 was `ba48c61c7d3b8690b1e2fc03562679444a0290d952e321df1897d79953116cb0`.
The captured tree SHA-256 was `067127bc185d03d04eebf2586993c0a6773bcdb6eea825ee6aeff6b439134dda`.
The inventory had 498 entries, including excluded entries. The default source limit is 256.
Ninety-two tracked text files exceed the default 12,000-character document limit.
The source loader does not split files into independently authorized chunks.
Full-repository indexing and the Spark pilot therefore remain unverified.

## Version 0.6.0 bounded recovery and qualification

Date: 2026-11-13. Platform: macOS, Python 3.14, disposable PostgreSQL.

The complete runtime suite passed 284 tests and 52 subtests without skips.
The 26 recovery cases cover bounded retry extensions, stale requests, dispatch blockers, audit consistency, and legacy coding gates.
They also cover current qualification evidence, source revision binding, exact case selection, and independent review before unchanged-source integration.
Actual unittest and offline Cargo cases exercised runtime-generated commands and observed test summaries.
Regression cases reject caller-authored success commands, nested duplicate test files, skipped tests, empty results, and stale evidence.
All 47 existing catalog definitions remain unchanged. Three new tools append to the catalog.
The 33 new recovery and qualification functions score below CRAP 10 with fresh branch coverage. The maximum score is 8.125.
Independent review requested Luna. Material findings received repairs and regression coverage.
The skill validator and instruction linter passed. The disposable PostgreSQL container stopped after validation.

New recovery records require runtime 0.6.0 or later. Existing execution defaults remain unchanged.
Evidence completion does not promote profiles or satisfy full host qualification. Existing access restrictions remain authoritative.

## Version 0.5.1 task scope recovery

Date: 2026-11-12. Platform: macOS, Python 3.14, disposable PostgreSQL.

The complete runtime suite passed 258 tests and 27 subtests without skips.
The 17 scope cases cover candidate preservation, legacy records, fresh evidence, review invalidation, exact paths, and stale concurrent amendments.
They also cover dependency ordering, ownership conflicts, live command locks, terminal states, parent readiness, and schema boundaries.
The new tool appends to the unchanged 46-entry catalog. A frozen digest checks every existing tool definition.
The generic CLI exercises a real amendment against a disposable run.
All 13 new scope functions score below CRAP 10 with fresh branch coverage. The maximum score is 6.1667.
Independent review requested Luna and found no material defect in the implementation or recovery instructions.
The skill validator and instruction linter passed. The disposable PostgreSQL container stopped after the checks.

Amended runs require runtime 0.5.1 or later. Unamended runs retain their existing contracts and record shapes.
Authorization references remain cooperative audit claims. They do not authenticate caller identity or user approval.
No active bundle or candidate received an automatic amendment during release validation.

## Version 0.5.0 workflow coordination candidate

Date: 2026-11-12. This candidate is not yet installed.

The four optional APIs append to the previous 42 catalog entries.
The 27 focused cases passed. They check exact catalog compatibility, phase timing, restarted clocks, historical endpoints, and read-only status.
It also checks dependency and review gates, changed source evidence, repeated-input matching, and batch partial failures.
Real disposable workflows retain their red-to-green behavior tests and public review gates.
A real attached-parent case checks a live integration lease while the workspace remains ready.
Status preserves that lease and returns a blocker before the existing integration gate rejects the operation.
A shared dependency lease remains visible without a false integration blocker.

The candidate vendor suites passed 146 Crapper tests, 80 Dryer tests, and 76 Mutator tests.
All new workflow functions score below CRAP 10 with focused branch coverage.
The orchestrator owns the final full runtime and disposable PostgreSQL check after integration.
Prior analyzer benchmarks remain applicable because the analyzer source does not change.
Workflow reports do not claim model generation time or a measured full-workflow speedup.


## Version 0.4.0 runtime efficiency and Luna defaults

Date: 2026-11-12. Platform: macOS, Python 3.14.

This release adds shared Mutator baselines, explicit per-source test commands, and compatible killed-mutant caching.
It adds single-pass Crapper analysis, bounded Dryer comparisons, combined source and test scans, and database read transactions.
Detached checks record preflight, command, and postflight timings. Public tool calls retain start and finish records.

New runs use GPT-6 Luna for coding and task, schema, and final reviews.
Reviewers retain separate native IDs and fresh contexts. Stored runs retain their saved model assignments.
This release retained explicit coding escalation. See the current [model policy](model-policy.md) for permitted models.

The final runtime suite passed 168 tests and five subtests. It skipped ten PostgreSQL cases without a disposable database DSN.
All 33 focused policy, MCP, and CLI tests also passed.
Dryer passed 80 vendor tests. All 95 selected Mutator, performance, quality integration, and worker tests passed.
The [performance review](workflow-performance.md) records reproducible component benchmarks and their limits.
This release does not claim a full-runtime mutation score or a measured full-workflow speedup.

Package metadata, runtime imports, MCP initialization, and the workflow skill identify version 0.4.0.
Restart the MCP server to load the updated runtime and default models.

## Version 0.3.0 native model policy verification

Date: 2026-11-10. Platform: macOS, Python 3.14, PostgreSQL 16.

All 172 runtime tests passed with the disposable PostgreSQL test configuration enabled.
The focused policy suite contains 27 cases.
Two integration cases directly used that server. The PostgreSQL-gated class contains ten cases, including inherited parent checks.
No feature or staging database supplied test data.

Focused policy cases exercise fixed role defaults, unknown models, registration, persistence, provenance, target staleness, and review independence.
They also exercise paused runs, idempotent registration, legacy task shapes, explicit escalation, preserved worktrees, and the attempt limit.
Independent review reproduced and fixed native ID model changes and asymmetric coding/review role assignment.

A disposable native-agent exercise requested Luna for implementation and the historical review model for independent task and final reviews.
The worker recorded expected red assertions, passed four behavior tests, and submitted its candidate.
The run retained requested models and left observed models unknown. The host supplied no observed-model metadata.

Crapper measured all 378 runtime functions below CRAP 10 with fresh coverage.
Dryer found no structural duplicate candidates at similarity 0.8 or higher.
Mutation checks killed all 41 selected sites in the new model-policy module. This release does not claim a full-runtime mutation score.
The skill validator, documentation linter, and MCP initialization and catalog checks passed.

Model assignment remains cooperative. Native dispatch belongs to Codex. Supplied IDs and metadata do not independently authenticate model execution.
Stored runs without the new policy retain legacy behavior. New runs require the role assignments.

## Version 0.2.0 lifecycle verification

Date: 2026-11-06. Platform: macOS, Python 3.14, PostgreSQL 16.

All 145 runtime tests passed with the PostgreSQL test configuration enabled.
Two integration cases directly used a disposable PostgreSQL server.
The PostgreSQL-gated class contains ten cases, including inherited parent checks.
No feature or staging database supplied test data.
The offline suite skips those ten tests when `UB_PARENT_TEST_ADMIN_DSN` is absent.

Seventeen combined lifecycle tests exercise the public Runtime operations.
They cover parent integration, child source resolution, private environments, service leases, schema-only tasks, and stale evidence.
They also check schema staging recovery, exact artifact registration, cleanup leases, private restoration, and parent retention.
A supervisor regression checks cleanup dispatch after controller release.
Queued checks reject lost or changed lease ownership. Completed evidence requires a saved dispatch and result verification receipt.

Cleanup tests preserve ignored secrets, binary data, symlink targets, extended attributes, empty directories, executable modes, and timestamps.
They reject hidden index flags, unknown files, stale plans, unsupported metadata, and foreign resources.
Process-death tests check interrupted removal and exact generated-file recovery.
Archive tests reject valid foreign archives, retained-record mismatches, malformed manifests, and truncated tar data.

The PostgreSQL tests check worker role restrictions and inherited owner hazards.
They also check schema fingerprint changes for row security, policies, views, triggers, and sequences.
Separate tests reject conflicting coordinator URLs and a stale baseline before privileged dispatch.
Shared data generations invalidate evidence across local state stores.
Node tests bind the actual executable, version, and repository declarations to dependency evidence and child refresh.

Crapper measured 363 runtime functions below CRAP 10.
Dryer found no duplicate candidates at similarity 0.8 or higher.
The behavior tests killed every selected mutant in the shared-lease and process-lock scopes.
Mutation checks use selected source files. This release does not claim a full-runtime mutation score.

Native independent reviews found defects in cleanup recovery, archive binding, lease ownership, connection settings, and schema fingerprints.
Each defect received a focused regression and a checked fix before acceptance.

The skill validator and documentation linter passed.
The parent capability remains cooperative because native agents share operating system access.
A separate sandbox or credential broker must enforce hard isolation.
Cross-store schema adoption remains an explicit reconciliation step.
Archives and branches have no automatic expiry.

## Independent native-agent exercise

The skill-creator forward test used a disposable pricing repository. One native worker implemented two dependent tasks. Fresh native reviewers assessed each candidate and the combined result.

The run completed on an integration branch. The original fixture branch retained its initial commit.

- Seven behavior tests passed.
- Crapper reported 100% coverage and CRAP 1 for both functions.
- Dryer reported no duplicate candidates in the configured combined scope.
- Mutator killed all three selected pricing mutants.
- Fresh CLI processes retained usable detached check jobs.
- Runtime gates rejected a dependency claim, acceptance without review, completion before integration, and completion without final review.

The exercise exposed a generated-artifact cleanliness defect and a missing optional-field default. Both defects received fixes and regression tests. A later process-recovery change required `ps`, which the sandbox denied. Kernel file locks replaced that dependency. Successful retries preserved the earlier failed jobs.


## Runtime and adapters

All 49 runtime regression tests passed. They check concurrency, TDD evidence, stale source, changed tests, runtime provenance, review binding, detached processes, and recovery. They also check MCP messages, App Server transport, installer idempotency, and continuation limits.

Crapper measured 121 runtime functions below CRAP 10. Dryer found no runtime duplicate candidates at similarity 0.8 or higher. A separate mutation test killed all four selected process-lock mutants.

The vendored compatibility suite passed 301 tests. One test requires the absent Babashka executable and did not run. That test checks EDN interoperability. The JSON adapters do not depend on Babashka.

The skill validator passed. The new instructions and documentation passed the STE linter without violations. The pinned upstream principles retain their original wording.

## Continuation boundary

The installed Codex App Server passed a real initialization handshake. The supervisor transport and continuation policy passed offline tests. The installed server's exported schema includes the required thread, turn, and Goal methods.

An unattended desktop resumption exercise did not run. Native Goal continuation remains the first execution path. The optional supervisor requires an existing thread ID and an active controller process.

## Automatic task cleanup, 2026-12-08

Final verification: 52 tests passed. The new cases cover two sequential task checkouts, final aggregate checks, complete archive restoration, concurrent sweeps, active command locks, dirty work, stale aggregates, and malformed V2 policy records.
The real adopted V2 fixture uses the generic parent action API. It preserves every frozen gate and its original acceptance record after checkout removal and restart. Final snapshot creation also succeeds.
The 1,744-case runtime run had no unresolved failures after targeted permission-correct reruns and corrected test expectations. Initial logs and every rerun remain preserved.
The environment could not initialize Chrome's renderer under the required network sandbox; that browser test remains skipped. Other historical opt-in tests keep their existing conditions. No live application walkthrough or model qualification is claimed for this maintenance change.
All 20 disposable PostgreSQL tests passed. Crapper passed 146 tests, Dryer passed 80, and Mutator passed 76.
A direct catalog comparison confirms that all 109 preceding definitions remain unchanged, with three cleanup tools appended. Both workflow skill copies and the legacy skill validate.
Read [cleanup operations](cleanup-operations.md) and [the V2 parent operations](workflow-v2-parent.md#automatic-task-cleanup) for activation.
The private evidence manifest is `.state/task-cleanup-validation-20261208/manifest.json` in the consolidated source checkout.
The installed default release remains unchanged. Implementation does not grant deployment authority.
