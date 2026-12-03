# Spec Relay

Current release: **0.6.0**. See the [verification record](docs/verification.md) for release checks and limits.

Turn a reviewed specification into tested commits with native Codex sub-agents and a local Python MCP runtime.

Spec Relay builds on a fork of [Robert C. Martin’s UBMode](https://github.com/unclebob/ub-mode). It adds a Codex skill, durable execution state, and structured adapters for Crapper, Dryer, and Mutator. The skill and MCP server use the name `ub-execute`.

The global skill directs implementation and fresh-context review. The runtime preserves task ownership, worktrees, check jobs, source fingerprints, and an ordered event record.

## Install

Use Python 3.11 or later on macOS or Linux. Keep this checkout at its installed location.

```sh
git clone https://github.com/thefuzzybear/spec-relay.git
cd spec-relay
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/python scripts/install.py
.venv/bin/python scripts/install.py --apply
```

The installer first prints its plan. `--apply` creates a global skill symlink and registers the STDIO MCP server through `codex mcp add`. It preserves existing unrelated configuration. It refuses to replace an unrelated skill or server with the same name.

Restart Codex or start a fresh session to discover the skill and tools. Invoke:

```text
Use $ub-execute to implement /absolute/path/to/reviewed-spec.md in this repository.
```

For native Goal continuation, explicitly request a Goal in the invocation. For bounded App Server continuation, read the skill's [supervisor instructions](skills/ub-execute/references/supervisor.md).

Try the [first run guide](docs/quickstart.md) on a disposable repository.

## Execution

The agent reads the spec and repository instructions. It builds a version 1 execution bundle, checks its structure, and creates a run. Each requirement maps to tasks and acceptance criteria.

New runs assign `gpt-6-luna` to coding and all task, schema, and final reviews.
The orchestrator keeps its selected model. Explicit coding escalation can assign a replacement Terra worker with a recorded reason.
Read [native model policy](docs/model-policy.md) for assignment, provenance, and unavailable-model handling.

Each worker owns a separate worktree. It records a failing behavior test, implements the behavior, refactors, runs configured checks, and commits the candidate. A fresh reviewer evaluates the candidate and evidence. The runtime accepts current evidence and integrates accepted tasks in dependency order.

Final checks run against the combined branch. A final reviewer must address every requirement. Standalone completion returns the integration branch. Attached execution integrates into the prepared parent feature branch. Repository instructions govern later pushes, pull requests, merges, and deployments.

Read the [execution contract](skills/ub-execute/references/execution-contract.md) for bundle fields and check configuration. The agent constructs this bundle. The runtime does not infer requirements from prose.

```sh
.venv/bin/python -m ub_execute tools
.venv/bin/python -m ub_execute --state /absolute/state call plan_validate --args-file arguments.json
.venv/bin/python -m ub_execute --state /absolute/state serve
```

The default state directory is `.state` in this checkout. All clients must use the same state directory for a run. Check jobs run in detached processes and retain full logs outside the source tree. Runtime and MCP restarts do not discard their state.

The runtime records start time, finish time, duration, and outcome for each public tool call. Use `tool_timing_report` to compare tools or inspect one run. It does not store tool arguments. Detached check jobs also retain their own start and finish times. Tool timing excludes MCP transport and native model generation.

Intake snapshots the spec and optional `review_artifacts`. Check evidence records the repository fingerprint and the runtime source fingerprint. Runtime updates require new passing checks. Workers record shell actions and reasons with `action_record`.

See the [runtime performance review](docs/workflow-performance.md) for the complete tool inventory, component benchmarks, and remaining measurements.

## Quality tools

Pinned upstream sources and licenses live in `vendor/`. Revisions appear in `upstream.lock.json`. Local changes appear in [the fork notes](docs/fork-notes.md).

The runtime has no third-party Python dependencies. The optional quality tools use Tree-sitter. Parser installation is explicit and uses this checkout's `.parser-cache`. Analysis does not install target-project dependencies or download parsers.

```sh
.venv/bin/pip install -e '.[quality]'
.venv/bin/python -m ub_execute quality-setup python
```

Add the parsers your repository needs. The available parser names include `typescript`, `tsx`, `javascript`, `java`, `go`, `rust`, and `clojure`.

Adapters produce versioned JSON. Crapper requires fresh coverage and `CRAP < 10`. Dryer reports structural candidates at similarity `>= 0.8`. Mutator separates uncovered sites, survivors, invalid mutations, timeouts, and errors. It can use a test command for each source file and reuses killed mutants only when the source tree, command, and worker count match. Survivors run again. Mutator allows at most two workers until each worker can use an isolated test database.

Commands, scope, and required checks come from the intake bundle. Missing or unsupported checks cannot count as passing evidence. Analyzer limitations can require a documented scope decision. Do not enlarge code to satisfy a metric.

## Recovery and limits

Use `run_recover` to inspect unfinished attempts, check workers, integration state, and cleanup progress. Abandoned attempts keep their files.

Version 0.2 adds [completed run cleanup](docs/cleanup-operations.md). Authorized cleanup archives every eligible worktree and tests restoration before ordinary Git removal. Dirty work, unknown files, active writers, and historical worktrees without ownership manifests remain protected. Branches and private recovery archives remain available.

[Prepared parent workspaces](docs/workspace-operations.md) reuse a feature worktree's dependencies and local PostgreSQL database. Children borrow dependency links and receive restricted private environments. The parent applies independently reviewed schema proposals through a coordinator CLI. Child cleanup never removes the prepared parent or its database.

The PostgreSQL adapter uses optional `.[postgres]` dependencies. Native agents share operating system access, so parent environments report cooperative capability. Restricted database roles enforce the supplied worker credential's permissions. Hard isolation requires a separate sandbox or broker.

An operator can connect MCP to an existing local authority service. Start the service with `UnixAuthorityService`, a separately provisioned host signing key, and an independently signed `DelegationPolicyV1`. Keep its socket and database in an owner-only directory. The service verifies the bootstrap signature at startup. A local UID identifies the service principal; it does not distinguish agents that share that UID.

For separate local credentials, an independent bootstrap authority can issue `PrincipalKeyGrantV1` records for pre-provisioned Ed25519 public keys. Pass each grant and its public-key verifier to the service as `principal_grants`. The service checks each grant against its parent policy and requires a signed request for every operation. It records request nonces to reject replay across restarts. Each principal ID derives from the canonical public-key digest. The host configuration can include `principal` with the signed `grant`, `public_key_path`, and private `private_key_path` for that client. The private key must be owner-only. A separate authority ledger is required for key-principal mode. These credentials identify keys; they do not prove which Codex agent or person used a key. Processes with the same UID can read one another's keys unless the host supplies separate isolation.

Create an owner-only JSON file with these exact fields. Use absolute paths and the SHA-256 of the actual file bytes for each file pin. Set `check_catalog_sha256` to the `CheckCatalog.content_sha256` for the supplied typed definitions. The empty example is valid only when the approved check catalog is empty.

```json
{
  "version": 1,
  "socket_path": "/absolute/private/authority.sock",
  "host_public_key_path": "/absolute/private/host.public.pem",
  "host_public_key_sha256": "<64 lowercase hex characters>",
  "openssl_path": "/absolute/path/to/openssl",
  "openssl_sha256": "<64 lowercase hex characters>",
  "check_catalog": [],
  "check_catalog_sha256": "<exact check catalog SHA-256>"
}
```

Pass the configuration path and its file SHA-256 to `ub-execute --state /absolute/state --context-host-config /absolute/private/host.json --context-host-config-sha256 <sha256> serve`. The `call` command accepts the same options. Without them, startup keeps the existing default. This composition supplies the authority client and check catalog; source approvals and classification contexts require host evidence. The authority service must already be running. No Keychain access, service installation, or model launch occurs at startup.

For planning without an index, the host configuration may include `planning_authority` with exactly `policy_sha256` and `classification_contexts`. Each context is keyed by source ID and uses the existing typed classification fields. The runtime reloads the signed authority ledger for every planning operation. This setting does not approve a source or establish agent delivery. Do not combine it with `source_retrieval`.

An optional `delivery_witness` setting accepts exactly `public_key_path`, `public_key_sha256`, and `max_age_seconds`. It pins an Ed25519 key for an independently trusted delivery host. It requires a configured caller key grant with a different key. Keys in one user account do not isolate processes from each other. The verifier checks the signed packet and recipient identity and the witness lifetime. Admission requires a current witness. Historical replay checks the signed record after current receipt and revocation checks. The host must sign only deliveries it actually observes. This setting does not create the host observer or prove that a configured signer observed delivery.

To run the local authority in the foreground, prepare a private JSON file with these exact fields: `version` (1), `socket_path`, `database_path`, `openssl_path`, `openssl_sha256`, `host_public_key_path`, `host_public_key_sha256`, `host_private_key_path`, `bootstrap_public_key_path`, `bootstrap_public_key_sha256`, `policy`, `identity_mode`, and `principal_grants`. Use absolute paths. Supply an existing bootstrap-signed `DelegationPolicyV1` as `policy`. For UID mode, set `identity_mode` to `uid` and `principal_grants` to an empty array. For key mode, set it to `keys` and provide bootstrap-signed grants. Each grant entry has `grant`, `public_key_path`, and `public_key_sha256`. The service verifies the grant and its key against the policy. It does not create keys or grants.

Run `ub-execute authority-prepare --config /absolute/private/authority.json --config-sha256 <sha256>` to verify the file and prepare the ledger. Run `ub-execute authority-serve` with the same options to start the service. Stop it with SIGINT or SIGTERM. A key identifies a credential. A shared UID does not isolate one credential from another.

The client configuration can include a `walkthrough` object with `artifact_directory`, `fixture_directory`, `database_path`, `base_url`, `timeout`, and `browser`. Use private fixture and artifact directories. Set `browser` to null for HTTP and database evidence only. To enable browser capture, provide `executable_path`, `executable_sha256`, `step_titles`, `signing_public_key_path`, `signing_public_key_sha256`, `signing_private_key_path`, and `timeout` in the `browser` object. The browser starts only on capture. Its sandbox must work inside the host network sandbox. If it cannot start safely, capture fails.

The optional `docker-fixture-v1` browser backend runs only the disposable task-dashboard fixture. It trusts the configured local Docker daemon. It does not capture an arbitrary host app. The backend starts during host composition. It retains the stopped container and fixture files after use.

Set `browser.backend` to `docker-fixture-v1`. Provide `docker_path`, `docker_sha256`, `docker_host`, `seccomp_path`, `fixture_source`, `fixture_sha256`, `step_titles`, `step_statuses`, `signing_public_key_path`, `signing_public_key_sha256`, `signing_private_key_path`, and `timeout`. `docker_host` must name a local Unix socket. `fixture_source` must contain the six dashboard fixture files. Calculate `fixture_sha256` with `fixture_manifest` from `ub_execute.context_bundle.docker_dashboard_browser`. Set `database_path` to `tasks.sqlite` in a new direct child directory of `fixture_directory`. The backend creates that directory and database. Use an IPv4 loopback `base_url` with a fixed port. The port applies inside the container.

The host requires the pinned Playwright ARM64 image and the [Playwright 1.65.1 seccomp profile](https://github.com/microsoft/playwright/blob/v1.65.1/utils/docker/seccomp_profile.json). The profile SHA-256 is `cc3e61cabda6bbc1e53e54d27ba4d55a9d3be829b6dd1a596f4a7b31b1cc7849`. The code checks that digest before use. The container has no external network and uses a private browser profile. Docker and its daemon remain part of the trust boundary. The sandbox proof does not replace an independent security review.

The separate `docker-staged-v1` backend captures a staged Python app. Set `database_path` to null and provide the Docker, seccomp, signing, and source fields from the fixture backend. Replace `step_titles` and `step_statuses` with `source_files`, `script`, `script_args`, `output_directory`, and `steps`. Each step has a relative `path`, up to 16 `click` or `fill` actions, and an `observe` selector and exact text. Calculate `fixture_sha256` with `fixture_manifest(source, tuple(sorted(source_files)))`. The pinned image runs the script with the configured arguments and appends the container port. The app must listen on `127.0.0.1` at that port. Python runs in isolated mode, so the app can use the image's installed packages and standard library. Set all three frozen scenario build IDs to the staged source digest. The signed capture binds the staged files, launch arguments, steps, container, and image. This adapter provides browser evidence only. Its DOM observation does not prove database contents. It cannot capture an existing host app or an app that needs external services.

The configuration may also include `retrieval_query`, with exact `namespace`, `generation_id`, typed `profile`, `modes`, `max_candidates`, and a pre-issued signed `receipt`. The modes can contain `dense`, `exact`, `fts5`, and `graph` in sorted order. Startup verifies that receipt against the host. The query capability binds the namespace, generation, profile, modes, and candidate limit.

To compose source retrieval, provide `profile_artifact_receipts` keyed by the exact `profile_artifact_access_sha256` and `source_retrieval` with the retained `baseline`, `artifact_budget`, `source_budget`, `planning_stream`, `history_stream`, `source_receipts`, `approval_receipts`, `profile_receipt`, `classification_contexts`, and `policy_sha256`. Each artifact grant must authorize the exact content and budget. The source loader verifies retained baseline, plan, and history lineage before it returns a result. Query and artifact leases fence their signed dependencies through each operation. The authority policy must admit `profile_artifact_grant`, `profile_artifact_read`, `retrieval_query`, and `retrieval_query_read` with their exact scopes.

For lexical-only publication, add `lexical_index_build` inside `source_retrieval` with the exact signed build `receipt` and private `lock_directory`. Its receipt must bind `index_build_digest(..., lexical_only=True)`. Derive the generation ID with `fenced_generation_id(operation_id, digest)` before obtaining the matching query receipt. Lexical publication records semantic state as unavailable. A request that requires semantic retrieval fails until an admitted embedding adapter is configured.

To split captured repository files, set `source_retrieval.repository_chunk_bytes` to a value from 4 to 12000. Bind the profile's `chunking_policy_sha256` to `repository_chunking_policy_sha256` for that exact value. Each UTF-8 chunk has a separate content-bound source identity. A signed source receipt can authorize one chunk, or a signed source-set receipt can authorize an exact sorted set of source digests. For a source set, provide its members in `source_retrieval.source_sets`, keyed by `index_source_set_digest(members)`. The receipt must use the `source_set` capability scope and the same digest. A changed member or revoked receipt denies access. The baseline and legacy unchunked identities do not change. Configure source and byte budgets for the complete inventory, including the chunks and other sources. A byte limit does not guarantee a token limit for every tokenizer. The embedding server must still reject inputs over its configured limit. The existing lease, request, and candidate bounds remain in force.

For a bounded repository partition, also set `source_retrieval.repository_partition_paths` to a unique sorted list of captured regular-file paths. The loader verifies the complete manifest and inventory, then reads only those files. The selected bytes and resulting sources must fit their existing budgets. Partition indexes use separate database names derived from the baseline, paths, and chunk policy. Their query results set `repository_complete` to false. A partition result does not prove full-repository coverage. An authorized caller must check every required partition.

To check a complete deterministic partition plan before indexing, set the optional `source_retrieval.repository_partition_plan` object. Its `partitions` array contains objects with `paths`, `byte_count`, and `max_chunks`. Its `reserved_sources` and `reserved_bytes` fields reserve index capacity for other sources. The loader recomputes the plan from the verified baseline and current source budgets. It rejects missing, repeated, reordered, or changed partitions, and rejects a selected partition outside the plan. For a larger plan, use `repository_partition_plan_file` with an owner-only `path` and exact `sha256` instead of the inline object. The file limit is 8 MiB. A verified plan does not prove that every partition was indexed or authorized.

For advisory searches across up to 32 partitions, configure `advisory_partition_hosts` as an array of `config_path` and `config_sha256` objects in the pinned host configuration. Each child configuration must bind one partition, its signed query authority, and its persistent advisory index. The child configurations must use the same namespace, profile, local model, and credential. Call `context_retrieve_partitions_user_managed` with `namespace`, `query`, `query_kind`, and optional `limit`. The query holds each partition lease until the combined result is ready. Each hit includes its source location, revision, authority, and exact record reference. The output names each queried generation and remains unqualified, ineligible as acceptance evidence, and incomplete for repository coverage. It does not prove that the configured partitions are exhaustive or disjoint. Qualified cross-partition retrieval is not available.

Call `context_task_page_with_advisory` with the existing signed page request in `page` and the partition query in `query`. The tool returns the unchanged signed page as `task_page` and the unqualified hits separately as `advisory_context`. It requires every partition to use the same plan stream and store as the page. It checks the frozen plan and page again after the query. The combined response has its own content hash and is not acceptance evidence. Advisory hits do not change page commitments or delivery readiness.

When artifact receipts do not fit in the host configuration, set `profile_artifact_receipts_file` to an object with the private file's absolute `path` and `sha256`. The file contains the same receipt mapping as `profile_artifact_receipts`, with at most 4,096 entries and 8 MiB. Select only one receipt source. The host checks the file owner, permissions, size, and digest before using it.

The optional `native_mlx` host configuration selects the native engine path. It needs `library_path`, `library_sha256`, `spec`, `qualification_receipt`, `launch_receipt`, `run_receipt`, and `generation`. Build the library and `engine-guard` from `native/knowledge/permit/Cargo.toml` with the committed lockfile. Pin both artifacts in the signed engine specification. The run receipt must bind the engine specification, signed profile receipt, dependency set, and supervisor generation. The native host currently supports UID-based local authority, not key-principal requests. The host renews the signed lease and stops the worker when checks fail. The guard stops its directly owned worker when its control pipe closes. A claimed engine specification cannot restart until process-death proof is implemented. Close `runtime.context_native_mlx_host` when the runtime ends.

For semantic publication, provide `semantic_index_build` instead of `lexical_index_build`. Its receipt binds `index_build_digest(..., lexical_only=False)`. Include `dense` in the signed query modes when dense queries are authorized. The selected macOS sandbox and model still need their actual qualification. Synthetic tests do not admit them.

Integration records its intent before changing Git state. `integration_reconcile` checks completed or aborted cherry-picks after interruption. Unresolved conflicts require inspection. The runtime never discards them automatically.

The optional supervisor resumes a supplied Codex thread through `codex app-server`. Its transport and continuation policy have offline tests. Desktop attachment still requires testing against the user's installed Codex session. The supervisor does not install a daemon or start automatically after machine shutdown.

Agents with shell access can bypass procedures and edit state. Agent IDs are audit labels. Fresh-context review depends on native agent dispatch. This runtime is an execution aid, not a security sandbox or a tamper-proof audit service.

## Checks

```sh
.venv/bin/python -m unittest discover -s tests -v
```

Tests cover execution, parent environments, schema application, cleanup restoration, concurrent claims, stale evidence, recovery, MCP messages, and continuation policy.
Node source-resolution fixtures require an available Node.js runtime. PostgreSQL tests require a disposable test server. Quality integration tests require the optional dependencies and selected parsers.

See the [verification record](docs/verification.md) for test results and limits. Spec Relay uses the [MIT license](LICENSE). The pinned upstream copies retain their own [licenses and attribution](docs/fork-notes.md).

Read [workflow coordination](docs/workflow-coordination.md) for explicit timing, current status, repeated-input advice, and guarded batches.

The optional `user_managed_mlx` host configuration connects to a server that you start yourself. Set `api_key_path` to an absolute path to an owner-only file containing the server API key. Set `api_key_path` to `null` only when the server does not use a key. Set `wire_model_id` to the exact model ID in the server response. The configured retrieval profile must use `mlx-community/embeddinggemma-2-bf16`. The client sends requests to `127.0.0.1:18080` with model `default`.

This server is unsandboxed and unqualified. The client cannot verify its process identity, model files, or token handling. Only send text that you trust the local server to receive. Access the client through `runtime.context_user_managed_mlx.embed_batch(...)`. It does not provide semantic retrieval admission. The existing strict retrieval path and its admission checks remain unchanged.

The MCP tool `context_retrieve_user_managed` searches a complete authorized generation with this server. Configure `source_retrieval` and a query receipt that permits `dense` mode. Build a lexical generation through the existing authorized index flow first. The tool holds the source lease and checks freshness before it sends text. It checks freshness again before it returns. The result says `unsandboxed_unqualified` and `evidence_eligible: false`. Do not use the result as acceptance evidence. The complete generation must fit within the query receipt candidate limit. Oversized generations are rejected. The tool creates vectors in memory for each query. This adds latency and does not persist a semantic index. The profile timeout bounds the full embedding work.

For repeated queries, `source_retrieval.advisory_index_build` can configure a separate persistent advisory index. Set its `receipt` to a signed build receipt. Set `lock_directory` to an owner-only directory. The build receipt must bind `advisory_build_digest` from `context_bundle.advisory_index`. The digest includes the source generation, profile, source references, expected advisory generation, and response model ID. Call `context_index_build_user_managed` with the same namespace and source references as the complete published source generation. The build holds the signed source and build leases through publication. The advisory database is `context-advisory.sqlite3` in the runtime state directory. It never publishes a strict ready generation.

The query embeds only the query text when a matching advisory index exists. It ranks the authorized candidate set from the signed source generation. If that set is bounded, the result states `bounded_candidates`. Relevant records outside that set may not appear. The source inventory and host receipt limits still apply. Rebuild when the source generation, profile, or response model ID changes. A failed build does not publish its partial generation.
