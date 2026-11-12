# Spec Relay autonomous feature harness: discussion context

- **Author:** thefuzzybear
- **Date:** 2026-11-11
- **Source:** The author's architecture discussion in this Codex chat.
- **Purpose:** Preserve the input for the EGM design draft.
- **Scope:** Design only. This document does not authorize implementation or publication.

This document retains the original discussion followed by chronological author decisions.
An early open-choice statement describes that stage. Later explicit approvals resolve it.
The final approval and reconciliation records appear at the end.

## Starting point

Spec Relay builds on a fork of Robert C. Martin's UBMode. Its installed skill and MCP server use the name `ub-execute`.
The author now wants an application that executes reviewed specifications with less supervision and less access to the host computer.

The current repository contains version 0.3.0 at commit `90588d7ef401895a259d210cb048b4bf47a7a896`.
The [README](README.md) describes native Codex agents, task worktrees, checks, durable evidence, cleanup, and prepared parent workspaces.
It also states that native agents share operating system access. The existing runtime is not a security sandbox.

This discussion defines a future design. It does not establish that the new harness, version service, or security controls already exist.

## Author decisions and requested outcomes

### Preparation and execution

Codex remains the place for understanding the repository and creating the specification.
Preparation creates a feature branch from staging, adds the specification and runbook, and describes the required environment.
The new execution platform receives that prepared work and runs it autonomously within approved limits.

The harness manages multiple feature executions. Each feature execution has one worker container.
Three concurrent features therefore have three worker containers.
Each feature container contains its orchestrator, coding agents, reviewers, tools, and checks.
The author did not request a separate container for every task or agent.

The author wants each container to receive a suitable image containing the required Spec Relay execution logic.
The image must not contain provider secrets or host credentials.
Shared services, including knowledge and credential gateways, operate outside the feature containers.
Their exact placement remains open.

### Source state and integration

The author accepted a Git-backed version MCP, task-scoped source views, and reusable environments.
Mandatory host worktrees should no longer define each task's identity or durable state.
The feature orchestrator coordinates task ownership, conflicts, and integration.

Git remains the backing store and repository delivery interface.
Scion motivated the discussion about centralized changesets and source views. The author did not choose Scion as a dependency.
A normal filesystem view remains necessary for editors, compilers, tests, and package tools.
The design must specify how concurrent tasks receive private mutable files inside one feature container.

Staging is the accepted integration baseline. Main remains outside this execution workflow.
A run must retain the exact feature commit and staging baseline that it received.
The design must distinguish verification inside a feature from later integration into staging.

### Knowledge and task context

The author wants a small local knowledge service that agents can query and update through controlled tools.
The service should help smaller models receive enough context without receiving the entire repository or conversation.
The author selected a local embedding model downloaded from Hugging Face.
The author subsequently selected `google/embeddinggemma-2` in text-only mode.
The immutable artifact revision, encoding profile, inference runtime, and hardware configuration remain open.

The discussion proposed a shared index for accepted staging content and a separate overlay for each feature execution.
These layers need source provenance and snapshot validity.
An agent finding must not automatically become an accepted fact about staging.

The author wants task assignments and potential overlap to appear in the system's shared context.
The design must retain assignment history after completion.
Search results may explain ownership, but an atomic reservation service must decide whether an agent may write.

### Credential gateways and host access

The author requires provider secrets to remain outside feature containers.
An agent requests an allowed operation through an external gateway. The gateway supplies the provider credential outside the container.
The orchestrator does not need the provider credential either.

Requests and responses must pass through controlled services or remain blocked.
Configuration inside a cooperative agent is insufficient to enforce this boundary.
The design must account for network routes, filesystem mounts, connectors, MCP servers, and container management interfaces.

The system may grant a worker a limited gateway token or authenticated channel.
That grant still conveys authority. It needs a defined identity, scope, expiry, quota, and revocation process.
The orchestrator must not enlarge its own approved permission envelope.

The prepared parent workspace already has dependencies and a local database.
The future design must preserve that preparation flow without exposing host dependency links or unrestricted database credentials to workers.
Workers must not apply schema changes directly.
The main agent coordinates schema proposals through a restricted, reviewed operation.

### Recovery and completion

The author wants a feature execution to continue until its specification is complete and verified.
If a container or agent fails, the harness must resume the logical work from durable state.
An external durable run must therefore survive the worker container and its chat session.

The author also wants server failures to avoid ending otherwise recoverable work.
The system needs classified failures, bounded retries, and persisted retry decisions.
It must reconcile an uncertain external write before repeating it.
An invalid request may require repair rather than an identical retry.

Completion requires evidence against the intended combined result.
After completion, the harness preserves the required outputs and recovery records, revokes access, and removes the feature container.
Cleanup must not lose task proposals, source changes, ignored files, or unresolved work.
Failure to remove a completed container must not restart implementation.

### Drift and context control

The author wants graph-based checks for departures from the approved specification.
The system should connect requirements, tasks, source changes, decisions, checks, and evidence.
The orchestrator should detect unrelated work, missing requirements, unnecessary complexity, and new scope.

The approved specification remains authoritative.
The system must not revise that specification merely to make an unrelated implementation appear aligned.
An authorized amendment requires a new recorded specification revision.

Context packets should contain the requirements, constraints, interfaces, source versions, and checks needed for the assigned task.
Agents may request more relevant context when necessary.
The system must preserve source references so that compressed summaries do not become the only account of intent.

### Agent policy and application

The existing model policy remains a constraint: Luna performs coding, and Luna performs independent reviews.
Escalation requires an explicit recorded reason. A worker must not approve its own work.
The exact host integration for runners in feature containers needs a separate design decision and prototype.

The author expects an application that shows each feature's progress and important exceptions.
It should expose current work, verification, conflicts, permission limits, recovery, and completion.
The interface does not own durable execution state.

## Technical distinctions from the discussion

These distinctions constrain the design, but do not select a particular implementation library.

- A container isolates an environment. It does not define source versions, task ownership, or durable checkpoints.
- Agents inside one feature container share a security boundary unless additional controls separate them.
- SHA hashing provides content identity and integrity. It does not encrypt data or prevent conflicting edits.
- Ownership needs atomic reservations over stable paths, interfaces, or resources. Content hashes alone cannot supply those reservations.
- A reservation lease needs a generation number. Services must reject writes from an expired generation after worker replacement.
- Evidence needs the exact source and environment identity that it checked. A different integration candidate needs current evidence.
- A clean textual merge does not establish compatible behavior.
- A graph can check missing links and scope rules. Semantic alignment still needs independent review.
- Graph growth can reflect necessary tests or evidence. Growth alone does not establish drift.
- RAG retrieves information. It must not grant permissions, approve task ownership, or overwrite the approved specification.
- RRF combines ranked result lists. It is not an embedding model.
- An acknowledged checkpoint needs durable content and metadata. Unacknowledged scratch edits do not have the same recovery guarantee.
- Restarting a process does not prove recovery of a workflow or safe repetition of an external operation.
- A successful process exit does not prove that a feature satisfies its specification.
- A stopped container does not undo external database or API changes.
- A laptop cannot execute work while it lacks power or its runtime is unavailable. Durable work can resume when service returns.

## Alternatives Weighed

The table distinguishes author decisions from proposals that still need a decision.
It does not attribute a rejection to the author without an explicit instruction.

| Alternative | Discussion outcome | Remaining issue |
|---|---|---|
| One container per feature | Chosen by author | Define private task views and resources inside the feature. |
| One container per task or agent | Outside the requested initial topology | Stronger isolation between agents may require a later topology change. |
| Host worktree for every task | Author requested a different state model | Define the version service and materialized source views. |
| Replace Git with Scion | Inspiration only, no adoption decision | Preserve Git compatibility and avoid an unrelated VCS project. |
| Local `google/embeddinggemma-2`, text-only | Chosen by author | Pin the artifact and select the runtime, encoding profile, limits, and download policy. |
| Hosted embedding API | Outside the requested default | The initial design does not need a paid embedding service. |
| BM25 plus dense retrieval combined through RRF | Discussed candidate | Select storage, index behavior, and retrieval evaluation criteria. |
| Docker Sandboxes | Chosen by author on 2026-11-11 | Check a mountless microVM around each feature worker container. |
| Ordinary Docker or another VM supervisor | Not selected for the initial backend | Preserve the comparison in the decision note. |
| Full Rust rewrite | Chosen by author on 2026-11-11 | Define component boundaries, behavior parity, and the transition from Python. |
| Retain Python workflow with selected Rust services | Not selected, the author chose a full Rust rewrite | External tools remain separately versioned dependencies. |
| Rust adapter for Codex App Server | Chosen by author on 2026-11-11 | Prove child-agent tracking, authentication, recovery, and model assignment inside the feature. |
| Shared writable source directory for all agents | No author approval | It would not supply the requested independent source views. |

## Decisions still required at the start of drafting

1. Check Docker Sandboxes, supported hosts, and the host interfaces that it may expose.
2. Check the Rust App Server adapter and native agent control inside a feature container.
3. Finalize contracts and file allocation for the selected modular Rust service and its migration from Python.
4. Complete the selected SQLite and local artifact contracts, Rust binding, backup parameters, and platform durability checks.
5. Finalize the selected snapshot directories, manifest collector, Git compatibility, and candidate integration protocol.
6. Pin artifacts and exact integration for the approved native MLX BF16/768 profile. Select retrieval components and the relevance evaluation method.
7. Finalize the selected short-lived feature tokens, transport and bootstrap, approved operation-adapter catalog, provider bindings, and broker implementation.
8. Choose the application interface and host supervisor lifecycle.
9. Set resource limits, retry budgets, retention, performance targets, and initial supported environments.
10. Define the approved amendment process and exact staging delivery policy.

These decisions require author review during the appropriate EGM drafting section.
The request to draft a design does not authorize an implementation choice for every open item.

## Drafting authorization

The author explicitly requested an EGM draft covering the complete discussion and instructed: "Don't implement yet."
That instruction authorizes the initial draft.
Later sections remain subject to the EGM section approval gates.

## Author clarification on 2026-11-11

The author instructed: "Re-write in rust, advise on the sandbox please and advice on the runner API."
The Rust rewrite is now a settled decision.
The author subsequently approved both recommendations and requested their addition to the technical document.
Docker Sandboxes is the selected outer backend, with a mountless microVM around each feature worker container.
A Rust adapter controls Codex App Server inside that container.
The [decision note](docs/sandbox-runner-advice.md) records the options, selection, and supporting sources.
The technical plan retains compatibility work and other unresolved contracts explicitly.

## Embedding family decision on 2026-11-11

The author instructed: "let's use google/embeddinggemma (a version of it) for the embedding model".
The author then approved the variant: "google/embeddinggemma-2 is good".
The selected model is `google/embeddinggemma-2` in the text-only configuration presented for approval.
It executes locally through the shared knowledge service.
The technical plan retains `google/embeddinggemma-300m` as an unselected alternative.
The author did not yet select quantization, output dimensions, an immutable artifact revision, or an inference runtime.
Those choices remain explicit and must not expand the initial scope to multimodal retrieval.
Drafting did not download or install a model.

## Technical Plan approval on 2026-11-11

The author instructed: "Approved Technical Plan and proceed to Alternatives".
This approves the technical section while retaining its listed unresolved implementation contracts.
The Alternatives Considered section uses the decisions recorded above.
It distinguishes explicit author rejections, unselected comparisons, and approaches that cannot meet the approved requirements.
It does not select storage, runtime libraries, gateway protocols, or the other open implementation choices.

## Alternatives approval and implementation planning on 2026-11-11

The author instructed: "Approved Alternatives. Proceed to detailed implementation planning, but don't implement anything yet."
This approves Alternatives Considered and starts the detailed design phase.
It does not resolve the implementation decisions that both approved sections explicitly retained.
The draft now contains user journeys, critical non-functional requirements, ordered planning work, and a verified existing-file inventory.
That planning step presented SQLite and PostgreSQL with a separate artifact contract for author selection.
It selected no Rust dependency, new source layout, installation, migration, or implementation.

## V1 storage selection and continued planning

The author instructed: "Yes, let's use SQLite plus the artifact store for v1."
The author also requested continued detailed planning and retained the instruction not to implement.
The selected control-state backend is SQLite in WAL mode with durable commit settings and a local immutable artifact store.
Git remains the source backing store. Workers use authenticated services rather than database files or the artifact root.
The selection does not choose a vector store, embedding runtime, or Rust database binding.

The detailed plan now specifies state identities, transactional invariants, publication, acknowledgement, recovery, backup, and restoration.
It retains platform synchronization checks, resource limits, backup targets, and the source-object durability implementation as explicit follow-up work.
The next decision presented at that stage concerned one modular trusted Rust service versus separately deployed trusted services.
The deployment selection below resolves that choice while retaining final contract and file-allocation work.
No production files, installed configuration, runtime state, databases, containers, or model artifacts changed during this planning step.

## V1 trusted service deployment selection

The author accepted the recommendation for one modular trusted Rust service and instructed: "Agreed, record that decison".
The selected host process contains coordinator, version, knowledge coordination, gateway policy, and drift modules.
They use narrow internal interfaces and the shared SQLite and artifact contracts.
Feature containers, Codex, Docker's sandbox runtime, and the embedding engine remain separate runtimes.

The accepted trade-off is one failure domain for trusted coordination.
Durable recovery must restore ownership and reconcile ongoing work before it dispatches new attempts.
Independent service deployment remains a possible later change if measured lifecycle, resource, deployment, or privilege needs justify it.
The selection does not choose the application framework, Rust dependencies, bridge authentication, or remaining implementation contracts.
This step records the design decision only. It does not authorize implementation or installation.

## Continued implementation planning and requested advice

The author requested continued detailed planning and advice on the next decisions, with no implementation.
P-03 now compares private snapshot directories, in-container Git worktrees, and filesystem overlays.
That advice proposed snapshot directories plus serialized candidate integration for each feature.
The subsequent source-view selection below approves snapshot directories while retaining detailed integration review.

The draft also records a recommended decision order for identity, gateways, feature environments, retrieval, application lifecycle, migration, and operating limits.
The recommendations remain proposals rather than author selections.
No source views, Git refs, databases, services, containers, or installed settings changed during this planning step.

## V1 source-view selection and identity planning

The author instructed: "Let's use private snapshot directories for v1."
The author also requested continued implementation planning and advice without implementation.
Each active task attempt therefore receives a private snapshot directory inside its feature container.
The version MCP retains durable source identity, scope reservations, checkpoints, and proposals.
The author did not select in-container Git worktrees or filesystem overlays.
The serialized integration candidate protocol remains part of the pending detailed implementation review.

P-04 now compares opaque short-lived feature capabilities over protected transport with mutual TLS and scoped authorization.
That advice proposed opaque capabilities with a server-side ledger for v1.
The plan describes bootstrap, renewal, revocation, audience and generation checks, and the distinction between feature authority and agent attribution.
It also proposes an in-container STDIO MCP shim and authenticated bridge rather than treating a custom token as standard HTTP MCP authorization.
The subsequent selection below resolves the identity option. Exact transport, bootstrap implementation, and gateway adapters remain open.
No production source, secrets, credentials, services, containers, or installed configuration changed during this planning step.

## V1 feature-token selection and gateway planning

The author instructed: "Let's use short-lived feature tokens for v1."
The author requested continued gateway and database planning without implementation.
The selected identity model is opaque short-lived feature capabilities with server-side authority records over protected transport.
Precise transport, bootstrap, durations, verifier implementation, and libraries remain open.

P-05 now proposes operation-specific gateways and a finite runbook-authorized operation catalog.
It recommends a private PostgreSQL database for each feature on a trusted service outside the feature microVMs.
A PostgreSQL-compatible broker would authenticate database-specific feature grants and retain upstream credentials externally.
The database would enforce restricted reader and test-writer roles, with reviewed schema authority retained by the trusted coordinator.

The subsequent approval below selects the database and gateway proposal while retaining its implementation validation requirements.
PgBouncer appears as a candidate external broker, not a selected dependency or a demonstrated solution.
Repository schema-command compatibility, active-session revocation, and shared test-data coordination remain explicit validation requirements.
No database, proxy, schema, grant, source implementation, or installed configuration changed during drafting.

## V1 gateway and database approval with retrieval planning

The author approved the gateway and database access proposal for v1 and requested continued planning without implementation.
Operation-specific adapters and the runbook-scoped catalog are now selected.
Each feature has its own PostgreSQL database on the trusted side, outside feature microVMs.
Applications use a PostgreSQL-compatible broker with restricted roles and short-lived database grants.
The trusted coordinator retains reviewed schema application authority.
Exact broker implementation, provider bindings, and conformance evidence remain open.

P-06 now proposes local hybrid retrieval with exact identifiers, SQLite FTS5 BM25, full 768-dimensional dense vectors, and RRF.
It recommends an initial exact vector scan over a bounded corpus and immutable derived index generations in the artifact store.
The later retrieval approval below resolves this architecture recommendation.
The initial runtime advice proposed a pinned llama.cpp embedding server with a checked maintainer conversion derived from the selected Google model.
The subsequent hardware context below revises the evaluation priority without selecting a production runtime.
TEI compatibility with the original EmbeddingGemma model does not establish compatibility with model 2.
No model, runtime, dataset, index, database, source implementation, or installed configuration changed during this step.

## Author-supplied embedding hardware context

The author reports MLX and 128 GB of unified memory and expects to run the original Google EmbeddingGemma 2 model locally.
This provides a planning assumption rather than a locally checked hardware inventory or benchmark.
The model source remains `google/embeddinggemma-2` with the approved text-only scope.
The revised advice prioritizes an unquantized MLX BF16 runtime candidate and retains llama.cpp BF16 as an alternative.
Any converted model artifact must retain its Google source identity and checked conversion provenance.
The subsequent author selection below resolves runtime family and numerical profile. Exact artifacts, integration, and retrieval architecture retain separate requirements.
This update installed or executed no model, conversion, runtime, or configuration.

## Native MLX BF16/768 approval and continued planning

The author instructed: "Agreed, use native MLX with unquantized BF16 and 768 dimensions for EmbeddingGemma 2."
The author requested continued detailed planning and advice without implementation.
Native MLX, unquantized BF16 weights, text-only EmbeddingGemma 2, and 768 output dimensions are now selected.
The Google checkpoint remains the model reference. Exact artifacts and native MLX integration require pinned provenance and conformance evidence.
The former llama.cpp path is an unselected alternative, with no automatic fallback authority.

The plan now defines runtime readiness, profile identity, requests, responses, vector checks, cancellation, restart, and future embedding contract files.
At that stage, FTS5 BM25, exact dense scoring, RRF, and immutable derived SQLite generations remained proposed.
The later explicit retrieval approval below resolves those storage and ranking choices.
At that stage, chunking, exact native runtime integration, application lifecycle, operating limits, dependencies, and the complete file inventory remained pending.
This planning step created or executed no source, schema, fixture, model, runtime, service, or installed configuration.

## V1 retrieval approval and next implementation proposals

The author instructed: "Approved, use that retrieval architecture for v1."
The author requested continued chunking, MLX integration, and app-interface advice without implementation.
The selected retrieval architecture combines FTS5 BM25, exact path and symbol lookup, exact dense scoring, RRF, and immutable derived SQLite index generations.
Native MLX, unquantized BF16 weights, 768 dimensions, and the Google EmbeddingGemma 2 reference remain selected.

The next proposal recommends structure-aware chunking with pinned grammars, document headings, and a bounded tokenizer fallback.
Proposed evaluation defaults are an 800-token target, a 1,600-token serialized hard limit, and up to 128 tokens of fallback overlap.
The proposal uses these numbers as starting settings without claiming measured or approved optimal values.

The MLX integration advice recommends a supervised maintained external engine behind the Rust adapter rather than a new model port.
Its exact entry point must prove the approved Google checkpoint, BF16 profile, text-only scope, lifecycle, and host access limits.
The app-interface advice recommends a local authenticated browser interface with event streaming and a separately supervised per-user host service.
The subsequent author approval below resolves the chunking, integration approach, interface, and lifecycle proposals.
No runtime, grammar, frontend, service registration, schema, or source implementation changed during drafting.

## V1 chunking, MLX integration, and browser-interface approval

The author approved the chunking, MLX integration, and browser-interface recommendations for v1.
The author requested continued detailed planning and advice without implementation.
Structure-aware chunking uses pinned Tree-sitter grammars and document boundaries with a bounded tokenizer fallback.
Initial evaluation settings are an 800-token target, a 1,600-token serialized maximum, and up to 128 tokens of overlap for oversized units.
These settings do not claim measured retrieval quality or an optimal corpus configuration.

The Rust adapter supervises a maintained external native MLX engine.
The exact package, entry point, artifact, and compatibility evidence remain open.
The Google EmbeddingGemma 2 reference, unquantized BF16 weights, text-only scope, and 768 dimensions remain selected.

The local authenticated browser interface uses SSE progress and typed HTTP commands.
A separate per-user service lifecycle supports browser closure without stopping execution.
The initial macOS supervision approach uses a user `launchd` agent, subject to explicit future installation.
Frontend dependencies, operator authentication, packaging, and conformance remain implementation planning work.

The next operating-policy proposal defines finite concurrency, durable retries, delivery authority, preservation, and migration boundaries.
The subsequent D-11A approval below resolves that operating-policy and migration proposal.
It does not approve implementation or deployment.
Drafting changed no production source, dependency, configuration, service registration, credential, database, or container.

## V1 operating-policy and migration approval

The author instructed: "Approved, use D-11A for v1."
The author requested continued graph amendment planning and advice without implementation.
D-11A selects bounded concurrent execution, persistent retry budgets, reviewed delivery, preservation, and a distinct v1 state root.

Initial ceilings are 3 active features, 2 implementation attempts per feature, 6 concurrent model requests, and 2 global check jobs.
Embedding uses one active batch globally. Each feature has one active integration candidate and one mutating database test phase.
These are configurable starting ceilings rather than measured host capacity.
Runbooks require finite budgets and deadlines before admission. Restart cannot reset consumed attempts or exhausted budgets.

Delivery normally produces a checked feature branch and a staging pull request when the runbook grants those operations.
Branch-only delivery remains an explicit admission choice. Staging merge requires separate authority and current checks.
Acknowledged source, specifications, accepted checkpoints, final evidence, and delivery records have no automatic deletion in v1.
Destructive cleanup requires preserved outputs and an independent restoration check.
Backups precede activation changes and destructive cleanup, and occur every 15 minutes during active execution.
At least 7 completed backup generations remain, subject to protected references and unresolved preservation needs.
Cache expiry, secondary backup destination, encryption, and storage-loss recovery targets remain open.

The Rust runtime uses a separate state root without automatic conversion of active Python runs.
Legacy runs finish under their original runtime or follow explicit preserved cancellation and resubmission.
Optional history import retains legacy provenance. Future activation and rollback use checked ownership and durable receipts.
At that stage, graph amendment authority remained a separate decision. The subsequent D-12A approval resolves it without expanding D-11A authority.
No production source, schema, dependency, installation, credential, database, container, or public repository changed during this planning step.

## Graph amendment authority proposal

P-07 now compares operator-controlled intent with autonomous planning, approval for every plan revision, and preapproved intent variants.
The advice recommends D-12A: autonomous task planning within pinned intent, with operator-only approval for normative intent changes.
The subsequent author approval below selects D-12A and leaves the alternatives unselected.

The proposed typed graph uses the selected SQLite and artifact stores, without a separate graph database.
The graph tracks approved intent, accepted plans, observations, findings, and amendments with exact revisions and provenance.
Atomic reservations retain ownership authority. Knowledge retrieval and graph links cannot grant scope or establish acceptance by themselves.

Routine task changes remain autonomous when they preserve intent, coverage, resources, and budgets.
Material plan changes require independent Luna review under the existing model policy.
Intent amendments require an exact proposed difference, impact review, and a separately authenticated operator decision.
Permissions and budgets retain their separate policy authority. An intent amendment alone cannot broaden them.
Stale approvals fail. Accepted amendments preserve history and require affected work to use current context and acceptance evidence.

Mechanical checks cover structural and authority failures. Semantic review assesses behavioral alignment and justified complexity.
Graph growth alone cannot reject work or authorize deletion.
Unresolved findings pause affected transitions while independent valid work can continue.
Proposed graph contracts, future target files, and acceptance cases now extend the implementation plan.
The complete target inventory, external dependency pins, transport, bootstrap, and corpus quality targets remain pending.
No implementation or installation occurred.

## V1 graph amendment policy approval

The author instructed: "Approved, use D-12A for v1."
The author requested continued secure transport and bootstrap planning without implementation.
D-12A permits autonomous task replanning within approved intent and authority, with independent review for material plan changes.
Only an authenticated operator can approve changes to requirements, acceptance criteria, constraints, or non-goals.
Permissions, budgets, model escalation, and delivery retain their separate authority rules.

The graph uses the selected SQLite and artifact stores with typed records and exact revision references.
Mechanical checks and semantic review remain distinct. Graph growth alone cannot reject work or authorize removal.
Intent amendments preserve history, reject stale approvals, and require affected context and acceptance conclusions to undergo revalidation.
Routine task changes do not require repeated operator approval when they stay within the approved envelope.
The detailed graph policy is now selected. Exact runtime, UI, schema, and file integration remain planning work.
No implementation, service, credential, configuration, or installed skill changed during drafting.

## Secure transport and bootstrap proposal

The P-04 extension compares a worker HTTPS bridge with a backend-mediated persistent stream.
The advice recommends D-13A: server-authenticated HTTPS and a single-use bootstrap ticket delivered through backend-controlled non-TTY STDIN.
The subsequent author approval below selects D-13A and leaves its alternative unselected.

The bridge receives an exact endpoint and dedicated public CA bundle through protected provisioning, without trusting its first network response.
The worker listener excludes operator and host lifecycle routes.
The proposed defaults use 32 random bytes, a 60-second bootstrap ticket, a 5-minute access grant, and at most 30 seconds of rotation overlap.
Renewal starts 2 minutes before expiry and cannot broaden authority or reset budgets.
Lost replies reconcile non-secret issuance receipts and revoke uncertain credentials before replacement.
Service restart or restoration starts a fresh authority epoch before bridge reprovisioning and resumed dispatch.

The host derives feature identity from admitted backend records rather than worker-supplied claims.
Controlled ticket delivery does not establish hardware or process attestation inside a compromised feature.
Provider secrets remain outside the microVM. Feature tokens remain limited credentials that a compromised feature might use.

Actual Docker route, TLS endpoint identity, backend input handling, host aliases, and denied destinations require pinned-version compatibility checks.
Documentation establishes candidate interfaces, not demonstrated end-to-end support for this topology.
No fallback to plain HTTP, disabled certificate checks, or broad host access is automatic.
The proposal extends logical contracts, future target files, and eventual acceptance checks without creating their implementation.
Certificate library and key storage, operator login bootstrap, database broker, and exact MLX entry point remain subsequent choices.
No service, token, certificate, Docker policy, dependency, implementation source, or installed configuration changed during drafting.

## V1 secure transport and bootstrap approval

The author instructed: "Approved, use D-13A for v1."
The author requested continued certificate key-storage and operator-login planning without implementation.
D-13A selects server-authenticated TLS 1.3 HTTPS with a dedicated worker listener and protected backend STDIN provisioning.
The bridge receives a one-use ticket, exact endpoint, and dedicated public trust material without provider or backend credentials.
Worker grants cannot access operator routes or intent approval.

Approved initial parameters are 32 random bytes, a 60-second ticket, a 5-minute access grant, and at most 30 seconds of rotation overlap.
Renewal starts 2 minutes before expiry. Each trusted service start establishes a fresh authority epoch before dispatch.
Reconciliation preserves task state and consumed budgets while rejecting obsolete credentials and ambiguous write replay.
Actual backend routing, TLS identity, credential handling, and denied destinations still require compatibility evidence.
Failure blocks provisioning without an automatic security downgrade.
Certificate key storage, operator login, exact dependencies, and the final implementation inventory remain planning work.
No implementation, key, certificate, token, service, installation, trust setting, or Docker policy changed during drafting.

## Certificate storage and operator login proposal

The next proposal compares Keychain storage with local-account pairing, private key files with the same pairing, and Keychain storage with presence-gated login.
The advice recommends D-14A for the existing trusted-host threat model.
The subsequent author approval below selects D-14A and leaves its alternatives unselected.

The proposed persistent CA keys use dedicated, non-synchronizing items in the user's existing login Keychain.
The Rust service would use Apple APIs and narrowly approved application access, without a shell-based private-key export.
Endpoint keys remain in service memory. Exportable Keychain storage does not imply Secure Enclave or non-exportable protection.
Separate worker and operator CA identities prevent browser trust from automatically including the worker identity.
Initial certificate policy proposes P-256 keys, 365-day CA validity, and 24-hour endpoints with renewal after 12 hours.

The operator interface uses a dedicated loopback HTTPS origin and an explicit managed, user-scoped certificate-trust installation step.
That trust change requires a reviewable fingerprint, purpose, scope, and removal receipt before future installation.
Browser and resolver compatibility remain acceptance requirements rather than assumptions.
The proposal prohibits certificate warning bypasses and silent system-wide trust changes.

The proposed browser login binds a pending challenge to a short-lived code issued by a trusted local CLI through a checked private socket.
The code uses 32 random bytes, expires after 60 seconds, and allows at most 5 failed submissions per challenge.
The resulting cookie session uses server-side authority, HTTPS, exact origin and CSRF checks, a 15-minute idle timeout, and an 8-hour absolute lifetime.
Background event traffic cannot keep the operator session alive indefinitely.
Logout or session expiry does not stop an admitted autonomous run or grant it additional authority.

D-14A establishes local account control, not human presence.
An unrestricted host agent could share that account authority. Feature workers cannot use the local account or operator pairing boundary.
D-14C would require a checked presence-gated signing credential if the author needs stronger operator authentication.
The proposal leaves exact libraries, signing, browser packaging, and the full target inventory for subsequent detailed planning.
No Keychain item, certificate, trust entry, socket, service, login, source implementation, or installed configuration changed during drafting.

## V1 certificate storage and operator login approval

The author instructed: "approve D-14A".
D-14A selects dedicated, non-synchronizing certificate key items in the user's existing macOS login Keychain.
Separate worker and operator CA identities retain their distinct trust boundaries. Endpoint keys remain in service memory.
The selected initial certificate policy uses P-256, 365-day CA validity, and 24-hour endpoints with renewal after 12 hours.

Operator login uses a checked local CLI, a private socket, and a browser-bound one-use pairing code.
The selected code policy uses 32 random bytes, a 60-second lifetime, and at most 5 failed submissions per challenge.
Operator sessions have a 15-minute idle timeout and an 8-hour absolute lifetime, with protected cookies and server-side authorization.
The author accepted local account authentication without a human-presence guarantee against unrestricted host processes.
Presence-gated login and private key files remain unselected alternatives.

The dedicated loopback HTTPS origin requires an explicit future user-scoped trust-installation operation with a reviewable receipt.
Design approval does not perform or authorize that installation during this drafting workflow.
Autonomous runs continue within their admitted authority after operator logout or session expiry.
Exact libraries, signing, supported browser evidence, and the complete implementation inventory remain planning work.
No production source, Keychain item, certificate, trust setting, credential, socket, service, or installed skill changed.

## Rust service foundation proposal

The next dependency proposal compares Tokio and Axum with either rusqlite or SQLx for SQLite control state.
The advice recommends D-15A: Tokio, Axum, and rusqlite with a dedicated bounded writer path.
The subsequent author approval below selects D-15A and leaves the SQLx alternative unselected.
Supporting candidates are Tower, Reqwest, Rustls, rcgen, and the macOS security-framework binding, with one explicit AWS-LC provider family.
The proposal preserves the existing trust, transaction, backup, and authority contracts.
It does not select the PostgreSQL broker, MLX engine, frontend framework, or final crate versions.
Exact dependency features, source checksums, native inputs, signing support, and actual linked SQLite behavior require compatibility evidence.
The proposal creates no Cargo file, lockfile, build output, dependency installation, or implementation source.

## V1 Rust service foundation approval

The author instructed: "Approve D-15A".
D-15A selects Tokio, Axum, Tower, and rusqlite with a dedicated bounded control-state writer.
The supporting library families are Reqwest, Rustls, rcgen, security-framework, and an explicitly configured AWS-LC cryptographic provider.
SQLite uses a pinned bundled build with required durability, backup, FTS5, and security behavior.
Exact versions, features, native inputs, signing, and compatibility evidence remain open.
This approval creates no dependency files, downloads, native build, installation, or source implementation.

## PostgreSQL broker evaluation proposal

The next advice recommends D-16A: evaluate a pinned PgBouncer candidate in session mode before considering a Rust wire broker.
The subsequent author approval below selects the evaluation order. A deployment-ready broker integration remains unresolved.
Session pooling reduces changes to normal client behavior. It does not establish feature-grant enforcement or active-session revocation.
The grant adapter must define exact authentication, target confinement, renewal, expiry, control-service loss, revocation, and recovery behavior.
Any derived authentication projection must preserve SQLite authority and its generation and epoch rules.
No PAM module, authentication function, credential file, or extra trusted daemon is implicitly selected.
The proposal records future driver and failure probes without running them.
A missing or failing adapter remains a design blocker. It never permits direct upstream credentials or an automatic custom protocol implementation.
No database, broker, runtime source, dependency, service, credential, configuration, or public repository changed during this drafting step.

## V1 broker evaluation plan approval

The author instructed: "Approve D-16A. Record the evaluation plan and continue detailed planning, advising on the MLX engine next."
D-16A selects a PgBouncer session-pooling evaluation before considering a custom Rust wire broker.
The author did not approve implementation or establish that the grant adapter works.
Product readiness still requires a concrete reviewed adapter and passing authentication, target isolation, renewal, expiry, revocation, and recovery evidence.
Failure remains a design blocker and cannot trigger direct upstream credentials or an automatic custom broker implementation.
No database, broker process, configuration, credential, runtime source, or compatibility probe changed or ran.

## Concrete MLX engine proposal

The next advice recommends D-17A: evaluate external Rapid-MLX in embeddings-only mode with a pinned local BF16 artifact.
The subsequent author approval below selects the Rapid-MLX evaluation path and leaves direct MLX-VLM serving unselected.
The first proposed artifact is `mlx-community/embeddinggemma-2-bf16`, retaining `google/embeddinggemma-2` as the authoritative source and reference.
The approved unquantized BF16, text-only, 768-dimensional profile remains mandatory.
The candidate must reject overflow and pass exact model, formatting, numerical, lifecycle, and access checks.

The source review found a documented embeddings-only server and text-only model loader in Rapid-MLX.
The direct MLX-VLM endpoint also exists, but its reviewed tokenization enables truncation and needs additional profile checks.
Documentation and source establish candidates rather than a working, benchmarked, or contained runtime on the user's machine.
The Rust service retains formatting, authorization, cache identity, request bounds, and checked index publication.
Engine administration and direct feature access remain outside the knowledge interface.
Exact version tuples, startup authentication, macOS process containment, numerical tolerances, and corpus quality targets remain readiness decisions.
The proposal downloads no weights, installs no package, executes no model, and creates no implementation or configuration file.

## V1 MLX engine evaluation path approval

The author instructed: "Approve D-17A engine evaluation path".
D-17A selects evaluation of external Rapid-MLX in embeddings-only mode with the local BF16 artifact candidate.
The first artifact candidate is `mlx-community/embeddinggemma-2-bf16`, with `google/embeddinggemma-2` retained as source and numerical reference.
The approved text-only, unquantized BF16, 768-dimensional profile remains mandatory.
Rust retains formatting, input and output checks, request limits, cache identity, and checked publication authority.
Approval does not establish compatibility, numerical conformance, measured performance, process containment, or final engine readiness.
Exact version tuples, startup authentication, macOS containment, and corpus acceptance targets remain planning and evidence requirements.
No model weights, dependencies, runtime, installation, profile, or implementation source changed or executed.

## Native MLX process containment proposal

The next advice compares a version-gated Seatbelt adapter with a signed App Sandbox helper around the external engine runtime.
The advice recommends D-18A as a v1 compatibility path, with its deprecated-tool dependency stated explicitly.
The subsequent author approval below selects D-18A and leaves the App Sandbox helper unselected.
The installed Apple manual marks `sandbox-exec` deprecated and recommends App Sandbox. Reading that manual did not run a sandbox probe.

The proposed Rust adapter owns the policy, exact runtime identity, arguments, descriptors, and declared filesystem and IPC allowances.
Only the single admitted loopback inference listener is available. New outbound connections and unrelated local services remain denied.
The engine receives no source workspaces, authority store, private keys, provider credentials, or operator access.
Actual Metal operation and deliberate canary denials must pass together on each supported OS and runtime tuple.
Unknown tuples or failed boundaries block engine admission without an unrestricted retry.

The proposal records limits of native unified-memory controls and of a shared engine's per-feature isolation.
It selects no Node dependency, imported sandbox policy, first-party Python inference service, or App Sandbox package.
No profile, executable, model, canary, endpoint, configuration, runtime, installation, or production source changed or ran.

## V1 native engine containment approval

The author instructed: "Approve D-18A for v1. Record the containment decision and continue detailed planning. Don't implement anything yet."
D-18A selects a Rust-controlled, version-gated Seatbelt containment path for the native MLX engine.
The author accepted the explicit deprecated-tool dependency, with qualified OS and runtime tuples and no unrestricted fallback.
Readiness requires both authorized BF16/768 Metal inference and synthetic denial checks for files, network, IPC, and descendant processes.
Actual host secrets are not probe inputs. A failed or unknown tuple blocks engine admission and preserves pending work.
The shared native engine retains its stated availability and per-feature memory-isolation limits.
The App Sandbox helper remains unselected and requires another decision if the selected path fails.
This design approval runs no sandbox, inference, installation, or compatibility probe and changes no implementation or configuration.

## Retrieval acceptance proposal

The next advice recommends D-19A: a bounded, versioned labeled corpus with explicit initial qualification targets.
The subsequent author approval below selects D-19A and leaves the pilot-first target selection unselected.
The initial public fixture proposes 120 positive queries, 40 absence or misleading-context cases, and at least 40 separate access and lifecycle cases.
Development and held-out partitions prevent tuning against the whole acceptance set.
Representative private workload evidence uses only an explicitly admitted repository and remains local.

The proposal separates numerical agreement, relevance, packed context coverage, access invariants, and performance.
It defines Hit@10, Recall@10, graded nDCG@10, exact identifier behavior, and comparison with the BM25 baseline.
Initial numerical targets are per-input cosine at least 0.999, maximum component error 0.01, and unit-norm error 0.0001.
The proposed envelope has 100,000 eligible vectors, 2 concurrent queries, batches of at most 8 inputs, and an 8 GiB knowledge working budget.
Warm end-to-end targets are p95 within 2 seconds and p99 within 5 seconds under declared measurement conditions.
These are hypotheses for qualification, not measured machine capacity or hard kernel memory guarantees.
All access and publication invariant cases must pass independently of relevance averages.

Initial ranking proposes two 100-candidate lists, equal-weight RRF with constant 60, 10 returned units, and a 6,000-token context ceiling.
Mandatory intent and constraints cannot disappear through packing. Oversized mandatory context needs decomposition or a reviewed scope decision.
The proposal adds future evaluation contracts and file targets without creating a corpus, running a benchmark, or implementing retrieval.

## V1 retrieval acceptance approval

The author instructed: "Approve D-19A. Record the acceptance targets and continue detailed planning, advising on the next decisions. Don't implement anything yet."
D-19A selects the versioned corpus strategy, independent relevance judgments, development and held-out partitions, and explicit initial qualification gates.
The corpus strategy includes 120 positive queries, 40 absence or misleading-context cases, and at least 40 independent access and lifecycle cases.
Actual dataset manifests and representative workload evidence remain reviewable artifacts rather than completed evaluation.

The approved per-input numerical gates are cosine at least 0.999, maximum component error 0.01, and unit-norm error 0.0001.
Each semantic category requires at least 27 of 30 held-out queries with grade-2 context in the top 10 and in the packed context.
Category mean Recall@10 must reach 0.85 and nDCG@10 must reach 0.80, with the declared BM25 comparison and all invariant checks.
Ranking uses up to 100 candidates per channel, equal-weight RRF with constant 60, 10 returned units, and a 6,000-token packet ceiling.
The approved envelope has 100,000 eligible vectors, 2 concurrent queries, batches of at most 8 inputs, and an 8 GiB working budget.
Warm latency targets are p95 within 2 seconds and p99 within 5 seconds. Cold local engine readiness must take at most 120 seconds.
These are qualification targets, not measured results or hard unified-memory isolation guarantees.
Mandatory intent cannot disappear through packing, and quality scores cannot offset access or authority failures.
No corpus, model, index, benchmark, dependency, runtime probe, implementation, or installed configuration changed or ran.

## Parser containment proposal and remaining planning sequence

The next advice recommends D-20A: a fresh confined Rust helper for each bounded parse batch.
The subsequent author approval below selects D-20A and leaves scoped persistent parser pools unselected.
The helper uses a separate, tighter profile through the approved Seatbelt adapter and receives source bytes through private STDIN.
It receives no credentials, network listener, model resources, authority-store access, or repository-supplied executable path.
The coordinator checks identities, UTF-8 spans, coverage, output bounds, and current source revision before publishing chunks.

Proposed limits are 2 concurrent batches, 8 files per batch, 2 MiB per file, 8 MiB total input, and 10 seconds per helper.
The proposed working budget is 512 MiB per helper within the existing knowledge budget, with at most 4 MiB output and 20,000 source units.
Crashes and limits remain explicit failures. Permitted text fallback uses a fresh helper and cannot establish complete structural coverage.
No parser, grammar, policy, fixture, or containment probe runs during drafting.

The remaining sequence covers parser lifecycle, a concrete broker grant adapter, frontend scope, environment construction, exact compatibility pins, and the full implementation inventory.
Frontend advice favors Rust-served HTML with bundled browser modules. The author selected no template or client framework through that advice.
At that stage, the broker adapter still needed a concrete mechanism. D-21A below now supplies the approved design, with evidence gates open.
Final planning must consolidate repeated decisions and preserve unresolved evidence gates before implementation approval.

## V1 parser containment approval

The author instructed: "Approve D-20A".
D-20A selects a fresh confined Rust helper per bounded parse batch with the dedicated Seatbelt profile and checked response contract.
The approved limits are 2 concurrent batches, 8 files, 2 MiB per file, 8 MiB total input, and 10 seconds per helper.
The helper qualification budget is 512 MiB within the existing knowledge budget, with 4 MiB output and at most 20,000 source units.
Permitted text fallback uses a new confined helper and cannot satisfy a required structural-coverage check.
An invalid, oversized, stale, or incomplete response cannot publish accepted chunks.
Exact helper, grammar, policy, and OS identities still require qualification. Persistent pools remain unselected.
This approval starts no parser, probe, benchmark, installation, or implementation.

## Database grant adapter approval

The author instructed: "Approve D-21A".
D-21A selects a Rust lease gate, private trusted-side PgBouncer bindings, and one connection facade inside each feature container.
The direct-driver credential alternative remains unselected.
Applications use stable local settings while the facade holds only limited broker credentials, never upstream role passwords.
The Rust gate serves as the TLS endpoint, checks bounded PostgreSQL startup metadata, and enforces a current role- and phase-bound lease.
PgBouncer retains authentication and PostgreSQL session handling, with forced restricted backend identities and no public direct listener.

The approved design separates five-minute HTTP grants from database authorization leases and phase-bound frontend credentials.
The initial lease lasts 180 seconds with renewal every 60 seconds, always within a finite admitted phase deadline.
The credential alone cannot open access when the route lease is inactive.
Revocation stops new admissions and forwarding, closes affected streams, and records broker cleanup and uncertain in-flight results separately.
Service loss closes the Rust gate. Recovery reconciles orphaned private broker work before opening routes under a fresh epoch.

The approval includes separate trusted-side brokers per active feature-role binding, one worker facade per feature, and 64 KiB relay buffers per direction.
At three features, the maximum layout is six trusted brokers and three facades, subject to admitted resource limits.
The added processes and bounded protocol adapter are explicit approved design choices, not assumed PgBouncer features.
Actual application, TLS, cancellation, channel binding, credential handling, resource limits, and failure behavior require compatibility evidence.
No schema owner credential reaches workers, and no uncertain write is automatically replayed.
No credential, configuration, socket, broker, database, dependency, runtime probe, or source implementation changed or ran.

## Browser frontend approval and next planning steps

The author approved D-22A: Askama-rendered HTML with small bundled JavaScript modules and CSS, served by the Rust service.
D-22B remains unselected. Exact dependency pins and supported-browser qualification remain open.

The approved scope covers feature pages, a chat-like activity timeline, a traceability table, capability summaries, and exact amendment forms.
The service remains the sole authority. No generic terminal, editable graph canvas, or unrestricted host command channel enters v1.
One authenticated event stream per tab reconciles snapshots, cursors, revisions, and service epochs.
Commands use durable operation receipts. Lost responses do not authorize repeated side effects.
Session expiry stops operator interaction while admitted feature execution continues.

Escaped templates, text-only DOM updates, restricted assets, request protections, and bounded logs remain explicit requirements.
The approval includes Rust security checks and a separate development-only Playwright package for browser recovery tests.
Actual macOS browser trust and pairing need their own evidence. WebKit automation or ignored certificate errors cannot substitute for that qualification.
No template, JavaScript, dependency manifest, browser, certificate, service, or implementation file changed or ran.

After this approval, planning addresses environment construction and dependency reuse, exact compatibility tuples, and the complete implementation inventory.
D-21A resolves the database adapter architecture while its authority and driver evidence gates remain open.
Final reconciliation must consolidate repeated history and require approval of the complete plan before implementation.

## Environment construction and dependency reuse approval

The author approved D-23A.
D-23A selects an approved pinned toolchain image, checked immutable package downloads, and private installations inside each task view.
D-23B remains unselected. Its use would require an explicit revised design.

The approved image contract includes the worker bridge, runner, database facade, packaged skills, and Linux toolchain without source state or secrets.
No host dependency symlink, shared writable installation, shared host skills store, or host Docker socket enters the feature.
Docker documents separate sandbox image caches. A common image digest does not promise shared disk layers across features.
The first qualification profile uses Linux Node/npm with native dependencies. Other package managers need named, checked adapters.

Environment identity includes platform, runtime ABI, lockfiles, manifests, workspace inputs, install flags, script policy, and generated outputs.
The package gateway retains registry credentials and checks current access even on cache hits.
Private packages retain repository access boundaries. Worker-modified caches cannot become trusted cross-feature inputs.
Approved eviction covers only unreferenced downloads after seven days. Retained reproducibility references remain protected.
Admission requires finite storage and installation limits. Interrupted installs cannot remove unknown work or repeat uncertain database side effects.

The approval includes image provenance, dependency receipts, gateway tests, install recovery, storage contention, and native-module qualification.
It starts no builder, image, package installation, script, cache, probe, or implementation.
Planning now addresses compatibility tuples and the future qualification sequence before completing the unified file and validation inventory.

## Compatibility qualification sequence approval

The author approved D-24A: qualify critical external adapters before building the complete workflow and interface.
D-24B remains unselected. The approval selects the build plan, not permission to implement or run probes.

The approved candidate bundle contract records exact host, worker, database, knowledge, and browser inputs with implementation and configuration identities.
Documentation, compilation, qualification, and activation remain separate states.
One initial Apple Silicon macOS profile and one Linux ARM64 worker profile bound the first support matrix.
No source review or version pin establishes actual containment, native agent control, driver compatibility, or numerical acceptance.

The future milestones cover the Rust foundation, sandbox and runner, database adapter, native knowledge paths, environments and interface, then complete integration.
Each has finite limits, named denial cases, and a failure outcome that preserves the approved authority boundary.
Experimental results cannot qualify different production code without an impact assessment and the required repeated checks.
Production admission checks actual qualified identities. Unknown inputs or changed OS policy cannot inherit old evidence silently.
The approval creates no lockfile, executable, fixture, image, credential, certificate, process, model call, installation, or implementation.

Remaining planning includes backup protection, concrete operating profiles, provider bindings, exact file allocation, and final reconciliation.
Complete implementation approval remains separate from approval of the qualification sequence.

## Local recovery approval and deferred external backup

The author approved D-25B because no external disk is available initially.
The author clarified that D-25A is the deferred option. D-24A qualification-first remains approved.
D-25A remains the preferred later protection profile when an external destination becomes available.

V1 uses checked local restoration sets with private permissions on the primary disk.
It preserves 15-minute scheduling, at least seven completed generations, protected references, and independent restoration before cleanup.
Local sets cannot establish recovery after loss of that same disk.
Active v1 admission and cleanup require no external volume, restic installation, backup encryption password, or independent recovery kit.
Failed local backup or preservation checks still block destructive cleanup under D-11A.

Restoration-set creation and checking remain separate from destination publication through a small adapter contract.
V1 implements only the local adapter, with versioned manifests and destination-specific receipts.
A later encrypted adapter reuses those sets and adds destination registration, key recovery, qualification, and a reviewed protection-policy change.
Connecting a drive does not automatically authorize initialization, transfer, or stricter admission gates.
The extension must not require changes to checkpoint acknowledgements, version MCP operations, task orchestration, or the knowledge service.

Each feature database needs rebuildable inputs or an authorized consistent logical snapshot for required non-rebuildable state.
Restoration uses a new private root, checks its content, establishes fresh authority, and reconciles uncertain external operations before resumption.
Service-managed raw credentials and certificate private keys remain outside restoration sets.
The documents retain D-25A research as explicitly deferred. Its secondary-destination gates and 30-minute age proposal do not apply to local-only v1.
No backup, key, recovery kit, repository, mount, credential, executable, service, or implementation changed or ran.

Planning continues with provider authentication, concrete operating profiles, schema bindings, and the unified file and validation inventory.

## Operator-selectable model authentication approval

The author selected D-26B with optional D-26A support and proposed that the operator choose between them.
D-26B remains the first qualification target. Both modes require separate qualification before production use.
The operator selects a configured qualified profile during setup or run admission.
Each run pins its profile revision, account reference, billing mode, model policy, data scope, and usage limits.

The installation can offer an explicit default, but a failed request cannot select another account or billing mode.
Subscription failure preserves work and waits or blocks. It cannot trigger API spending or move upstream credentials into the feature.
API setup remains optional. Approval of profile support creates no API billing authority or requirement to supply an API key now.
V1 does not switch authentication modes during an active run.
Changing modes requires preserved cancellation, external-operation reconciliation, and explicit resubmission without repeating completed work.

No API key, subscription access token, refresh credential, or operator auth cache enters the feature sandbox.
The actual selected account must demonstrate access to Luna coding, Luna review, and admitted escalation models.
A subscription login flow alone cannot establish that the proposed secret boundary works.
Q-01 must exercise the real route, child dispatch, streaming tools, renewal, revocation, metering, and refusal to fall back.
No account, billing, credential, process, model request, configuration, or implementation changed.

## Operating budget configuration approval

The author approved D-27A: versioned operator budget profiles with an explicit resolved admission receipt.
D-27B remains unselected. Actual finite installation and run values remain operator inputs before admission.
Both preserve D-11A finite limits, persisted consumption, and operator authority for increases.

The approved contract separates installation capacity, aggregate run usage, provider-specific limits, and preservation capacity.
It requires actual finite setup values and rejects missing, unlimited, stale, or incompatible inputs.
No guessed paid allowance or hardware-derived spending permission becomes active by default.
Profiles must preserve the approved numerical ceilings and distinguish backend enforcement from host monitoring.
Child work, review, retries, restarts, and uncertain provider usage remain part of aggregate accounting.
Profile edits cannot silently increase an active run's authority or reset consumption.
The approval creates no budget configuration, provider request, reservation, process, or implementation.

After this choice, planning continues with source and schema adapter bindings, qualification work packages, and the unified file and validation inventory.

## Git source adapter approval

The author approved D-28A: a pinned Git executable behind typed Rust operations, service-owned repositories, and constrained subprocess profiles.
D-28B remains unselected. Exact builds and separate local and remote process profiles still need qualification.
The Rust rewrite still owns source policy, reservations, intents, manifests, evidence, and integration receipts. It does not rewrite Git.

The approved command boundary excludes worker-supplied Git commands, administrative paths, remotes, executable configuration, and inherited global settings.
Dedicated local and remote process profiles need their own qualification rather than inheriting MLX or parser evidence.
Remote transport receives only its scoped trusted-side credential. No provider secret reaches a worker or source artifact.

Source manifests preserve exact object content and supported path, mode, and link identities without checkout filters or archive omissions.
Unsupported Git-dependent builds, submodules, or large-file content fail admission until their separate compatibility path exists.
Conditional ref updates retain expected-head checks and Git/SQLite intent reconciliation. Conflicts and ambiguous pushes cannot silently advance or overwrite source.
Git object retention follows unresolved operations, evidence, backups, and preservation references.

Qualification covers exact round trips, hostile configuration, denied host access, conflicts, concurrent updates, process loss, and interrupted publication.
This approval starts no Git probe, changes no ref or source, and creates no executable, dependency, policy, credential, or implementation.
After the source choice, planning addresses the database schema adapter, bounded qualification packages, and the unified file and validation inventory.

## Database schema adapter approval

The author approved D-29A: typed PostgreSQL schema plans rendered by the trusted Rust compiler and applied as one reviewed transaction.
D-29B remains unselected. Repository profiles and supported migration metadata still require their qualification contract.
Both preserve the trusted coordinator, restricted worker roles, independent review, exclusive database phase, and no worker owner credential.

The initial typed profile covers bounded table and column changes, ordinary indexes, supported constraints, and predefined permission recipes.
Destructive operations need their admitted data-loss authority and preservation evidence.
Custom SQL, server code, advanced RLS changes, arbitrary data migration, and non-transactional operations remain outside the approved initial profile.
Repository and ORM migration metadata need a named qualified adapter. Ordinary database query compatibility does not establish migration compatibility.
Unsupported generators cannot fall back to a host package script or application owner connection.

Review binds the structured plan, exact SQL preview, compiler profile, source, target, permissions, and prior schema.
The direct trusted-side executor uses a restricted non-superuser schema role and a qualified PostgreSQL client and TLS path.
It applies schema changes and the operation journal in the same database transaction, then reconciles the separate SQLite receipt.
A missing journal row cannot prove rollback while the prior backend might still commit.
Unknown outcomes block the database phase rather than replaying a migration or a generic undo script.

Q-02 must exercise real roles, supported operations, metadata, hostile inputs, phase exclusion, lost commits, delayed backends, journal conflicts, and stale evidence.
The approval starts no database operation and creates no schema, credential, SQL file, dependency, process, or implementation.
After this choice, planning completes initial repository qualification packages and the unified file, fixture, migration, and validation inventory.

## Initial repository acceptance scope approval

The author approved D-30B: public reference qualification followed by one pinned Drizzle profile and a representative operator-admitted private application pilot.
D-30A remains unselected. D-24A still requires public or synthetic qualification before private application processing.

Read-only package intake found Drizzle ORM 0.39.3 and Kit 0.30.4 in the prepared-parent example's lockfile.
These versions identify a candidate profile, not tested compatibility or permission to upgrade dependencies.
Current Drizzle generation and migration documentation describes source artifacts and database history that need separate qualification for those exact versions.

The approved Drizzle adapter contract must reconcile generated SQL, snapshots, source journal, reviewed typed operations, exact applied SQL, and database history.
It cannot mark another artifact as applied, accept a stale checksum, or use raw SQL or a worker database push to bypass D-29A.
Q-02 must also test subsequent generation, concurrent history changes, lost commit responses, and restoration without repeating the migration.
A named framework profile cannot claim all Drizzle or arbitrary custom migration support.

The operator selects the private pilot and its data, baseline, feature, and budget authority.
Private processing waits for the relevant containment and gateway gates. Private artifacts remain local and do not enter the public repository.
The approval changes no application package, lockfile, schema, database, credential, source, process, or implementation.
After this scope decision, planning completes bounded qualification packages and the unified source, schema, fixture, packaging, migration, and validation inventory.

## Unified file inventory approval after D-30B

The author approved D-30B and requested continued detailed planning and a unified file inventory without implementation.
P-11 now allocates 454 exact repository paths: 382 create actions, 14 change actions, and 58 retained legacy files.
Every row states its dependency batch, action, rationale, and future checks.
The allocation covers all 166 explicit file references collected from the earlier scoped tables.
Drafting created none of the listed source, schema, fixture, package, lockfile, policy, or skill files.

The approved layout keeps the single trusted host package at the repository root with Rust source under `rust/`.
Separate workspace packages hold pure wire types, the Linux worker, and the confined parser helper.
The legacy Python source, tests, installer, and `skills/ub-execute` remain unchanged.
The separate v1 skill source under `skills/spec-relay` prevents repository edits from changing the installed legacy skill before activation.
No file deletion or external backup engine installation appears in the v1 inventory.

The validation matrix defines future static, build, behavioral, sandbox, database, knowledge, browser, quality, preservation, and activation-preview commands.
These interfaces still need implementation. No Cargo command, package installation, runtime test, model request, or private pilot ran during drafting.
Qualification requires exact real artifacts, finite operator budgets, public fixtures first, and separately admitted private evidence.
Skipped native tests cannot count as successful boundary qualification.

Read-only pinned Drizzle source shows separate migration-file hashes and latest-timestamp application behavior.
The adapter must check complete admitted history and exact hashes rather than infer consistency from a successful native migration.
The prepared-parent lockfile also contains Postgres.js 3.4.9 as a candidate client input, without proving its live connection path.
Public golden fixtures must come from the exact upstream generation path and independent review, not the compiler under test.

Path allocation does not resolve unsupported subscription routing, native process qualification, reference encoding, analyzer language coverage, or actual database recovery.
The inventory keeps these as explicit acceptance gates and preserves the required Drizzle pilot.
Remaining planning covers wire and state contracts, bounded qualification packages, and predecessor reconciliation before final plan approval.
The author approved the unified inventory. At that stage, the complete Detailed Implementation section still needed its separate approval.

## Closing contract and transition draft

The author approved the unified inventory and requested continued final planning.
The closing section now defines common value types, request identity, current authority, and required fields for all 39 approved schema targets.
It also defines the finite worker tool catalog, pending native assignment flow, operator exclusions, revision guards, and lifecycle transitions.
No new file target changes the approved 454-path allocation.

An identical retry preserves its operation identity and payload digest.
A recognized payload repair uses a linked successor while preserving the original logical retry, budget, and deadline counters.
A new request ID cannot bypass an uncertain schema, integration, delivery, or cleanup business transition.
Receipt lookup still needs current authority. A cursor, source hash, agent label, or claimed approval grants none.

Run completion, delivery, cancellation, preservation, backup, and cleanup remain separate records with guarded transitions.
Parallel sibling progress does not invalidate unmerged task bytes. Combined integration still requires current candidate evidence and exact expected-head checks.
Compaction or recovery must restore governing context from durable records without claiming that a model always followed it correctly.
Required tests and independent semantic review remain part of acceptance.

The host durability contract adds explicit Git synchronization settings and the macOS SQLite fullfsync profile for qualification.
Filesystem publication still needs a checked platform sequence before acknowledgement.
Process interruption tests cannot prove survival of every hardware failure, and D-25B still excludes recovery after primary disk loss.

Q-00 through Q-05 packages now bind candidate inputs, real test paths, finite authority, fixtures, expected outcomes, and stopping conditions.
Build input resolution, operator setup, and measured qualification remain distinct from author approval of the design.
Unproved subscription routing, native capabilities, containment, model conformance, analyzers, and Drizzle pilot behavior remain acceptance gates.
No Cargo command, runtime test, package installation, model call, private pilot, configuration, or implementation ran or changed.

At that stage, the complete Detailed Implementation section awaited author review of its closing contracts and conditional sequence.
The approval below resolves that gate without authorizing implementation, activation, or publication.

## Complete Detailed Implementation approval and final reconciliation

The author instructed: "Approve the complete Detailed Implementation section and proceed to final design reconciliation".
This approves the full conditional design, including its inventory, wire fields, worker tools, lifecycle transitions, and qualification packages.
It does not authorize implementation, installation, activation, private processing, publication, or model requests.

The final audit reread the original context and later author decisions.
It found no unresolved contradiction or unapproved architecture addition.
The design records coverage for the original requirements and identifies the author approvals for later architecture and dependency choices.
It preserves the D-25 correction: the author deferred D-25A, selected D-25B, and retained D-24A approval.

The prepared-parent flow retains explicit source and database exports plus compatible private dependencies.
Later containment and environment decisions exclude host node_modules symlinks from feature sandboxes.
This changes the preparation mechanism without removing its purpose.
The audit also distinguishes settled architecture from candidate build values, operator setup authority, and measured qualification.

The working copy lacked the preceding turn's closing-contract section when reconciliation started.
The drafting session retained that section and its refinements. Reconciliation restored them before checking the approved contracts against the predecessor.
No implementation target or dependency changed. The unified allocation remains 454 paths and 39 schema definitions.

The design records unresolved runtime evidence rather than successful qualification.
Required subscription routing, native child controls, containment, source durability, database recovery, numerical conformance, analyzer support, and private pilot results remain future gates.
Only Markdown design artifacts changed during reconciliation. No runtime tests or implementation ran.
At that stage, the final save-location choice remained pending under EGM Draft.

## Final design destination approval

The author accepted the proposed destination: `docs/designs/spec-relay-autonomous-feature-harness.md`.
The [final design](docs/designs/spec-relay-autonomous-feature-harness.md) preserves the approved sections, inventory, closing contracts, and predecessor reconciliation.
The draft and chronological decision history remain available.
Finalization adjusts relative document links for the selected directory and records design completion.
The destination contained no existing document or sitemap before finalization.

The future implementation inventory remains 454 paths with 39 schemas.
The final document is a separately approved design artifact rather than a new implementation target.
Independent EGM Review remains the next recommended step.
This approval authorizes document finalization only. It does not authorize implementation, installation, runtime qualification, activation, or publication.

## Accepted review corrections: C-01 through C-16

The author replied `auto accept` to all 16 Goldfish correction proposals.
This approves the stated design selections and their application to the documentation.
It authorizes no implementation, probes, database work, downloads, installation, or publication.

The revised design defines batch features and skeleton timing, physical SQLite migrations, and normalized route/command/error contracts.
It selects typed PostgreSQL recipes, complete catalog fingerprints, and pinned custom-format snapshot/restore tools with trusted authority.
It preserves red-to-green evidence, TDD exceptions, filesystem metadata/refusal rules, and immutable applicable repository instructions.
C-09 selects R-09A: one bounded trusted database microVM around shared PostgreSQL.
The feature-worker topology remains unchanged. Shared database availability remains an explicit limitation.

The same 454 paths and 39 schema filenames remain. Accepted batch timing and definition fields change within that allocation.
All 16 document corrections apply, with zero contested, escalated, declined, or unapplied items.
The original review remains historical evidence. A post-change independent review remains pending.
See the [resolution report](../goldfish_review_report.md) and [revised design](docs/designs/spec-relay-autonomous-feature-harness.md).

*Prepared as context for EGM Draft.*
