# Spec Relay autonomous feature harness

- **Author:** thefuzzybear
- **Status:** Approved design with C-01 through C-16 applied. Post-resolution independent review remains pending.
- **Date:** 2026-11-11
- **Predecessor:** [Discussion context](../../discussion_summary.md)
- **Implementation baseline:** Spec Relay 0.3.0, commit `90588d7ef401895a259d210cb048b4bf47a7a896`.
- **Scope:** Design only. This design does not authorize implementation, deployment, or publication.

## Overview

Spec Relay will execute a reviewed feature specification within an approved environment and permission envelope.
Codex prepares the feature branch, specification, runbook, and environment requirements.
A separate harness accepts that package and manages execution through completion, recovery, verification, and cleanup.

The author selected a full Rust rewrite for Spec Relay's own runtime and services on 2026-11-11.
External components keep their own implementations. The rewrite must preserve required behavior and evidence contracts.

The author approved Docker Sandboxes and a Rust adapter for Codex App Server on 2026-11-11.
Each feature receives a mountless microVM containing its feature worker container.
Codex executes inside that container. Durable services and provider credentials remain outside it.

For v1, SQLite stores authoritative control state alongside a local immutable artifact store.
Git remains the source backing store. Workers access state through authenticated services rather than database files.

The v1 host deployment uses one long-lived modular trusted Rust service.
Its modules own coordination, version operations, knowledge coordination, gateway policy, and drift checks.
Feature worker containers, Codex, Docker's sandbox runtime, and the embedding engine remain separate runtimes.

Each feature execution receives one worker container.
The container contains the feature orchestrator, coding agents, reviewers, tools, and checks.
Three concurrent feature executions use three worker containers.
Task agents receive private source views inside their feature environment.
For v1, those views are private snapshot directories rather than linked Git worktrees or filesystem overlays.
The task's durable identity does not depend on a host worktree or a particular container instance.

The harness supplies a Git-backed version MCP, local knowledge retrieval, credential gateways, and durable execution records.
These shared services operate outside the feature containers.
For v1, they are logical services within the single trusted Rust process rather than separately deployed applications.
The feature orchestrator assigns tasks and coordinates integration.
Services enforce approved scope, source versions, permissions, and state transitions independently of the agent's instructions.

The knowledge service provides context for the run's recorded staging baseline and its feature changes.
It uses `google/embeddinggemma-2` locally in text-only mode, alongside lexical retrieval within explicit resource limits.
The approved embedding profile uses native MLX, unquantized brain floating-point 16-bit (BF16) weights, and 768 output dimensions.
It records the source and validity of retrieved information.
Task ownership comes from atomic reservations, even when ownership information also appears in search results.

The harness preserves approved intent and progress after a container or agent fails.
A replacement continues the same logical execution from durable checkpoints.
Graph-based checks connect requirements to tasks, source changes, and evidence.
Independent review checks semantic alignment where mechanical rules cannot decide it.

The existing UBMode progression remains part of execution: First Make it Work, Then Make it Right, and Follow Practice.
The current coding and review policy also remains: Luna for coding and Luna for independent review.
Explicit escalation records the reason and the replacement assignment.

The application shows feature progress, conflicts, verification, recovery, and exceptions that need attention.
Closing the interface does not stop an execution or remove its records.

## The Problem

The current Spec Relay workflow supplies task ownership, separate worktrees, quality checks, evidence, recovery aids, and preservation checks for cleanup.
Its native agents still share host access.
The [current README](../../README.md#recovery-and-limits) explicitly describes this cooperative boundary.
It does not provide the enforced host isolation that the author now requires.

A separate worktree prevents some accidental source contamination.
It does not restrict access to host files, provider credentials, network destinations, or privileged tools.
Creating more worktrees also increases environment setup and cleanup without defining durable task ownership or safe external operations.

Containers address only part of this problem.
A container cannot establish whether a task owns a source path or whether an external write succeeded before a timeout.
Removing a container can lose unpreserved work.
Restarting it can repeat an action or restore an obsolete agent unless the harness reconciles durable state first.

Long executions create two further problems.
An agent can lose important constraints as its context changes.
Giving every agent the entire specification, repository, and conversation increases context size and exposes unrelated information.
The system needs bounded task context and a durable account of approved intent.

A knowledge index and a graph also have limits.
Retrieved findings can be stale or incorrect.
A requirement link can point to code that does not satisfy the requirement.
The design must combine mechanical checks, source provenance, and independent review before it reports completion.

## Goals

The following identifiers remain stable as later sections add contracts and verification details.
Each goal states an outcome and the evidence that the final design must require.

### G-01: Execute the prepared feature within one container

The harness accepts a feature package containing a specification, runbook, source identity, and environment requirements.
Each active feature has one worker container with its orchestrator and task agents.
Failure replacement may create a new instance for the same logical run.
Concurrent feature runs must not share mutable source views or writable environment state.

**Required evidence:** Concurrent feature scenarios demonstrate separate source state, task records, and writable runtime resources.
Replacement scenarios demonstrate continuity of the original run identity.

### G-02: Enforce the host boundary

Feature containers receive only approved files, tools, services, and network access.
They receive no raw provider secrets, host credentials, unrestricted host filesystem mounts, or host container management socket.
An external service must not expose equivalent host access through a tool or connector.

**Required evidence:** Boundary tests attempt access through filesystem, network, process, and tool interfaces.
The technical plan must state the threat model, backend limits, and supported host configurations.

### G-03: Preserve versioned task work through the version MCP

Each task has an immutable base identity, a private source view, and durable proposed revisions.
The version service preserves accepted checkpoints outside the feature container.
The orchestrator coordinates integration into the feature result.
Conflicts retain the original proposal and return actionable source and contract context to the assigned agent.

**Required evidence:** Concurrent edits, conflicting proposals, interrupted checkpoints, and interrupted integration retain recoverable versions.
Integration checks bind to the exact candidate that the service accepts.

### G-04: Enforce task ownership separately from retrieval

The harness grants atomic reservations over paths, interfaces, and shared resources.
It checks overlapping write scopes and records authorized scope changes.
Worker replacement revokes obsolete ownership and rejects writes from an earlier lease generation.
Completed assignments remain in the audit history.

**Required evidence:** Simultaneous claims cannot grant conflicting ownership.
An expired or replaced worker cannot commit a new state transition through the services.

### G-05: Supply local knowledge with source provenance

The knowledge service supports lexical and local semantic retrieval.
Local semantic retrieval uses `google/embeddinggemma-2` in text-only mode.
It separates accepted staging knowledge from findings and changes in each feature run.
Each result identifies its source revision, validity, and acceptance state.
Queries respect repository access and the run's baseline, even when staging advances.

**Required evidence:** Retrieval tests cover stale chunks, changed symbols, removed content, unaccepted findings, and isolation between feature runs.
The system does not need a hosted embedding API.

### G-06: Give each agent sufficient bounded context

A task packet identifies its requirements, acceptance criteria, constraints, non-goals, scope, interfaces, source versions, and required checks.
The agent can request further relevant context within its permission envelope.
The original source remains available through references when a summary omits necessary detail.

**Required evidence:** Representative tasks execute from their packets and controlled retrieval.
The verification plan measures relevance, missing context, and context size against author-approved targets.

### G-07: Broker credentials and external authority

Workers request approved external operations through authenticated gateways.
The gateways retain provider credentials outside feature containers and apply operation, resource, duration, and quota limits.
Worker grants expire or become invalid after revocation.
All outbound access uses approved routes or remains blocked.

**Required evidence:** Tests cover unauthorized operations, direct network bypass, redirects, credential reflection, grant reuse, and revocation.
Application logs, agent context, and knowledge records exclude provider secrets and gateway credentials.

### G-08: Preserve prepared environments without granting schema authority

The harness uses declared dependencies and a known database baseline from the prepared feature workflow.
Workers receive isolated writable runtime state and limited database access.
They submit schema proposals for a restricted coordinator operation.
Accepted schema changes invalidate affected evidence and update the environment state used by later tasks.

**Required evidence:** Workers cannot apply schema changes directly or change another feature's database.
Tests cover schema proposal review, interrupted application, and propagation to dependent tasks.

### G-09: Resume durable work after interruption

Approved intent, task progress, acknowledged checkpoints, evidence, operation records, retry schedules, and environment identities survive worker loss.
Recovery establishes current ownership before it dispatches replacement work.
It reconciles in-flight operations and preserves unresolved outcomes.
Recovery restores logical progress without depending on a model's private internal state.

**Required evidence:** Fault injection covers agent exit, container loss, harness restart, and interrupted durable writes.
Every acknowledged checkpoint remains recoverable under the stated storage failure model.
Laptop shutdown suspends execution until the host and runtime return.

### G-10: Recover from service errors within explicit limits

The harness distinguishes transient errors, invalid requests, permission failures, quota exhaustion, and uncertain external writes.
It persists retry decisions and applies bounded repair or retry policies.
Independent tasks can continue when their dependencies and permissions permit it.
Unresolved failures enter a durable blocked or waiting state with an actionable reason.

**Required evidence:** Tests cover throttling, provider outages, invalid requests, interrupted streams, and ambiguous writes.
Recovery must not produce unbounded retries, duplicate external effects, or unauthorized permission expansion.

### G-11: Detect departures from approved intent

The drift model retains separate versions of approved intent, planned work, and observed changes with evidence.
It checks missing requirement coverage, unauthorized scope, changed contracts, and unjustified additions.
Independent review evaluates semantic alignment and unnecessary complexity.
Necessary tests and supporting changes do not count as drift merely because they enlarge the graph.

**Required evidence:** Drift scenarios include omitted requirements, unrelated abstractions, misleading requirement links, and legitimate supporting changes.
An agent cannot remove a detected mismatch by editing the approved specification.
Authorized amendments create a new recorded revision.

### G-12: Preserve UBMode and model policy

Execution retains behavior checks, refactoring, configured UB quality checks, and independent task and final reviews.
Luna performs coding. Luna performs reviews.
Escalation requires a recorded reason and a new authorized assignment.
Requested model settings and verified host metadata remain distinguishable.

**Required evidence:** Assignment and review records identify the candidate, role, requested model, available model provenance, and escalation reason.
A worker cannot approve its own candidate.

### G-13: Complete and clean without losing work

Completion requires requirement coverage, current combined-source checks, independent review, and durable delivery records.
The harness preserves required outputs and recovery artifacts before removing the feature container.
Cleanup must preserve unresolved or unrecognized work until the preservation policy permits removal.
An incomplete cleanup remains visible after feature completion.

**Required evidence:** Cleanup tests cover dirty files, ignored files, unresolved proposals, active writers, interrupted archives, and failed removal.
Restoration checks demonstrate that preserved artifacts recover the required source and records.
Cleanup failure does not restart completed implementation.

### G-14: Make autonomy inspectable and bounded

The application shows each feature's requirements, work, checks, conflicts, capabilities, recovery state, and next action.
The runbook defines delivery authority, retry budgets, resource limits, and conditions that require attention.
The orchestrator can act autonomously within that envelope.
It cannot enlarge the envelope or claim success from a process exit alone.

**Required evidence:** Run records explain completion, waiting, blocked work, and recovery without depending on the live chat history.
Closing the interface preserves active runs.
Revocation stops new authorized actions while the system reconciles actions already in flight.

### G-15: Rewrite the Spec Relay runtime in Rust

Spec Relay's own execution runtime and new services use Rust.
The design must account for existing MCP operations, model policy, checks, recovery records, parent environments, and preservation requirements.
External components, including Codex and embedding engines, remain separately versioned dependencies.
Rust does not replace the sandbox or permission controls.

**Required evidence:** The migration plan maps existing behavior to Rust contracts and verification scenarios.
Performance claims require measurements against a stated workload.

## Non-Goals

- Replace Git or build a general-purpose centralized version control system.
- Require one container for each task or agent in the initial topology.
- Claim a separate security boundary between agents that share a feature container.
- Give workers arbitrary host access, unrestricted outbound access, or authority to grant themselves new permissions.
- Require a paid embedding API or a cloud knowledge service.
- Treat retrieved content, model confidence, hashes, or graph links as proof of semantic correctness.
- Guarantee preservation of edits that never reached an acknowledged checkpoint.
- Treat stopping a container as rollback of an external side effect.
- Execute while the laptop or required local runtime is unavailable.
- Automate release management for main as part of this design.
- Retain Python as the implementation language for the rewritten Spec Relay runtime.
- Implement, install, deploy, or publish the future system during this drafting workflow.

## Qualification and operator inputs

The author approved the architecture and complete Detailed Implementation section.
The following inputs and measured results remain mandatory before the corresponding execution or activation gate.
They do not authorize a different architecture, unsupported fallback, or implementation during drafting.

| ID | Required input or evidence |
|---|---|
| O-01 | Pin and qualify the actual Docker Sandboxes, macOS, worker image, routing, and denied-host-interface tuple under Q-01. |
| O-02 | Qualify native child control, model provenance, continuation, and the selected credential route through the actual App Server adapter. |
| O-03 | Resolve exact D-15A build inputs within the approved module and file allocation. Record linked native dependencies and signing identities. |
| O-04 | Check SQLite synchronization, Git objects and references, artifact publication, local restoration, and fault recovery on the actual filesystem. |
| O-05 | Qualify snapshot fidelity, supported source paths, expected-head integration, interrupted refs, and the registered Git transport. |
| O-06 | Pin Google, MLX, tokenizer, parser, and reference-encoder inputs. Pass D-19A numerical, relevance, coverage, capacity, latency, and access gates. |
| O-07 | Qualify D-13A, D-14A, D-21A, and the operator-selected provider profile, including real authentication, revocation, TLS, and secret exclusion. |
| O-08 | Qualify pinned images, private dependencies, restricted database roles, typed schema changes, exact Drizzle history, and the required admitted pilot. |
| O-09 | Qualify browser trust and pairing, event recovery, managed installation, and the per-user lifecycle on the advertised host profile. |
| O-10 | Check graph authority, stale amendments, context restoration, mechanical drift cases, and independent semantic review against the approved contracts. |
| O-11 | Supply actual finite operator budgets, delivery authority, and retention capacity. D-25B needs local recovery only. D-25A remains deferred. |

## Technical Plan (Architecture)

### Approved choices and limits

| Component | Selected design and decision refs | Remaining gate |
|---|---|---|
| Runtime | Rust-owned Spec Relay logic. External tools retain their own runtimes. | Exact builds and behavior parity. |
| Worker isolation | One mountless Docker Sandbox microVM and worker per feature. | Actual backend, network, mount, and native-runner controls. |
| Trusted control | One modular Rust service, SQLite WAL/FULL, immutable artifacts. D-01A, D-02A, D-15A. | Linked durability and recovery evidence. |
| Source | Git-backed service, private task snapshots, serialized checked candidates. D-03A, D-28A. | Fidelity, transport, conflict, and interrupted-ref results. |
| Identity | Feature grants, HTTPS bootstrap, Keychain certificate keys, local-account pairing. D-04A, D-13A, D-14A. | Exact platform identity and revocation evidence. |
| External operations | Operation-specific gateways and selected provider profiles. D-05A, D-26B, optional D-26A. | Qualified routes and separate billing authority. |
| Database | Private feature databases in one bounded trusted database microVM, lease gate, poolers, reviewed typed schema, and required Drizzle profile. D-06A, D-16A, D-21A, D-29A, D-30B, C-09/R-09A. | Protocol, privilege, schema, restoration, and pilot results. |
| Retrieval | Local EmbeddingGemma 2, native MLX, BF16/768, lexical and exact dense retrieval with reciprocal rank fusion (RRF), which combines ordered result lists. D-07A, D-09A, D-17A, D-19A. | Exact model/engine, numerical, relevance, capacity, and latency gates. |
| Parsing | Structure-aware chunks and fresh confined helpers. D-08A, D-18A, D-20A. | Actual process policy, grammar coverage, and limits. |
| Interface | Local authenticated browser pages, server-sent events (SSE), typed commands, and per-user supervision. D-10A, D-22A. | Real browser trust, pairing, recovery, and lifecycle evidence. |
| Execution policy | Finite budgets, persistent counters, explicit delivery, and preserved legacy runs. D-11A, D-27A. | Actual operator values and integrated acceptance. |
| Drift authority | Operator-controlled intent with bounded autonomous planning. D-12A. | Current-context and amendment checks. |
| Environments | Pinned images, checked downloads, and task-private installs. D-23A. | Actual ABI, package, and recovery results. |
| Release sequence | Qualification first, then integrated acceptance. D-24A. | Required milestone results. |
| Preservation | Local checked restoration sets. External encrypted destination deferred. D-25B, deferred D-25A. | Exact local restoration and cleanup inventory. |
| File allocation | P-11 exact inventory and closing contracts. | Accepted resolution amendments and implementation evidence. |

The selected decisions govern v1. Candidate inputs and measured results remain distinct from architecture approval.
The author accepted C-01 through C-16. Their integrated contracts govern the revised design.

The [decision note](../sandbox-runner-advice.md) preserves backend and runner alternatives.
The Qualification and operator inputs section lists actual setup and evidence still required.

### System boundaries and data flow

```mermaid
flowchart TB
    Prep[Codex: feature branch, spec, runbook]
    UI[Spec Relay application]
    subgraph Trusted[Trusted host boundary outside feature sandboxes]
        subgraph Service[One modular trusted Rust service]
            Harness[Harness and recovery controller]
            Version[Git-backed version MCP and reservations]
            Knowledge[Local knowledge coordination]
            Gateway[Credential and operation gateway policy]
            Drift[Drift checks and review coordination]
        end
        Durable[SQLite, Git, and local artifact store]
        Embedding[Local embedding engine]
        subgraph DatabaseEnvelope[Bounded trusted database microVM]
            PostgreSQL[Shared PostgreSQL service: private feature databases]
        end
    end
    subgraph Feature[One Docker Sandbox microVM per feature]
        subgraph Worker[One feature worker container]
            Bridge[Rust runner bridge]
            Codex[Codex App Server]
            Orchestrator[Feature orchestrator]
            Agents[Coding agents and independent reviewers]
            Views[Private task views and checks]
        end
    end
    Provider[Approved provider and service endpoints]
    Prep --> Harness
    UI <--> Harness
    Harness <--> Durable
    Harness -->|restricted control| Bridge
    Bridge <-->|local STDIO| Codex
    Codex --> Orchestrator
    Orchestrator --> Agents
    Agents --> Views
    Orchestrator --> Version
    Agents --> Version
    Agents --> Knowledge
    Codex -->|mediated model traffic| Gateway
    Agents -->|scoped external operations| Gateway
    Version --> Durable
    Knowledge --> Durable
    Knowledge -->|bounded local inference| Embedding
    Harness --> Drift
    Drift --> Durable
    Gateway --> Durable
    Gateway --> Provider
    Gateway -->|restricted database leases| PostgreSQL
    Harness -->|reviewed schema and snapshot operations| PostgreSQL
```

The diagram shows logical modules within the selected trusted Rust service and the runtimes and stores outside that process.
Module boundaries do not provide operating system isolation within the service.
The worker bridge remains inside each feature container and exposes no general host execution interface.
Multiple features receive separate microVMs and worker containers.
They may use the same trusted services under separate run identities and access rules.
C-09/R-09A places shared PostgreSQL in one separate bounded trusted database microVM.
Its shared availability risk and required backend resource controls remain explicit.

The sandbox proxy and Spec Relay gateways have different responsibilities.
The proxy enforces the permitted network routes.
Spec Relay authorizes operations, resources, quotas, and run ownership.
The final gateway composition must prevent a direct allowed route from bypassing these operation limits.

### Responsibilities and authority

| Component | Owns | Must not own or expose |
|---|---|---|
| Preparation workflow | Reviewed spec, feature branch, runbook, and environment declarations | Execution success claims without evidence |
| Rust harness | Run lifecycle, approved policy, generations, scheduling, and recovery | Model-generated authority to enlarge policy |
| Feature orchestrator | Task planning, context requests, conflict coordination, and integration requests | Raw provider credentials or unilateral spec amendments |
| Runner adapter and bridge | Allowed runner actions, event translation, and session identities | Arbitrary host execution or an unrestricted host RPC tunnel |
| Version MCP | Source revisions, task reservations, integration intents, and accepted feature head | Trust in a worker-supplied path or claimed role |
| Knowledge service | Versioned source context, findings, retrieval, and index provenance | Task ownership, execution permissions, or authoritative spec changes |
| Gateways | External authorization, credential injection, limits, and operation receipts | Provider secrets in agent-visible responses or logs |
| Application | Inspectable state and authorized user controls | Sole ownership of execution state or process lifetime |

The trusted services receive no authority from text retrieved by an agent.
They authenticate the feature execution before accepting a state-changing request.
Agent identifiers record attribution. They do not authenticate a worker by themselves.

### Admission contract

Admission receives a feature execution package with these records:

| Record | Required content |
|---|---|
| Approved intent | Specification revision, stable requirement IDs, acceptance criteria, non-goals, and approved decisions |
| Source manifest | Repository identity, feature commit, staging baseline commit, and source selection rules |
| Task plan | Dependencies, write scope, shared resources, acceptance criteria, and required checks |
| Environment manifest | Worker image identity, tool versions, dependency declarations, and database baseline |
| Permission policy | Approved service operations, resource scopes, model policy, delivery authority, and revocation rules |
| Runbook | Retry and resource budgets, recovery rules, completion criteria, retention, and exception handling |
| Instruction bundle | Exact applicable repository instructions, precedence, scopes, provenance, and approved adaptation |

The harness snapshots approved records before it provisions work.
An active run refers to immutable revisions rather than a floating branch name or an editable chat message.
Admission rejects missing authority, unresolved blocking requirements, or unsupported required controls.
It must not silently weaken the package to make a run start.

The feature branch and staging may advance after admission.
The run retains its original baseline until it records an authorized baseline update.
That update identifies affected tasks, context, and evidence before work continues.

### Sandbox and environment lifecycle

The harness provisions a mountless Docker Sandbox and creates its feature worker container through the sandbox's private engine.
The feature receives only the selected source snapshot and approved configuration.
It receives no host home directory, credential store, unrestricted filesystem mount, or host Docker socket.
Host-side lifecycle calls use trusted identifiers rather than worker-supplied shell commands.

The backend configuration disables unnecessary SSH, clipboard, writable shared skills, and host MCP integrations.
Network policy blocks unapproved routes, including direct access to host, LAN, metadata, and peer feature endpoints.
Verification must cover alternate protocols and routes supported by the pinned backend.
Setting an HTTP proxy variable alone does not satisfy this requirement.

The image contains the Rust execution bridge, approved skills, and pinned runtime dependencies.
It contains no provider credentials.
Source revisions and task assignments remain run data rather than mutable image state.
The environment manifest identifies the actual image, architecture, dependencies, tools, and database state used for checks.

The prepared parent workspace remains an input to provisioning.
The preparation workflow exports selected source and database state through explicit operations.
It does not mount the parent workspace into the feature environment.
Host dependency symlinks do not cross this boundary.
Dependency reuse must preserve platform compatibility and prevent shared writable caches from contaminating another feature.

A feature database uses its declared baseline and worker restrictions.
A worker submits schema changes as a proposal.
The coordinator requires independent review before it applies an authorized schema operation.
The coordinator records the resulting schema identity. It reconciles an interrupted operation before any retry.
Affected tasks receive updated context, and affected evidence becomes stale.

### Durable state and identifiers

The durable service retains these records outside disposable feature filesystems:

- Approved specification, policy, runbook, and their revision history.
- Run, feature, container, microVM, runner session, task, and attempt identities.
- Source revisions, acknowledged checkpoints, proposals, and accepted integration heads.
- Reservations, lease generations, revocations, and scope changes.
- Check definitions, evidence, reviews, environment manifests, and delivery receipts.
- External operation intents, outcomes, reconciliation records, and retry schedules.
- Graph revisions, knowledge provenance, findings, and cleanup preservation manifests.

Git object identities follow the repository's object format.
Spec Relay manifests include an explicit digest algorithm and content digest.
Hashing identifies content and detects changes. It does not encrypt records, authorize a request, or reserve a path.
SQLite holds authoritative control records outside all feature environments.
The local artifact store holds immutable referenced content, while Git holds source objects.
The detailed persistence contract below defines transaction boundaries, publication, acknowledgements, backup, and restoration.
D-15A selects rusqlite. Exact native-library pins and final deployment parameters remain open before implementation.
An append-only application event record is distinct from a database engine's internal write-ahead log.

Run-scoped mutations bind the authenticated run identity and recorded feature generation.
Installation-scoped mutations bind installation identity and the recorded authority epoch through the [receipt scope contract](#installation-and-run-receipt-encoding-v1).
Each mutation carries an operation identity and the expected revisions required by its registered operation.
The service records the accepted outcome for safe repeated requests.
It rejects obsolete generations, invalid authority, and conflicting expected revisions under the selected replay rules.
An operation identity cannot guarantee exactly-once execution by an external provider.

### Git-backed version MCP and private task views

The version service manages task changesets independently of container instances.
Opening a task view records its immutable base revision, approved write scope, reservation, and current attempt.
The worker bridge materializes a private mutable filesystem view inside the feature environment.
The view must support normal editors, build tools, and tests.
The v1 materializer uses a private snapshot directory for each active task attempt.
The manifest format, materialization implementation, and Git-dependent tool compatibility remain under O-05.

Reads may include approved dependency context outside the write scope.
Writes require the task's declared scope.
The service checks actual changed paths when it receives a proposal.
It rejects path escapes, unsupported filesystem objects, and attempts to use symlinks or archives to access service files.
Resource limits apply to uploaded content, expanded archives, logs, and retained artifacts.

| Earlier concept | V1 tool or result |
|---|---|
| `version_open` | `task_claim` returns the current assignment and private view. |
| `version_checkpoint` | `checkpoint_submit`, using `artifact_stage` when bytes require upload. |
| `version_submit` | `task_submit`. |
| `version_prepare_integration` | The preparation phase of the durable `task_integrate` operation, returning a candidate or conflict packet. |
| `version_land` | The guarded commit phase of that same operation after current candidate evidence. Recovery uses `integration_reconcile`. |
| `version_status` | `task_context`, `workspace_context`, `run_status`, and `operation_status`. |

These are conceptual responsibilities, not additional public tools. The normalized interfaces and worker catalog define the actual v1 surface.

Reservations cover stable paths, interfaces, and shared resources rather than content hashes.
The service handles parent-directory overlap, renames, removals, and shared contract changes.
It permits shared immutable reads.
An agent requests a scope extension before it changes a newly required resource.
Search may show reservations, but search results cannot grant them.

Integration follows this sequence:

1. Preserve the worker proposal and its base.
2. Prepare a candidate against the current accepted feature head.
3. Return a conflict packet when preparation cannot proceed.
4. Require current checks and independent review for the exact prepared candidate.
5. Check that the accepted head still matches the expected head.
6. Record an integration intent and apply the accepted transition.
7. Reconcile the outcome and preserve the integration receipt.

If the head advances before step 5, the service prepares a new candidate.
It does not reuse evidence for an obsolete combined result.
A conflict packet includes the base, proposed revision, current head, affected requirements, and relevant interfaces.
The assigned worker returns a new revision. The original proposal remains available.
Textual merge success does not establish semantic compatibility.

Feature-to-staging delivery repeats the expected-head and combined-verification rules at repository scope.
The feature orchestrator coordinates its own task integration.
The harness serializes competing staging delivery attempts across feature runs.
The runbook determines whether the harness may deliver automatically or must stop at a reviewed branch or pull request.
Main and release promotion remain outside this plan.

### Runner control and model policy

The Rust adapter supervises Codex App Server inside the feature container through local STDIO.
A restricted bridge carries allowed actions and normalized events between the adapter and harness.
The host does not expose a general App Server listener to the worker.
D-13A defines HTTPS bridge transport and protected STDIN bootstrap. The exact backend route and protocol tuple still require qualification.

The adapter contract supports start, continue, interrupt, inspect, and recover operations.
It records the run, generation, agent assignment, session, turn, and attempt that each event concerns.
It distinguishes a successful turn from a completed task or feature.
The harness retains authority over workflow transitions.

Each task and review receives its own bounded context.
The orchestrator dispatches native coding and review agents through the selected runtime's supported controls.
The adapter must observe child identities and terminal states before recording completion or replacing an agent.
Separate conversation threads must not masquerade as verified native parent-child dispatch.
An unsupported required dispatch capability blocks admission until the design explicitly resolves it.

Coding assignments request `gpt-6-luna`.
Task, schema, and final review assignments request `gpt-6-luna`.
Escalation preserves the prior attempt and records the reason and replacement assignment.
Model reports retain their provenance. A requested model is not proof of the model that executed.
Unavailable required models produce a recorded blocker rather than a silent substitution.

Runner approval requests can use only the preauthorized permission envelope.
The adapter cannot grant host access or broaden gateway operations to avoid an interruption.
The harness stores the context packet and accepted outputs independently of the conversation history.
Recovery may resume supported history or create a new recorded attempt from durable task state.

### Local knowledge and context packets

The knowledge service separates accepted repository knowledge from each feature's overlay.
Queries specify the repository, source baseline, feature revisions, and permitted scope.
The service applies those filters before results enter a context packet.
It excludes stale or inaccessible content rather than relying on the agent to disregard it.

Source records identify the path or symbol, source revision, content digest, extraction method, and validity.
Findings also identify the submitting task, evidence references, and acceptance status.
An agent finding remains a proposal until the required acceptance process completes.
Accepted staging knowledge changes only after the corresponding repository changes reach staging.
Replacing a container does not remove its acknowledged findings or invalidate their provenance automatically.

The retrieval interface combines exact identifiers, lexical search, and local semantic search.
The approved ranking combines BM25 lexical ranking and exact dense scoring through reciprocal rank fusion.
SQLite's full-text search module (FTS5) supplies lexical search.
Exact path and symbol lookup remain available.
The selected model is `google/embeddinggemma-2` in text-only mode.
Native MLX supplies the approved BF16/768 embedding profile. Immutable derived SQLite generations supply the approved retrieval storage.
D-08A defines chunking. D-19A defines ranking parameters. D-20A defines parser containment. Exact artifacts and passing evidence remain required under O-06.
Their contract must include artifact identity, cache identity, incremental updates, and relevance evaluation.
Model installation must use an approved artifact and must not silently execute downloaded repository code.

#### Embedding model and encoding contract

The author selected `google/embeddinggemma-2` in text-only mode on 2026-11-11.
The comparison retains the earlier alternative and records the selected model explicitly.

| Variant | Decision | Mechanism and trade-off | Failure or exclusion condition |
|---|---|---|---|
| `google/embeddinggemma-300m` | Not selected | Text embeddings with a 2,048-token input limit. The original text model uses Gemma terms and gated Hugging Face access. | Required passages exceed the chunk budget, access remains unavailable, or retrieval quality fails the project evaluation. |
| `google/embeddinggemma-2`, text-only configuration | Approved by author | An 8,192-token context and optional modality encoders. The model card lists 270M parameters for text-only loading and Apache 2.0 licensing. | The chosen runtime cannot omit unused encoders, reproduce the encoding pipeline, or meet resource and retrieval targets. |

Sources: [original model card](https://huggingface.co/google/embeddinggemma-300m), [EmbeddingGemma 2 model card](https://huggingface.co/google/embeddinggemma-2).
These are model limits, not recommended chunk sizes or measured laptop resource requirements.
The selected configuration omits vision and audio encoders.
It does not add image, audio, or video retrieval to this design.
The service must not silently load the full multimodal configuration when text-only execution is unavailable.
Model or runtime incompatibility requires an explicit design decision rather than an automatic model substitution.

The knowledge service owns local inference outside feature workers.
Feature agents query the service and do not download or initialize their own model copies.
The Rust service may invoke a separately versioned local inference engine under the existing external-dependency boundary.
D-17A defines the native MLX engine evaluation path. Actual compatibility and resource results remain qualification gates.

Each embedding profile records:

- Checkpoint repository, immutable revision, artifact digests, and applicable license reference.
- Tokenizer, model configuration, pooling, projection, and query and document formatting rules.
- Runtime version, weight format, numerical precision, quantization, and enabled encoders.
- Output dimensions, normalization, similarity metric, and maximum input budget.
- Chunker revision, indexing schema revision, and retrieval evaluation identity.

The implementation must reproduce the selected model's complete embedding pipeline.
It must not substitute raw token vectors or reuse a generation pipeline as an equivalent embedding result.
Query and document encoders follow the selected model's retrieval instructions.
Chunk limits include any task prefix, title, and special tokens.
The service must not silently truncate required content.

EmbeddingGemma supports shorter output vectors through Matryoshka truncation and subsequent normalization.
Reduced output dimensions and quantized model weights are separate choices.
Neither choice automatically preserves retrieval quality for this repository.
[Google's selected model specification](https://ai.google.dev/gemma/docs/embeddinggemma/model_card_2).

The EmbeddingGemma 2 card requires `bfloat16` or `float32` inference and warns against `float16` activation behavior.
Any quantized backend must separately demonstrate valid outputs and compatible retrieval behavior.
The service rejects non-finite vectors, unexpected dimensions, and incompatible profiles.
[Google's EmbeddingGemma 2 precision guidance](https://ai.google.dev/gemma/docs/embeddinggemma/model_card_2#4-numerical-precision).

Embedding cache identity includes the content digest and complete encoding profile.
Source authorization and provenance remain separate from content deduplication.
Equal vector dimensions do not make different models or profiles compatible.
The service never mixes incompatible document and query vectors in one search.

A profile change creates a new index generation and requires re-embedding the affected corpus.
Runs retain an explicit compatible index identity while the service prepares and checks the new generation.
Promotion must not silently change an active run's retrieval configuration.
Rollback keeps the prior generation until retention policy permits its removal.
Inference failure must appear in the retrieval result or run state, rather than silently disabling semantic search.

The retrieval evaluation covers code, specifications, symbol lookups, paraphrased requirements, stale content, and unrelated results.
It must compare relevance, latency, memory, and index size on the intended laptop runtime.

#### Task context assembly

Each task packet includes:

- Applicable requirements, acceptance criteria, constraints, and non-goals.
- Mandatory applicable repository instructions from the pinned bundle, with precedence and provenance.
- Current task scope, reservations, dependencies, and relevant interfaces.
- Source, environment, specification, and graph revisions.
- Selected knowledge with provenance and acceptance status.
- Required checks, expected deliverables, and escalation conditions.

Further retrieval remains available within the same access and version rules.
A source change can invalidate both retrieved context and the evidence that depended on it.
Context summaries do not amend approved intent or supply new authority.

### Credential and external-operation gateways

Provider credentials remain in trusted services outside the microVM.
Workers receive a narrow authenticated channel or revocable gateway grant.
That grant is still authority, even when it cannot reveal a provider key.
It needs an explicit scope, expiry, generation, quota, and revocation record.

The gateway authorizes the operation, resource, destination, and approved request shape.
It rejects redirects, arbitrary URLs, SQL, or generic API bodies that escape the allowed operation model.
The implementation must choose initial adapters and their validation rules under O-07.
Domain authorization alone does not implement these controls.

The model gateway also checks permitted model use and budgets where the upstream protocol permits inspection.
Raw credentials enter the upstream request only outside the feature environment.
Responses must not reflect those credentials or gateway grants to agents.
Logs and knowledge ingestion exclude authentication material.
Sensitive response data still needs its own access policy, even when the provider credential remains hidden.

An agent in the feature can compromise another process within the same feature boundary.
The gateway therefore cannot trust a claimed agent role as a separate authenticated principal.
It enforces the feature's external authority and recorded grants.
Stronger adversarial separation between coding and review agents requires a separately approved topology.

Before an external write, the gateway records an operation intent.
After dispatch, it records a receipt or an uncertain outcome.
An uncertain write remains unresolved until provider idempotency or reconciliation establishes its outcome.
Stopping a worker does not imply that a dispatched operation stopped.

### Autonomous recovery and progress

Run state distinguishes admission, provisioning, execution, waiting, blocked work, final verification, delivery, completion, and cancellation.
Task records distinguish queued work, active attempts, proposals, reviews, acceptance, integration, rework, and abandonment.
The final schema must define permitted transitions and terminal conditions.
Container, runner, task, and external-operation states remain separate.

Recovery follows this order:

1. Acquire current continuation ownership for the run.
2. Revoke or fence obsolete execution generations.
3. Inspect sandbox, runner, check jobs, and external operation records.
4. Reconcile writes and integration intents with uncertain outcomes.
5. Restore acknowledged source, environment, and context identities.
6. Dispatch only work that remains necessary and authorized.

Heartbeat activity establishes liveness, not useful progress.
The harness also tracks new checkpoints, completed checks, accepted tasks, and resolved dependencies.
Repeated turns without progress consume a bounded budget and eventually produce an actionable blocker.
An agent final message, container exit, or successful turn does not establish spec completion.

| Failure class | Required action |
|---|---|
| Throttling or temporary outage | Persist a bounded retry schedule and respect provider retry guidance. |
| Invalid request or excessive context | Apply only a recognized bounded repair, then record success or a blocker. |
| Expired provider authentication | Let the trusted credential service refresh within its approved authority. |
| Denied access or exhausted budget | Record a waiting or blocked state without expanding permissions. |
| Uncertain external write | Reconcile before any replay. |
| Runner or container loss | Fence the old attempt and recover from durable records. |
| Repeated invariant failure | Preserve evidence and stop the affected transition. |

The runner and gateway must report their own retries so the harness does not multiply nested retry loops.
Partial output does not authorize replay of an uncertain tool call.
Independent work may continue while a separate dependency waits.
Laptop shutdown suspends execution. The host supervisor resumes durable work when its required runtime returns.
The author selected a local browser interface and an independently supervised per-user service.
D-14A defines operator authentication. The approved migration and installation contracts require exact setup inputs and future qualification.

### Graph-based drift control

The drift graph has three versioned views:

| View | Content | Authority |
|---|---|---|
| Approved intent | Requirements, acceptance criteria, constraints, non-goals, and approved decisions | Authorized specification revision |
| Planned work | Tasks, dependencies, interfaces, reservations, and expected checks | Accepted plan within approved intent |
| Observed work | Source changes, proposals, checks, findings, reviews, and delivery receipts | Recorded evidence with provenance |

Stable identifiers connect a requirement to tasks, substantive changes, and acceptance evidence.
The selected SQLite store holds graph records. D-12A defines amendment authority, typed relationships, and drift handling under P-07.
Exact implementation integration remains under O-10.
Every observation identifies its source, environment, spec, and graph revisions.
An agent cannot satisfy a requirement merely by adding a reference to its identifier.

Mechanical checks detect missing coverage, invalid references, unauthorized scope, stale evidence, and policy violations.
Semantic reviews assess whether behavior satisfies intent and whether new complexity serves an approved requirement.
Review receives the approved intent and exact candidate without the worker's hidden reasoning.
The orchestrator must not serve as the only judge of its own plan.

Drift checks run at plan changes, scope extensions, proposal submission, integration preparation, and final verification.
New dependencies, public interfaces, and schema changes require particular attention.
A growing graph can represent necessary tests, helpers, and evidence.
Node counts alone cannot reject work or establish alignment.

The orchestrator can request rework, replan within approved scope, or propose a specification amendment.
Only the amendment authority can approve a new intent revision.
Rework retains the previous proposal and records the reason for changing it.
The system must not remove history to make the graph appear aligned.

### Verification, completion, and preservation

Task work retains the UBMode progression and configured quality checks.

Crapper combines code complexity and test coverage to identify complex, under-tested functions.
Dryer reports structurally similar code for duplication review.
Mutator changes selected code and checks whether tests detect each change.
Their structured reports distinguish supported evidence from errors, timeouts, incomplete runs, and unsupported analysis.
The admitted quality profile defines required checks and thresholds.
See the [local fork notes](../fork-notes.md) for adapter semantics.
The Rust rewrite must preserve the Crapper, Dryer, and Mutator evidence semantics described in the existing fork notes.
Unsupported analysis must not count as a pass.
P-11 retains the pinned external analyzers and allocates Rust adapters. Each required language and evidence profile still needs qualification.

Check and review records bind to the exact source candidate, approved intent, relevant environment state, and check definition.
Changing a bound input invalidates affected evidence.
Final verification covers the combined feature result and every applicable requirement.
Delivery may require another combined verification against the current staging head.

Evidence produced inside the feature is not inherently trustworthy against a malicious feature runtime.
Hashes preserve identity, not the truth of a test report.
The threat model must distinguish functional verification from a tamper-resistant attestation requirement.
The initial topology does not claim adversarial isolation between its workers and reviewers.

Completion records the verified result and required delivery receipts before cleanup starts.
The harness then revokes execution access and records cleanup separately.
Cleanup inventories source changes, ignored files, proposals, active writers, and required artifacts.
It creates the required preservation manifest and checks restoration before destructive removal.
The final retention policy must distinguish source outputs from sensitive runtime data.

Uncertain preservation, an active writer, or unrecognized work blocks removal.
The application can show a completed feature with cleanup pending.
A cleanup retry cannot restart implementation or repeat delivery.
Before removing the microVM, the harness must check preservation of all required container and VM data.

### Current repository impact

This section identifies behavior to replace or preserve. It does not authorize file edits.
P-11 defines exact Rust targets. The approved library families retain exact candidate build inputs and measured qualification requirements.

| Existing files or area | Required design impact |
|---|---|
| `src/ub_execute/contracts.py`, `tools.py`, `mcp.py` | Define versioned Rust intake, MCP contracts, error handling, and compatibility. |
| `src/ub_execute/runtime.py`, `store.py` | Replace workflow and durable state behavior without losing ownership or evidence rules. |
| `src/ub_execute/workspace.py` | Replace mandatory host task worktrees with versioned changesets and materialized private views. |
| `src/ub_execute/appserver.py`, `supervisor.py` | Replace bounded continuation with the Rust runner adapter and durable recovery controller. |
| `src/ub_execute/agent_policy.py` | Preserve model assignment, escalation, and provenance contracts. |
| `src/ub_execute/worker.py`, `quality.py` | Execute checks inside the feature environment and retain structured quality evidence. |
| Parent, database, lease, resource, and Node modules | Replace host links with declared environment provisioning and coordinated schema authority. |
| Lifecycle and cleanup modules | Preserve ownership checks, archives, restoration checks, and independent cleanup state. |
| `tests/` and verification records | Map existing behavior to Rust tests and add boundary, recovery, version, and drift scenarios. |
| Skill, installer, README, and operational docs | Describe the new harness, supported boundaries, migration, and operating contracts. |

Existing active runs need an explicit migration or preservation policy before any runtime replacement.
The migration process must not silently convert old task ownership or evidence.
The language rewrite does not remove upstream attribution or licensing obligations.

### Qualification requirements for the approved design

The approved Detailed Implementation section resolves the storage, retrieval, identity, environment, and lifecycle architecture.
D-24A requires qualification-first implementation after separate implementation authorization.
The following compatibility scenarios must succeed against pinned versions before the corresponding production path becomes available:

1. Provision a mountless Docker Sandbox and its feature worker without host source access.
2. Control the in-container App Server through the restricted Rust bridge.
3. Observe native child agents, required models, approvals, interruption, and terminal states.
4. Use external model credentials without exposing raw authentication material inside the feature.
5. Restore task state after worker and harness interruption without replaying an uncertain write.
6. Reject stale generations, overlapping ownership, network bypass, and gateway policy violations.
7. Check the exact integration candidate after head advancement and after environment changes.
8. Detect representative drift while permitting legitimate supporting work.
9. Restore preservation artifacts before destructive container and microVM cleanup.

These are future validation requirements.

## Alternatives Considered

The author approved the Technical Plan and requested this section on 2026-11-11.
This section uses the predecessor's Alternatives Weighed table and the subsequent recorded selections.
It distinguishes explicit author decisions from exclusions imposed by the approved requirements.

### A-01: One container for each task or agent

**Mechanism:** Give every coding or review agent its own environment and coordinate changes through shared services.
This could create a stronger boundary between agents than the selected shared feature environment.
It would require more environment instances, lifecycle coordination, and source transfers.
The cost depends on the backend and workload. This draft claims no measured overhead.

**Decision:** Outside the author's selected initial topology.
The author explicitly selected one worker container for each feature, containing its orchestrator and task agents.
Private task views address accidental source contamination within that feature.
The design does not claim that these views isolate malicious sibling agents.

**Revisit condition:** The threat model requires separately enforced coding and review identities or independent execution boundaries.
That requirement would need an explicit topology amendment.

### A-02: Keep a host worktree as every task's durable identity

**Mechanism:** Continue creating a host Git worktree for each attempt and attach task state to that checkout.
This preserves the current runtime's workflow and gives ordinary tools separate working directories.
It retains environment provisioning, host access, and preservation obligations for every attempt.
It also ties recovery to a filesystem location that the new harness intends to replace.

**Decision:** Rejected by author: task state must move to the version MCP and survive disposable feature environments.
The accepted design preserves task revisions and materializes private views inside the feature.
It does not ban an internal Git mechanism for materialization.
That mechanism remains open under O-05 and must not expose host worktrees to workers.

### A-03: Let all task agents edit the same mutable directory

**Mechanism:** Give task agents one shared checkout and rely on instructions to prevent overlapping edits.
This reduces the number of materialized views.
It also permits one task to observe another task's partial edits and bind checks to an unintended combined state.

**Decision:** Incompatible with G-03 and G-04, rather than a separately recorded author rejection.
The approved design requires private task views and atomic ownership.
Shared immutable inputs remain permitted.

### A-04: Replace Git with another version control system

**Mechanism:** Adopt or build a separate source-control backend and make repository delivery a compatibility layer.
This would enlarge the project to include a new repository storage and integration system.
It would also require explicit interoperability and recovery contracts.

**Decision:** Not adopted.
Scion motivated the discussion about centralized state, but the author did not select Scion or a replacement VCS dependency.
The approved version MCP retains Git as its backing store and delivery interface.

### A-05: Ordinary containers or a separately built VM supervisor

**Ordinary-container mechanism:** Run each feature directly under the available Docker Engine with restricted mounts, credentials, and network access.
This would reuse familiar container tooling with fewer platform layers.
Its host and feature boundaries would still require a deployment-specific security assessment.

**Dedicated-supervisor mechanism:** Build or integrate another VM lifecycle backend, then run each feature worker inside its VM.
This could provide the required separate-kernel boundary through another implementation.
It would add VM lifecycle, networking, image, and update contracts to Spec Relay's maintenance scope.

**Decision:** Neither is the selected initial backend.
The author approved Docker Sandboxes after reviewing these options.
The selected architecture reuses its microVM boundary and supplies Spec Relay's own constrained services outside the feature.
The [sandbox decision note](../sandbox-runner-advice.md#sandbox-advice) records the mechanisms and source documentation.

**Selection risk:** Mountless provisioning, the feature container, service routes, and runner control must work together on pinned versions.
Failure of that validation requires an explicit revised backend decision.
It does not authorize a silent fallback to weaker controls.

### A-06: Retain Python or use selected Rust services

**Mechanism:** Preserve the existing Python workflow and add Rust components only where a measured cost or security boundary justifies them.
This could reuse current implementation code and reduce the immediate porting scope.
It would retain multiple implementation languages and require their integration contracts.

**Decision:** Rejected by author: Spec Relay's own runtime and services must use Rust.
That instruction selects the implementation language without establishing a speed improvement.
The Rust rewrite still needs behavior parity, state preservation, and a transition plan for active runs.
Separately versioned Codex, embedding engines, and upstream analyzers are external dependencies rather than exceptions hidden in the new runtime.

### A-07: SDK bridge or a new model execution loop

**SDK mechanism:** Let Rust invoke a separate SDK process that controls Codex.
This could delegate some protocol handling to an SDK but would add another runtime and process interface.

**Custom-loop mechanism:** Implement model requests, tool execution, conversation history, and agent orchestration directly in Rust.
This would provide more direct runtime control.
It would also make Spec Relay responsible for behavior already supplied by the selected Codex runtime.

**Decision:** The author selected neither alternative for the initial runner.
The author approved a Rust adapter for Codex App Server.
The intended application needs observable execution, approval handling, interruption, and recovery.
The [runner decision note](../sandbox-runner-advice.md#runner-advice) retains the comparison and official interface references.

**Selection risk:** Native child-agent tracking, required models, credential injection, and restoration remain compatibility requirements.
A separate thread cannot substitute for verified native child-agent dispatch without a new design decision.

### A-08: Hosted embeddings, the original model, or multimodal indexing

**Hosted-service mechanism:** Send approved content to an external embedding API.
This would remove local inference provisioning but add external transmission and service dependencies to the knowledge workflow.

**Decision:** Rejected by author: the author selected local Hugging Face model execution and does not require a paid embedding API.
The shared knowledge service therefore owns local inference.

**Original-model mechanism:** Use `google/embeddinggemma-300m` rather than the selected second version.
The technical plan retains its model limits and access conditions for comparison.
The author selected `google/embeddinggemma-2` in text-only mode after reviewing both variants.
The original model remains unselected.

**Multimodal mechanism:** Enable image, audio, and video encoders and index those inputs alongside source text.
This would add data types, ingestion rules, resource needs, and evaluation requirements.
It remains outside the approved text-only scope.

**Selection risk:** The chosen local runtime must reproduce the selected embedding pipeline and omit unused encoders.
The approved profile uses unquantized BF16 weights and 768 dimensions. Immutable artifacts and retrieval results remain qualification inputs.

### A-09: Use retrieval or hashes as the ownership authority

**Mechanism:** Store active assignments in the knowledge index or use content hashes to decide whether agents may edit.
This would reuse records already available to the orchestrator.
Search results can become stale, while a content hash changes when content changes.
Neither mechanism provides an atomic reservation over a stable path or shared resource.

**Decision:** Incompatible with G-04.
The version and reservation services grant ownership and reject obsolete generations.
The knowledge index can show that ownership with provenance but cannot grant it.
Hashes identify source and evidence. They do not encrypt data or authenticate a worker.

### A-10: Rely on restarts and conversation history for recovery

**Mechanism:** Restart the failed container or agent and ask it to continue from its saved conversation.
This can recover a process or context where the runtime supports it.
It does not establish current ownership, durable source checkpoints, or the outcome of an external write.

**Decision:** Insufficient for G-09 and G-10.
The approved harness retains workflow state outside the container and reconciles uncertain operations before dispatch.
Conversation restoration remains an aid rather than the source of truth for completion or permission.
The system does not promise to recover edits that never reached an acknowledged checkpoint.

### A-11: Treat graph growth or requirement links as proof of alignment

**Mechanism:** Reject a candidate when its graph grows too much, or accept it when every change names a requirement.
This could produce simple mechanical gates.
Necessary tests can enlarge a graph, and an unrelated change can carry a valid requirement identifier.

**Decision:** Insufficient for G-11.
The approved design combines mechanical checks with independent semantic review against immutable approved intent.
It preserves necessary supporting changes and requires justification for additions.
Automatically editing the spec to fit the implementation remains outside the approved amendment authority.

### Implementation choices left open at Alternatives approval

Approval of the Alternatives section did not select the implementation choices below.
Subsequent approved decisions resolve their architecture. Qualification and operator inputs retain exact build values, setup authority, and future measured evidence.

- Internal contracts and Rust file allocation for the selected single trusted service.
- Rust storage bindings and final parameters for the selected SQLite, artifact, backup, and restoration contracts.
- Private view materialization and the exact integration protocol.
- Embedding runtime, artifact revision, quantization, dimensions, chunking, vector storage, and ranking.
- Gateway adapters, workload identity, and the authenticated runner bridge.
- Dependency reuse, database provisioning, image construction, and schema application mechanisms.
- Application framework, host lifecycle, resource budgets, retention, and staging delivery policy.
- Graph storage, exact edge contracts, review triggers, and specification amendment procedure.

The approved inventory and closing contracts complete that file-level design.
The approved technical contracts remain governing requirements for the selected implementation and its qualification.
No alternative in this section authorizes implementation, migration, installation, or publication.

## Critical User Journeys

### CUJ-01: Admit and execute a prepared feature

- **Given:** Codex prepared a reviewed spec, runbook, source revisions, and an approved environment and permission manifest.
- **When:** The user submits the feature execution package.
- **Then:** The harness snapshots intent and provisions one mountless microVM containing the feature worker container.
- **Verification:** Coding agents can access approved source and services. Host files and unapproved services remain inaccessible.

### CUJ-02: Run three features concurrently

- **Given:** Three admitted feature packages have distinct run identities and mutable environment resources.
- **When:** Their orchestrators dispatch work concurrently.
- **Then:** Each feature retains its own worker container, source views, reservations, environment state, and knowledge overlay.
- **Verification:** Shared service requests cannot access another feature's private records or writable resources.

### CUJ-03: Resolve a source conflict

- **Given:** A task proposal targets a base that differs from the current accepted feature head.
- **When:** The orchestrator requests integration preparation.
- **Then:** The version service returns an exact candidate or a conflict packet and retains the original proposal.
- **Verification:** A resolved revision receives checks and independent review against the actual candidate before head advancement.

### CUJ-04: Recover after a failed external operation

- **Given:** A gateway dispatched an authorized write but did not record a conclusive provider response.
- **When:** The worker or harness restarts.
- **Then:** Recovery fences the obsolete generation and reconciles the operation before any replay.
- **Verification:** An unresolved provider outcome prevents a duplicate write and remains visible without blocking unrelated authorized work.

### CUJ-05: Replace a failed worker

- **Given:** The run contains acknowledged checkpoints, context packets, task records, and current permissions outside the feature container.
- **When:** The container disappears before the spec is complete.
- **Then:** The harness establishes new continuation ownership and restores logical work in a replacement environment.
- **Verification:** Old service grants fail. The new attempt resumes only necessary work from recorded source and environment identities.

### CUJ-06: Detect unrelated implementation work

- **Given:** A worker submits a candidate with requirement links and passing behavior checks.
- **When:** Mechanical checks or independent review finds an unrelated abstraction or changed contract.
- **Then:** The orchestrator requests rework or an authorized amendment and preserves the prior proposal.
- **Verification:** The agent cannot change approved intent to bypass the finding or discard the rejected revision's history.

### CUJ-07: Query the selected local embedding model

- **Given:** The knowledge service has an approved EmbeddingGemma 2 profile and a compatible index for the run's source baseline.
- **When:** A worker requests context for code or a requirement.
- **Then:** Retrieval returns permitted results with source identities, acceptance status, and the index profile identity.
- **Verification:** Queries cannot mix incompatible vectors, cross feature access boundaries, or silently omit semantic retrieval after an inference failure.

### CUJ-08: Complete, preserve, and remove a feature environment

- **Given:** The combined result satisfies requirement coverage, current checks, independent review, and the runbook's delivery contract.
- **When:** The harness records completion.
- **Then:** It preserves required artifacts, revokes access, checks restoration, and removes the container and microVM when eligible.
- **Verification:** An archive or removal failure leaves completion intact and shows cleanup pending. It does not repeat delivery.

## Non-Functional Requirements

### Security and privacy

The host boundary must hold even when generated code ignores agent instructions.
The documented threat model does not assume adversarial isolation among agents within the same feature.
Each host-facing bridge needs a finite operation catalog, checked arguments, and an authenticated feature identity.
The trusted side must reject arbitrary host paths, shell commands, and unbounded uploads.

Credentials, gateway grants, and sensitive response fields must stay outside general logs, retrieval indexes, and context packets.
Retention and backup rules must identify sensitive state rather than archive the entire environment without inspection.
D-13A and D-14A define identity and key storage. D-25B defines local recovery. Exact setup inputs and platform qualification remain required.

### Durability and recoverability

An acknowledged checkpoint must survive worker loss and a service or host restart when its declared durable storage remains intact.
The final storage contract must name the failure model, acknowledgement boundary, backup procedure, and restoration evidence.
It must state the recovery point for storage loss separately from recovery after a process failure.
No local single-copy store can promise recovery after loss of every copy.

Run state, source artifacts, external operations, conversation history, indexes, and cleanup have distinct restoration rules.
Recoverable indexes must not become the only copy of approved intent or acknowledged findings.
The system must retain audit records when it replaces an attempt, model profile, or environment.

### Resource use and operations

The runbook must bound concurrent features, task agents, checks, inference batches, API use, logs, and retained artifacts.
These limits must apply outside agent-controlled code wherever enforcement requires trust.
Performance targets require measurements against a declared laptop, corpus, model profile, and feature workload.

The supervisor must recover independently of the user interface.
Pause, cancellation, permission revocation, cleanup, and external rollback remain separate operations.
Unavailable required runtimes or exhausted budgets must produce actionable states rather than false completion.

## Detailed Implementation Plan

### Planning state and scope

The author approved Alternatives and requested detailed implementation planning without implementation on 2026-11-11.
The author subsequently approved D-01 through D-30 selections, the unified inventory, and the complete Detailed Implementation section.
This section defines the conditional implementation sequence, contracts, file allocation, migration, and qualification requirements.
It uses the existing implementation as a behavior reference rather than evidence that the future runtime works.
P-11 governs exact target paths, actions, dependency batches, and future checks.
The closing contracts govern common wire fields, tool authority, relevant revisions, and durable transitions.
Exact candidate builds, finite operator setup values, and measured qualification remain future inputs.
No production source, configuration, schema, dependency, installed skill, or runtime state changes during this design phase.

### Ordered work list

| Order | Work package | Depends on | Design deliverable and eventual verification |
|---|---|---|---|
| P-01 | Specify SQLite and artifact persistence | Approved architecture and storage selection | The author approved SQLite plus local artifacts. Define transactions, publication, backup, restore, and failure boundaries. |
| P-02 | Specify the single modular Rust service | P-01 and approved deployment choice | Define internal contracts, schemas, errors, and exact target files. Preserve one service lifecycle and explicit legacy compatibility. |
| P-03 | Define source views and integration | P-01, P-02 | Specify private view materialization, reservations, checkpoint publication, expected-head rules, and interrupted integration recovery. |
| P-04 | Define sandbox and runner control | P-02 | Pin compatibility targets, worker image construction, bridge authentication, native child tracking, model policy, and recovery probes. |
| P-05 | Define gateways and environments | P-02, P-04 | Select initial service adapters, operation policies, dependency reuse, database snapshots, and reviewed schema application. |
| P-06 | Define the knowledge implementation | P-01, P-02, P-05 | Pin the EmbeddingGemma 2 profile and specify chunking, retrieval, index generations, access filters, and quality evaluation. |
| P-07 | Define drift graph contracts | P-02, P-03, P-06 | Specify node and edge records, plan updates, mechanical checks, semantic review, and amendment authority. |
| P-08 | Define the durable scheduler and recovery controller | P-01 through P-07 | Enumerate valid transitions, retry ownership, fencing, reconciliation, cancellation, and progress detection. |
| P-09 | Define verification and preservation | P-03 through P-08 | Bind evidence to exact inputs and specify final acceptance, delivery, inventory, restore checks, and cleanup transitions. |
| P-10 | Define application and host lifecycle | P-02, P-08, P-09 | Select the interface and supervisor mechanism. Specify authenticated user controls, installation, updates, and operational visibility. |
| P-11 | Complete the Rust migration inventory | P-01 through P-10 | Enumerate every source, schema, build, packaging, test, skill, and documentation file with its rationale and dependencies. |
| P-12 | Reconcile and approve the implementation plan | P-11 | Resolve predecessor differences and check coverage of G-01 through G-15, all user journeys, and each open decision. |

Work package numbers order the design dependencies. They do not authorize starting implementation.
Each package must produce concrete interfaces and acceptance cases before its dependent implementation tasks become ready.
The final plan must identify which compatibility probes precede a commitment to the corresponding implementation path.

### P-01: SQLite and local artifact persistence

The author selected SQLite plus a local artifact store for v1 on 2026-11-11.
SQLite stores Spec Relay's task, reservation, operation, graph, and lifecycle records.
Feature application databases remain separate resources with their own restricted access.
Git remains the source backing store.
The local artifact store preserves immutable manifests, logs, evidence, and recovery archives outside feature environments.
Workers receive no database file, artifact root mount, or administrative database endpoint.

| Option | Decision | Mechanism and trade-offs | Revisit condition |
|---|---|---|---|
| D-01A: SQLite and a local artifact store | Approved for v1 | One local control database and immutable referenced artifacts. No separate database server. Write transactions serialize. | Measured contention exceeds the approved targets, or multiple harness hosts need shared authoritative state. |
| D-01B: PostgreSQL and an artifact store | Not selected for v1 | A dedicated database service supports concurrent transactions but adds lifecycle, credentials, and backup contracts. | A later deployment change justifies a new approved storage and migration plan. |

SQLite documents one concurrent WAL writer and the local-host restriction.
Its backup API supports a consistent database snapshot.
[SQLite WAL](https://www.sqlite.org/wal.html), [SQLite backup](https://www.sqlite.org/backup.html).

PostgreSQL documents transactional concurrency and durability controls for acknowledged commits.
Those controls still require appropriate durability settings and a declared storage failure model.
[PostgreSQL concurrency](https://www.postgresql.org/docs/current/mvcc-intro.html), [PostgreSQL WAL settings](https://www.postgresql.org/docs/current/runtime-config-wal.html).

The author's selection establishes the backend for the Rust rewrite independently of the current Python implementation.
That storage selection alone did not select retrieval or a Rust database binding.
Subsequent P-06 decisions define retrieval, and D-15A selects rusqlite. Exact engine and dependency pins remain open.

#### State layout and access

The following paths are relative to an explicitly configured private state root.
They specify logical layout without selecting a host installation directory.

| Path | Purpose |
|---|---|
| `control.sqlite3` | Authoritative control state, schema identity, and application event records. |
| `artifacts/<algorithm>/<digest>` | Published immutable objects addressed through checked content identities. |
| `staging/<upload-id>` | Bounded incomplete uploads that cannot count as acknowledged checkpoints. |
| `repos/<repository-id>/` | Version-service-owned Git object storage and protected source references. |
| `backups/<backup-id>/` | Backup manifests, database snapshots, referenced artifacts, and restoration receipts. |

Service-generated identifiers determine paths. Client-supplied paths never select host files.
The state root remains private to trusted services and unavailable as a worker mount or generic file tool.
The service authenticates object reads by repository, run, and purpose even when a caller knows the content digest.
An equal digest does not grant access across repositories or runs.

The installer must not reinterpret an existing Python `state.sqlite3` as the new control database.
Legacy import, preservation, and activation remain explicit migration operations under P-11.
The plan grants no permission to remove legacy state or replace the installed runtime during drafting.

#### Required logical records

The logical records below map to physical control schema v1.
That accepted schema defines storage, relational indexes, migrations, and atomic authority transitions.

| Record | Required identity and state | Invariant |
|---|---|---|
| Run | Repository, pinned spec and policy, source baseline, accepted head, status, state revision, and generation | Every accepted transition targets the current revision and execution generation. |
| Task and attempt | Requirement references, dependencies, scope, source base, assignment, runner identities, and status | Replacement retains the old attempt and cannot inherit obsolete write authority. |
| Reservation | Stable resource identity, owner, lease generation, expiry, and history | Conflicting write claims cannot both commit. |
| Operation | Authenticated scope, operation identity, request digest, expected revision, status, and outcome reference | Repetition returns the recorded outcome or resumes reconciliation. A changed request cannot reuse the identity. |
| Artifact | Algorithm, digest, size, type, access scope, lifecycle, and retention references | A published reference identifies checked immutable content. |
| Checkpoint and proposal | Task, source identity, required artifact references, parent revision, and receipt | Acknowledged work has complete durable content and metadata. |
| Evidence and review | Candidate, spec, environment, check definition, reviewer, provenance, and result | Changed bound inputs invalidate affected acceptance. |
| Graph and knowledge provenance | Stable node identities, versioned relationships, source references, and acceptance state | Derived indexes do not become the only copy of authoritative records. |
| Backup and cleanup | Manifest, retained identities, deletion barriers, restoration result, and current phase | Incomplete preservation cannot authorize removal. |
| Application event | Ordered sequence, operation, state revision, actor attribution, reason, and payload reference | Accepted state changes and their events commit together. |

Provider keys and raw gateway grants do not belong in these general records.
Credential references identify protected external authority without copying its value into searchable state.
The selected identity mechanism must define how those references resolve under O-07.

#### Physical control schema v1

Use immutable canonical record bodies with small relational tables for heads, access, uniqueness, scheduling, and resource accounting.
Do not store an entire run as one mutable JSON document.
The relational tables index canonical records. They cannot carry an independent conflicting interpretation of the same record.

The following notation defines physical columns and constraints. It is not an instruction to create a database during drafting.

| Notation | Exact meaning |
|---|---|
| `S` | SQLite TEXT, NOT NULL, binary collation. Public identifiers must also pass the common identifier contract. |
| `N` | SQLite INTEGER, NOT NULL, with CHECK from zero through 9,007,199,254,740,991. |
| `T` | Service-owned UTC RFC 3339 TEXT, NOT NULL. Parse and compare using the common time contract. |
| `H` | TEXT, NOT NULL, 64 lowercase hexadecimal characters. |
| `J` | TEXT, NOT NULL, `json_valid(value)` true, canonical JSON checked by the versioned codec before insertion. |
| `?` | Nullable. No other field permits NULL. |
| `K` | Composite record identity `(scope, kind, record_id)` using S columns. Scope is a run ID or the internal `@installation` scope. |
| `R` | Composite immutable reference `(scope, kind, record_id, revision)`, with revision N and a foreign key to `record_revisions`. |
| `State<X>` | S with a CHECK containing exactly the allowed states for X in the approved lifecycle table. No arbitrary string state. |

All tables use STRICT typing. All foreign keys use `ON UPDATE RESTRICT` and `ON DELETE RESTRICT`.
V1 applies no automatic record removal. Retention never removes an acknowledged record or its referenced bytes.
Only SQLite-generated event sequence fields use AUTOINCREMENT.
Every other identity comes from the service's registered identifier mechanism.

##### Migration allocation and physical tables

Use stable names `table__pk`, `table__uq_1`, and `table__ix_1`. Number multiple unique constraints or indexes in their declared order.
An R field expands into four columns prefixed by the field name.
Foreign-key groups use those four columns together.
There are no implicit JSON expression indexes or undeclared tables.

| Migration | Table | Columns beyond the common notation | Keys and explicit indexes |
|---|---|---|---|
| 0001 | `schema_migrations` | `version N, source_sha H, applied_at T` | PK(version) |
| 0001 | `record_revisions` | `K, revision N, body_json J, body_sha H, created_at T` | PK(K, revision). UNIQUE(K, body_sha, revision). |
| 0001 | `record_heads` | `K, revision N` | PK(K). FK(K, revision) to record_revisions. |
| 0001 | `record_refs` | `owner R, relation S, ordinal N, target R` | PK(owner, relation, ordinal). Index(target). |
| 0001 | `access_bindings` | `actor S, resource K, purpose S, grant R, epoch S, generation N, expires_at T` | PK(actor, resource, purpose, grant). Index(resource, actor). |
| 0002 | `operations` | `scope S, principal S, domain S, logical_id S, business_key S?, state State<operation>, deadline T, intent R, retry R` | PK(scope, principal, domain, logical_id). UNIQUE(scope, domain, business_key) where business_key is non-null. |
| 0002 | `operation_requests` | `scope S, principal S, domain S, operation_id S, logical_id S, repair_of S?, request_sha H, request R, state State<operation>, receipt R?` | PK(scope, principal, domain, operation_id). UNIQUE(scope, principal, domain, logical_id, operation_id). FK logical identity to operations. Self-FK including logical_id for repair_of. Index(logical identity). |
| 0002 | `event_log` | `sequence INTEGER, scope S, subject K, subject_revision N, operation identity?, event R` | PK(sequence) AUTOINCREMENT. FK(subject, subject_revision). Index(scope, sequence). |
| 0002 | `authority_epochs` | `epoch S, started_at T, state S` | PK(epoch). State CHECK active or retired. Unique index on state where state equals active. |
| 0002 | `capability_verifiers` | `grant_id S, scope S, audience S, verifier H, epoch S, generation N, expires_at T, state S, grant R` | PK(grant_id). UNIQUE(verifier). FK(epoch). Index(scope, epoch, state). State active, revoked, or expired. |
| 0002 | `operator_sessions` | `session_id S, verifier H, epoch S, idle_deadline T, absolute_deadline T, state S, metadata R` | PK(session_id). UNIQUE(verifier). FK(epoch). State active, revoked, or expired. |
| 0003 | `source_heads` | `run_id S, head_name S, revision N, object_format S, oid S, source R` | PK(run_id, head_name). CHECK object_format and matching OID length/hex grammar. |
| 0003 | `reservations` | `reservation_id S, run_id S, task_id S, generation N, state State<reservation>, lease R` | PK(reservation_id). Index(run_id, state). |
| 0003 | `reservation_claims` | `reservation_id S, resource_domain S, resource_kind S, resource_key S, claim_kind S, access_mode S` | PK(reservation_id, resource_kind, resource_key, claim_kind). FK(reservation_id). Index(resource_domain, resource_kind, resource_key). |
| 0003 | `integration_slots` | `run_id S, candidate R, operation identity, state State<integration>` | PK(run_id). FK logical operation identity. |
| 0004 | `resources` | `resource_id S, scope S, generation N, kind S, state S, metadata R` | PK(resource_id). UNIQUE(scope, kind, resource_id, generation). Index(scope, state). Scope is a registered run or @installation. |
| 0004 | `phase_leases` | `resource_id S, phase_id S, generation N, expires_at T, state State<database phase>, lease R` | PK(resource_id, phase_id). FK(resource_id). Unique index on resource_id where state is preparing, active, or fencing. |
| 0004 | `budget_accounts` | `account_id S, scope S, unit S, limit N, reserved N, consumed N, uncertain N, revision N, profile R` | PK(account_id). UNIQUE(scope, unit). CHECK reserved + consumed + uncertain <= limit. |
| 0004 | `usage_reservations` | `charge_id S, account_id S, operation identity, amount N, state S` | PK(charge_id, account_id). FK account and logical operation. State reserved, dispatched, settled, uncertain, or released. |
| 0004 | `budget_postings` | `posting_id S, charge_id S, account_id S, from_bucket S, to_bucket S, amount N, evidence R` | PK(posting_id). FK(charge_id, account_id). Append-only ledger. |
| 0005 | `graph_nodes` | `run_id S, node_id S, node_kind S, graph_revision N, record R` | PK(run_id, node_id, graph_revision). Index(run_id, node_kind, graph_revision). |
| 0005 | `graph_edges` | `run_id S, edge_id S, graph_revision N, from_id S, to_id S, edge_kind S, record R` | PK(run_id, edge_id, graph_revision). Composite FKs to graph_nodes at that graph revision. Index(run_id, from_id, edge_kind). |
| 0005 | `index_heads` | `repository_id S, partition_id S, generation R, source R, profile R` | PK(repository_id, partition_id). |
| 0005 | `context_bindings` | `run_id S, task_id S, context R, instruction_bundle R` | PK(run_id, task_id). Index(context). |
| 0006 | `attempts` | `run_id S, task_id S, attempt_id S, generation N, state State<attempt>, record R` | PK(run_id, attempt_id). Index(run_id, task_id, state). |
| 0006 | `assignments` | `assignment_id S, run_id S, attempt_id S?, role S, target R, record R` | PK(assignment_id). Optional composite FK to attempts. Role coding, review, or orchestration. |
| 0006 | `check_jobs` | `job_id S, assignment_id S, check_id S, phase S, state State<check>, evidence R` | PK(job_id). FK(assignment_id). Index(assignment_id, check_id, phase, state). |
| 0006 | `evidence_links` | `target R, requirement_id S, evidence R, evidence_kind S` | PK(target, requirement_id, evidence). Index(evidence). |
| 0006 | `retry_counters` | `logical_work_id S, counter_kind S, consumed N, ceiling N, deadline T, record R` | PK(logical_work_id, counter_kind). CHECK consumed <= ceiling. |
| 0007 | `preservation_inventories` | `inventory_id S, run_id S, resource R, generation N, manifest R, state S` | PK(inventory_id). Index(run_id, state). State collecting, preserved, checked, or blocked. |
| 0007 | `backup_copies` | `backup_id S, destination_id S, manifest R, check_receipt R?, state State<backup>` | PK(backup_id, destination_id). |
| 0007 | `retention_pins` | `owner R, retained R, reason S` | PK(owner, retained, reason). Index(retained). |
| 0007 | `cleanup_jobs` | `job_id S, run_id S, generation N, resource R, inventory R, state State<cleanup>, operation identity` | PK(job_id). UNIQUE(resource, generation). Index(run_id, state). |
| 0007 | `activation_jobs` | `activation_id S, plan R, receipt R?, state State<activation>, operation identity` | PK(activation_id). |

##### Persisted kinds and reference targets v1

The stored envelope remains `contract_version, kind, record_id, revision, created_at, body`.
The body must match exactly one definition selected by the registry below.
A caller cannot select a schema URI, nested definition, or deserializer.
The registry is compile-time data in the existing protocol crate.
Unknown kinds, missing definitions, duplicate discriminators, or inconsistent generated Rust types block the contract build.

Scope `I` means `@installation`. Scope `R` means the owning run ID.
Scope `I/R` permits installation-owned or run-owned records according to the selected kind and closed variant.
A run may reference an admitted installation profile. It may not reference another run's record.
A feature database may also reference its installation-owned database service for identity and lease binding only.
This exception grants no inspection, lifecycle, or administrative capability.
An installation record may not depend on run-local authority.
Installation recovery and retention records may retain run content under explicit preservation authority.
That exception cannot authorize coding, model dispatch, or another run's reads.
A reference retains its scope, kind, ID, revision, and body digest.
The digest must match the referenced immutable revision.

The following exact kind values select the existing schema targets.
The stored body uses `#/$defs/Body` unless the registry names another nested definition.
Those Body definitions use the required fields and conditional states in the closing field registry.

| Exact kind | Schema basename under schemas/ | Scope | Stored definition override |
| --- | --- | --- | --- |
| `backup-destination-receipt` | backup-destination-receipt-v1.schema.json | I/R | — |
| `backup-profile` | backup-profile-v1.schema.json | I/R | — |
| `budget-profile` | budget-profile-v1.schema.json | I/R | — |
| `check-evidence` | check-evidence-v1.schema.json | R | — |
| `chunk-manifest` | chunk-manifest-v1.schema.json | I/R | — |
| `compatibility-profile` | compatibility-profile-v1.schema.json | I/R | — |
| `database-lease` | database-lease-v1.schema.json | R | — |
| `dependency-receipt` | dependency-receipt-v1.schema.json | R | — |
| `drizzle-profile` | drizzle-profile-v1.schema.json | I/R | — |
| `embedding-profile` | embedding-profile-v1.schema.json | I | — |
| `embedding-runtime` | embedding-runtime-v1.schema.json | I | — |
| `environment-profile` | environment-profile-v1.schema.json | I/R | — |
| `file-inventory` | file-inventory-v1.schema.json | I | — |
| `gateway-operation` | gateway-operation-v1.schema.json | R | — |
| `git-profile` | git-profile-v1.schema.json | I/R | — |
| `graph-transition` | graph-transition-v1.schema.json | R | — |
| `intent-amendment` | intent-amendment-v1.schema.json | R | — |
| `intent-revision` | intent-revision-v1.schema.json | R | — |
| `model-provider-profile` | model-provider-profile-v1.schema.json | I | — |
| `native-engine-policy` | native-engine-policy-v1.schema.json | I | — |
| `operation-receipt` | operation-receipt-v1.schema.json | I/R | — |
| `operator-auth-metadata` | operator-auth-v1.schema.json | I | `#/$defs/AuthMetadata` |
| `operator-view` | operator-view-v1.schema.json | I/R | `#/$defs/ViewSnapshot` |
| `parser-job` | parser-job-v1.schema.json | I/R | — |
| `preservation-manifest` | preservation-manifest-v1.schema.json | R | — |
| `private-pilot` | private-pilot-v1.schema.json | R | — |
| `qualification-result` | qualification-result-v1.schema.json | I/R | — |
| `quality-profile` | quality-profile-v1.schema.json | I/R | — |
| `recovery-manifest` | recovery-manifest-v1.schema.json | I/R | — |
| `repository-profile` | repository-profile-v1.schema.json | I | — |
| `retrieval-evaluation` | retrieval-evaluation-v1.schema.json | I | — |
| `retrieval-generation` | retrieval-generation-v1.schema.json | I/R | — |
| `run-admission` | run-admission-v1.schema.json | R | — |
| `schema-plan` | schema-plan-v1.schema.json | R | — |
| `schema-receipt` | schema-receipt-v1.schema.json | R | — |
| `source-manifest` | source-manifest-v1.schema.json | I/R | — |
| `task-assignment` | task-assignment-v1.schema.json | R | — |
| `semantic-request` | worker-message-v1.schema.json | I/R | `#/$defs/SemanticRequest` |
| `worker-provisioning` | worker-provisioning-v1.schema.json | R | — |

Wire requests and results are not automatically stored records.
AuthMetadata has only non-secret challenge/session metadata and verifier refs.
ViewSnapshot contains authorized projection data, never raw operator credentials.
SemanticRequest contains `semantic_input, request_sha, request_operation_id, repair_of_operation_id?, logical_operation_key, state, receipt_ref?`.
Only semantic_input contributes to the semantic request hash.
It excludes correlation-only fields and transport credentials.
A state or receipt update creates a new immutable wrapper revision without changing semantic_input or request_sha.
A record whose schema has no lifecycle state cannot acquire one through an unknown field.

Internal kinds use these exact nested definitions in existing targets:

| Kind | Existing schema and definition | Scope | Required body fields |
| --- | --- | --- | --- |
| `run-state` | run-admission, RunState | R | `admission_ref, state, prior_phase?, generation, intent_ref, plan_ref, source_ref, environment_ref, blocker_refs, consumption_ref` |
| `task-plan` | task-assignment, TaskPlan | R | `run_id, intent_ref, tasks, dependency_edges, scope, check_definitions, review_refs, amendment_ref?` |
| `attempt` | task-assignment, Attempt | R | `run_id, task_ref, logical_work_id, generation, state, outcome?, assignment_refs, source_ref, environment_ref, preservation_ref?` |
| `assignment` | task-assignment, Assignment | R | `run_id, role, target_ref, attempt_ref?, generation, state, native_attribution?, context_ref?, instruction_bundle_ref?, granted_scope` |
| `review-target` | task-assignment, ReviewTarget | R | `target_kind, target_ref, intent_ref, source_ref?, environment_ref?, required_coverage` |
| `review` | task-assignment, Review | R | Existing Review contents, plus `assignment_ref, target_ref` |
| `check-definition` | quality-profile, CheckDefinition | I/R | `check_id, kind, required, command_profile_ref, producer_profile_ref?, result_protocol?, suite_path?, prerequisite_refs, execution_profile_ref, assertion_scope, limits_ref` |
| `tdd-exception` | quality-profile, TddException | R | `task_ref, reason, scope, alternate_check_refs, review_ref, initial_approval_ref?, intent_amendment_ref?` |
| `context-packet` | task-assignment, ContextPacket | R | Existing Context packet contents, plus `task_ref, instruction_bundle_ref` |
| `instruction-bundle` | source-manifest, InstructionBundle | R | Exact immutable-instruction-bundle fields from the closing contract |
| `operation-intent` | operation-receipt, OperationIntent | I/R | `domain, principal, logical_id, request_ref, business_key?, adapter_profile_ref, expected, deadline, target_refs, authority_ref, state, retry_ref?` |
| `retry-record` | operation-receipt, RetryRecord | I/R | `logical_work_id, operation_ref, policy_ref, cycle_count, transmission_count, repair_count, next_eligible_at?, deadline, state` |
| `application-event` | operation-receipt, ApplicationEvent | I/R | `subject_ref, operation_ref?, event_type, actor_ref, reason_code, previous_revision?, resulting_revision, result_ref?` |
| `usage-evidence` | budget-profile, UsageEvidence | I/R | `operation_ref, account_id, unit, amount, classification, producer_ref, observed_at` |
| `reservation-lease` | task-assignment, ReservationLease | R | `run_id, task_ref, assignment_ref, resource_claims, generation, state, expires_at, fence_ref?, preservation_ref?` |
| `integration-candidate` | source-manifest, IntegrationCandidate | R | `run_id, expected_head_ref, proposal_refs, candidate_source_ref, intent_ref, environment_ref, state, check_refs, review_ref?, operation_ref` |
| `resource-metadata` | environment-profile, ResourceMetadata | I/R | `scope, resource_id, resource_kind, generation, state, creation_receipt_ref, profile_ref, owner_ref, input_refs, endpoint_refs, service_resource_ref?, fence_ref?, preservation_ref?` |
| `capability-grant` | worker-provisioning, CapabilityGrant | R | `grant_id, audience, permissions, subject_ref, generation, authority_epoch, expires_at, verifier_ref, state` |
| `operator-session` | operator-auth, OperatorSession | I | `principal, verifier_ref, authority_epoch, origin, issued_at, idle_deadline, absolute_deadline, state` |
| `graph-node` | graph-transition, GraphNode | R | Exact Graph node fields and endpoint-kind rules from the closing contract |
| `graph-edge` | graph-transition, GraphEdge | R | Exact Graph edge fields and endpoint-kind rules from the closing contract |
| `activation-plan` | worker-provisioning, ActivationPlan | I | `action, input_refs, observed_targets, proposed_changes, required_authority, approval_ref?, expires_at, state` |
| `repository-registration` | repository-profile, RepositoryRegistration | I | `repository_id, canonical_root_identity, repository_profile_ref, git_profile_ref, preparation_manifest_ref, state` |
| `destination-registration` | backup-profile, DestinationRegistration | I | `destination_id, profile_ref, location_identity, credential_ref?, check_ref?, state` |
| `credential-metadata` | model-provider-profile, CredentialMetadata | I | `credential_id, credential_kind, provider_binding, vault_object_ref, authority_ref, state` |
| `read-session` | worker-message, ReadSession | R | `assignment_ref, source_ref?, root_object, permitted_objects_ref, purpose, grant_ref, generation, expires_at, byte_account_ref, state` |
| `restoration-receipt` | recovery-manifest, RestorationReceipt | I/R | `receipt_kind, manifest_ref, state, evidence_refs` plus exactly the fields of the selected filesystem, database, or restoration_set variant |
| `wait-record` | operation-receipt, WaitRecord | I/R | Exact Wait record contents from Nested structures and invariants |
| `blocker` | operation-receipt, Blocker | I/R | Exact Blocker contents, plus `state, resolution_ref?` |
| `operator-approval` | operator-auth, OperatorApproval | I/R | Exact Operator approval contents, with non-secret principal and epoch |
| `finding` | graph-transition, Finding | R | `source_refs, evidence_refs, statement_ref, proposed_by_ref, state, review_ref?, acceptance_ref?` |
| `checkpoint` | source-manifest, Checkpoint | R | `task_ref, attempt_ref, source_ref, context_ref, assignment_ref, reservation_ref, retained_object_refs, receipt_ref` |
| `proposal` | source-manifest, Proposal | R | `task_ref, checkpoint_ref, source_ref, intent_ref, environment_ref, context_ref, check_refs, review_refs` |
| `usage-ledger` | budget-profile, UsageLedger | I/R | Exact Usage ledger contents, plus `account_keys, operation_ref, posting_refs` |
| `check-producer-profile` | quality-profile, CheckProducerProfile | I/R | `profile_id, protocol, suite_format, allowed_assertions, execution_profile_refs, limits_ref, qualification_ref` |
| `provider-registration` | model-provider-profile, ProviderRegistration | I | `provider_id, candidate_profile_ref, qualification_ref, credential_ref?, state` |
| `installation-registration` | worker-provisioning, InstallationRegistration | I | `installation_id, initial_operator_principal, initial_authority_epoch` |
| `filesystem-comparison` | preservation-manifest, FilesystemComparisonReceipt | R | `manifest_ref, content_set_ref, source_resource_ref, source_generation, destination_resource_ref, destination_profile_ref, comparison_result_ref, outcome, coverage, evidence_refs` |
| `qualification-review` | qualification-result, QualificationReview | I/R | `scope, target_kind, target_payload_ref, candidate_profile_ref, reviewer_provenance, coverage, verdict, findings_ref, review_artifact_ref, recorded_operator_principal, authority_epoch` |

Schema names in this table use their exact `-v1.schema.json` suffix.
Definition names use `#/$defs/<Name>` exactly.
The registry contains 39 primary and 39 internal persisted kinds, total 78.
An omitted optional field is absent, not an untyped null.

The following table closes internal states:

| Kind | Exact states or discriminators |
| --- | --- |
| run-state, attempt, reservation-lease, integration-candidate | Exact corresponding states in Durable states and transition guards |
| assignment | `pending, active, fencing, closed` |
| review-target.target_kind | `task, integration, schema, intent, final` |
| review.verdict | `pass, changes_required, unsupported` |
| qualification-result.result_purpose | `qualification_case, restoration_check` |
| QualificationCase.review_status | `pending, reviewed` |
| RestorationCheck.outcome | `pass, fail, unsupported, incomplete, uncertain` |
| qualification-review.target_kind | `qualification_evidence` |
| qualification-review.verdict | `pass, changes_required, unsupported`. No independent lifecycle state. |
| task-plan | No state field. Admission and revision history control use. |
| installation-registration | No state field. Immutable ownership identity, not authority. |
| filesystem-comparison.outcome | `pass, fail, unsupported, incomplete` |
| operation-intent, semantic-request | Exact Operation states in Durable states and transition guards |
| blocker | `open, resolved` |
| finding | Exact Finding states in Durable states and transition guards |
| provider-registration | `registered, revoked` |
| checkpoint, proposal, operator-approval, usage-ledger, check-producer-profile | No independent state field. Current workflow guards determine use. |
| wait-record | No independent state. Its prerequisite, trigger, and deadline determine eligibility. |
| check-definition, tdd-exception, context-packet, instruction-bundle, application-event | No independent state field. Their owning workflow controls use. |
| retry-record | `eligible, waiting, exhausted, closed` |
| usage-evidence.classification | `known, uncertain, no_effect` |
| resource-metadata | `registered, provisioning, ready, fencing, retained, retired, blocked` |
| resource-metadata.resource_kind | `source_view, feature_sandbox, feature_process, feature_database, pooler, transfer, shared_database_service, restoration_workspace` |
| capability-grant, operator-session | `active, revoked, expired` |
| graph-node, graph-edge | No separate lifecycle state. Their immutable owning graph revision controls use. |
| activation-plan | `planned, reviewed, applying, active, reconciling, rejected, stale` |
| repository-registration | `registered, revoked` |
| destination-registration | `registered, checked, active, unavailable, retired` |
| credential-metadata | `registered, revoked` |
| read-session | `active, fenced, expired, closed` |
| restoration-receipt | `checking, passed, failed, uncertain`. receipt_kind is filesystem, database, or restoration_set. |

An interrupted attempt's outcome is `interrupted`.
Other closed attempt outcomes are `succeeded, failed, abandoned,` and `cancelled`.
A terminal attempt requires one outcome. A running attempt has no terminal outcome.

Every physical R field has the following closed target set:

| Physical pointer | Allowed target kind |
| --- | --- |
| record_refs.owner | Any registered kind, with relation checks below |
| record_refs.target | Only the kind declared for that owner's exact schema reference property |
| access_bindings.grant | capability-grant |
| operations.intent | operation-intent |
| operations.retry | retry-record |
| operation_requests.request | semantic-request |
| operation_requests.receipt | operation-receipt in the row's scope, matching its exact request identity |
| event_log.event | application-event |
| capability_verifiers.grant | capability-grant |
| operator_sessions.metadata | operator-session |
| source_heads.source | source-manifest |
| reservations.lease | reservation-lease |
| integration_slots.candidate | integration-candidate |
| resources.metadata | resource-metadata, with scope and kind matching the resources row |
| phase_leases.lease | database-lease |
| budget_accounts.profile | budget-profile |
| budget_postings.evidence | usage-evidence |
| graph_nodes.record | graph-node |
| graph_edges.record | graph-edge |
| index_heads.generation | retrieval-generation |
| index_heads.source | source-manifest |
| index_heads.profile | embedding-profile |
| context_bindings.context | context-packet |
| context_bindings.instruction_bundle | instruction-bundle |
| attempts.record | attempt |
| assignments.target | task-assignment for coding, review-target for review, run-state for orchestration |
| assignments.record | assignment |
| check_jobs.evidence | check-evidence |
| evidence_links.target | task-assignment, integration-candidate, intent-revision, schema-plan, or run-state |
| evidence_links.evidence | check-evidence, review, qualification-result, schema-receipt, or restoration-receipt |
| retry_counters.record | retry-record |
| preservation_inventories.resource | resource-metadata |
| preservation_inventories.manifest | preservation-manifest |
| backup_copies.manifest | recovery-manifest whose scope determines copy ownership |
| backup_copies.check_receipt | Passed same-scope restoration-receipt with restoration_set variant for the exact manifest |
| retention_pins.owner, retention_pins.retained | Any registered kind, subject to owner scope and explicit retention authority |
| cleanup_jobs.resource | resource-metadata |
| cleanup_jobs.inventory | preservation-manifest |
| activation_jobs.plan | activation-plan |
| activation_jobs.receipt | Installation operation-receipt matching the plan and logical operation |

The registry also declares these exact nested reference slots:

| Property or closed property group | Allowed kind |
| --- | --- |
| admission_ref | run-admission |
| intent_ref, prior_intent_ref except operation-receipt.intent_ref | intent-revision |
| operation-receipt.intent_ref | Same-scope operation-intent for the exact logical operation |
| installation_ref | installation-registration |
| plan_ref on run/task/assignment records | task-plan |
| plan_ref on schema receipts | schema-plan |
| plan_ref on activation jobs | activation-plan |
| task_ref | task-assignment |
| attempt_ref | attempt |
| assignment_ref | assignment |
| logical_operation_key | LogicalOperationKey value, not an R reference |
| request_ref | semantic-request |
| operation_ref | operation-intent |
| source_ref, expected_head_ref, candidate_source_ref on workflow records | source-manifest |
| source-manifest.Body.source_ref | Typed Git source identity, not an R pointer |
| checkpoint_ref | checkpoint |
| proposal_refs[] | proposal |
| environment_ref | environment-profile |
| context_ref | context-packet |
| instruction_bundle_ref | instruction-bundle |
| check_definition_ref, alternate_check_refs[] | check-definition |
| check_refs[] | check-evidence |
| review_ref, review_refs[] except QualificationCase.review_ref and retrieval-evaluation.review_ref | review |
| QualificationCase.review_ref | Same-scope qualification-review when review_status equals `reviewed`. Forbidden when `pending`. |
| retrieval-evaluation.review_ref | qualification-review, equal to qualification_case_ref.review_ref. Its target remains the final case's qualification-evidence-v1 object. |
| retrieval-evaluation.qualification_case_ref | qualification-result with purpose qualification_case, case_id retrieval_evaluation_v1, and review_status reviewed. Negative reviewed outcomes may persist but never qualify. |
| retrieval-evaluation.judgment_qualification_ref | Passing reviewed qualification-result for retrieval_judgments_v1, with a matching passing review. |
| RetrievalMeasurementPayload.judgment_qualification_ref | The same exact reviewed judgment case. |
| retrieval_evaluation_v1 actual_inputs.judgment_qualification_ref | The same exact reviewed judgment case. |
| retrieval-evaluation.candidate_profile_ref and RetrievalMeasurementPayload.candidate_profile_ref | Exact installation candidate compatibility-profile, with the existing profile_input_digest rule. |
| RetrievalMeasurementPayload.execution_intent_ref | Already recorded installation operation-intent for the measured case. |
| measurement_payload_ref | ObjectRef of kind retrieval-measurement-v1, checked against RetrievalMeasurementPayload. |
| judgment_payload_ref | ObjectRef of kind retrieval-judgments-v1, checked against RetrievalJudgmentPayload. |
| Judgment payload artifact fields and measurement artifact fields | Typed immutable ObjectRefs. These are evidence descriptors, not R pointers or permission grants. |
| QualificationCase.candidate_profile_ref, qualification-review.candidate_profile_ref | Exact candidate compatibility-profile |
| RestorationCheck.checker_profile_ref | Exact qualified compatibility-profile admitting the case and resource scope |
| execution_receipt_ref on qualification-result | Same-scope operation-receipt for the exact case/check output |
| QualificationPayload.execution_intent_ref | Already recorded same-scope operation-intent |
| qualification-review.target_payload_ref | Typed qualification-evidence-v1 ObjectRef, not an R pointer |
| qualification-review findings, review artifact, and provenance object refs | Typed ObjectRefs, not R pointers |
| grant_ref, authority_ref for worker effects | capability-grant |
| authority_ref for operator effects | operator-session or operator-approval, bound to the authenticated operator |
| approval_ref, initial_approval_ref | operator-approval |
| amendment_ref, intent_amendment_ref | intent-amendment |
| blocker_refs[] | blocker |
| reservation_ref | reservation-lease |
| consumption_ref | usage-ledger |
| producer_profile_ref | check-producer-profile |
| retry_ref | retry-record |
| receipt_ref, fence_ref, actor_retirement_ref | operation-receipt |
| metadata.verifier_ref | Protected verifier-object reference, never a secret value |
| preservation_ref | preservation-manifest |
| manifest_ref on filesystem restoration or comparison | Captured preservation-manifest |
| manifest_ref on database or restoration_set receipts | recovery-manifest |
| capture_manifest_ref | Earlier preserved revision of the same preservation-manifest |
| restoration_receipt_ref on preservation-manifest | restoration-receipt with filesystem variant |
| comparison_receipt_ref | filesystem-comparison |
| restoration_set_ref on backup-destination-receipt | Same-scope recovery-manifest |
| restoration_receipt_ref on backup-destination-receipt | Passed same-scope restoration-receipt with restoration_set variant for restoration_set_ref |
| check_ref on backup-destination-receipt | Passed same-scope qualification-result with restoration_check purpose and destination_copy_v1 case, bound to the exact copy and aggregate |
| child_receipt_refs | Passed filesystem or database restoration-receipt |
| control_check_ref, source_check_ref | Passed current-attempt qualification-result with restoration_check purpose and the exact control_restore_v1 or source_restore_v1 case |
| RestorationCheck.actual_inputs.manifest_ref | Same-scope recovery-manifest |
| RestorationCheck.actual_inputs.destination_resource_ref | Registered restoration_workspace resource-metadata for that attempt |
| RestorationCheck.actual_inputs.destination_profile_ref | Exact qualified compatibility-profile |
| RestorationCheck.actual_inputs.destination_registration_ref | Exact admitted destination-registration |
| RestorationCheck.actual_inputs.restoration_receipt_ref | Matching passed restoration-receipt with restoration_set variant |
| source_resource_ref, destination_resource_ref, target_resource_ref | Exact registered resource-metadata, constrained by the selected receipt variant |
| destination_profile_ref | Qualified compatibility-profile of the restoration workspace |
| owner_ref on installation resources | installation-registration |
| owner_ref on run resources | Same run's run-admission |
| owner_ref on destination receipts | installation-registration or same-run run-admission, selected by scope |
| service_resource_ref | Installation resource-metadata with shared_database_service kind |
| profile refs | The exact profile kind named by the field registry, never an arbitrary registered kind |
| artifact, byte, dump, SQL, log, input, and output refs | Typed ObjectRef, not an R pointer |

A profile field named generically `profile_ref` has a discriminated owner variant.
Resource metadata binds feature_database to environment-profile, source_view to source-manifest,
feature_sandbox to environment-profile, feature_process and pooler to compatibility-profile,
and transfer to read-session.
shared_database_service and restoration_workspace bind qualified compatibility-profile records.
The resource-ownership contract selects scope, owner, parent, and profile for every variant.
The discriminated schema declares each target. It cannot accept a caller-selected profile kind.

The schema's reference property is the `record_refs.relation` name.
Repeated fields use ordinal array positions. Scalar fields use ordinal zero.
The codec derives reference rows from the checked body.
No caller can add a free-form relation, choose a hidden reference kind, or omit a required reference.
For a polymorphic review target, the target_kind selects the allowed target schema.
Check body references and every table pointer before publication or projection commit.

A check-producer-profile declares protocol `relay-check-v1`, suite_format `relay-case-v1`, and the four assertion variants in the [test result protocol](#test-result-protocol-and-built-in-producer-v1).
Execution profiles remain qualified compatibility-profile records, never raw argv from a suite.

Physical scalar projections retain their selected table and key mapping.
The single writer derives all columns from the registered body.
A valid body of the wrong kind cannot satisfy a projection.
The contract fixtures enumerate every registry row and physical pointer.
Missing projection/reference coverage blocks the contract build.

**Acceptance:** Every legal kind, unknown kind, wrong definition, wrong reference kind,
cross-run reference, forbidden installation-to-run reference, missing body reference,
projection mismatch, duplicate registry entry, wire-secret persistence, and restored registry identity.

##### Acyclic operation publication v1

LogicalOperationKey is a closed value containing `scope, principal, domain, logical_id`.
It names the existing operations-table primary key. It is not an R reference and contains no revision or content digest.
Scope is the owning run ID or the internal `@installation` value.
Resolve principal and domain through current authenticated state and the admitted operation catalog.
The service allocates logical_id through its registered identifier mechanism.
A worker cannot select another principal, scope, domain, or existing logical operation through this value.

SemanticRequest stores `semantic_input, request_sha, request_operation_id, repair_of_operation_id?, logical_operation_key, state, receipt_ref?`.
The request_operation_id is the checked request's operation_id.
The service derives logical_operation_key before encoding the immutable request body.
The semantic request hash covers only semantic_input.
Changing bookkeeping state or adding a receipt never changes the original semantic input or request hash.

Initial publication follows this order inside one `BEGIN IMMEDIATE` transaction:

1. Check current authority, replay identity, business-key conflicts, revisions, and budgets.
2. For a new root operation, allocate its logical key without hashing another record.
3. Encode and insert the initial SemanticRequest S0 with that key and no receipt_ref.
4. Encode and insert OperationIntent O0 with request_ref pointing to S0. O0 has no retry_ref.
5. Encode and insert RetryRecord T0 with operation_ref pointing to the exact immutable O0 revision.
6. Insert the operations row with intent O0 and retry T0. Insert the operation_requests row pointing to S0.
7. Insert each initial head, reference row, event, and required usage reservation in the same transaction.
8. Commit before dispatch or acknowledgement.

The writer derives projection identities from these checked bodies.
It checks that every projected key equals logical_operation_key and the authenticated request identity.
The logical key resolves to the operations row by commit. It need not identify an earlier immutable body.
A rollback publishes none of these heads, events, reservations, or effects.

The digest dependency order is S0, then O0, then T0.
There is no request-to-intent digest back-reference.
A retry record retains its original O0 anchor instead of following the current intent head.
A later intent revision may point to an already encoded retry revision.
Its request and retry references cannot point forward to bodies that depend on that new revision.

A linked repair retains the original logical key.
Its new request wrapper records repair_of_operation_id and the new request_operation_id.
It references no future intent digest.
Replay uses the existing request-to-logical-operation mapping and never allocates a second committed root.
Counters, deadlines, business keys, and uncertain-effect guards retain their existing rules.

LogicalOperationKey values produce no record_refs row and grant no authority.
All true R references retain exact immutable revision and digest checks.
The codec rejects undeclared substitutions between these types.
Deferred foreign keys cannot authorize a content-digest cycle.

**Acceptance:** Construct S0, O0, and T0 from independent fixture inputs and check every digest in order.
Cover atomic rollback at each insertion boundary, equal replay, conflicting request hashes, wrong logical keys,
linked repairs, restored retry anchors, and later intent revisions without forward digest references.

##### Installation and run resource ownership v1

The resources table uses scope rather than run_id.
Scope is either a registered run ID or the internal `@installation` value.
The internal value is valid only in explicitly installation-scoped fields.
The row's scope, kind, generation, and metadata reference must agree with its checked ResourceMetadata body.

An installation-registration record identifies the current installation.
Its closed body contains `installation_id, initial_operator_principal, initial_authority_epoch`.
It has installation scope, record_id equal to installation_id, and no lifecycle state or dependent resource reference.
Create it through trusted local initialization before resources reference it.
Retain its exact immutable ownership identity during recovery.
It supplies no current permission and contains no credential.

ResourceMetadata contains `scope, resource_id, resource_kind, generation, state, creation_receipt_ref, profile_ref,`
`owner_ref, input_refs, endpoint_refs, service_resource_ref?, fence_ref?, preservation_ref?`.
Ownership is a closed variant derived from scope and resource_kind:

| Resource kind | Scope | Required owner_ref | Required profile_ref | Parent binding |
|---|---|---|---|---|
| shared_database_service | Installation only | Current installation-registration | Qualified compatibility-profile for the dedicated trusted database microVM | No service_resource_ref |
| feature_database | Run only | Same run's run-admission | Admitted environment-profile | Required service_resource_ref to the installation-owned shared_database_service |
| restoration_workspace | Installation or run | installation-registration or same run's run-admission, matching scope | Qualified compatibility-profile for the empty isolated restoration root | No service_resource_ref |
| source_view | Run only | Same run's run-admission | source-manifest | No service_resource_ref |
| feature_sandbox | Run only | Same run's run-admission | environment-profile | No service_resource_ref |
| feature_process or pooler | Run only | Same run's run-admission | compatibility-profile | No service_resource_ref |
| transfer | Run only | Same run's run-admission | read-session | No service_resource_ref |

A profile reference resolves to the exact admitted revision and its supported resource class.
The database service profile includes its image, bounded storage, endpoint, resource ceilings, and lifecycle operations.
It is separate from feature-worker profiles.
The restoration profile declares platform, metadata, empty-root, no-follow, and process-isolation capabilities.

The shared service owner is never a synthetic feature run.
Installation capacity accounts reserve its maximum admitted envelope and preservation workspace separately.
A feature database pins the service resource ID, generation, creation receipt, and profile.
That internal dependency permits binding and recovery checks. It grants no worker inspection or administration of the microVM.

Creation receipts identify newly created resources by stable scope, resource ID, generation, and checked backend provenance.
They contain no R reference to a metadata body that depends on the same receipt.
The stored creation result uses ResourceIdentity with scope, resource_id, and generation.
It does not include a ResourceRef containing that same receipt.
The response may add the completed creation-receipt reference only after the receipt exists.
Publish that receipt before encoding dependent ResourceMetadata.
A label, process ID, or claimed backend identifier alone cannot prove ownership.

The shared resource uses the existing resource states:
registered, provisioning, ready, fencing, retained, retired, or blocked.
A replacement generation first fences dependent routes and database phases.
Reconcile prior effects and preserve required databases before replacing or removing old storage.
Rebind each feature database explicitly to the checked replacement generation.
A restart cannot reset feature budgets, acknowledged work, or uncertain schema effects.

Installation resources use installation-scoped activation or recovery operations.
Installation decommissioning records an activation job and its exact reviewed plan.
It never creates a feature cleanup job with a synthetic run ID.

Feature cleanup may close its own leases and preserve or remove its own feature_database.
It cannot stop, resize, retire, or remove the shared_database_service.
Shared-service removal requires a reviewed installation action or the already admitted bounded recovery policy.
The controller checks exact ownership, creation receipt, generation, dependent features, closed writers,
reconciled operations, and complete checked preservation.
An active dependency blocks destructive decommissioning.
Check current feature bindings and phase leases for the resource identity and generation, not only one metadata revision.
Historical references retain evidence but are not active leases.
Current bindings must retire or complete a checked generation handoff before old storage removal.
A non-destructive idle stop retains its registered storage and ownership.

restoration_workspace resources use separately reserved preservation authority.
Workers receive no new host-path or arbitrary workspace-creation capability.
Unknown ownership, unsupported restoration behavior, or incomplete preservation blocks removal.

**Acceptance:** Register the shared service before any feature, bind two feature databases to it,
finish one feature without removing the service, reject a worker removal request,
fence a replacement generation, restore original ownership, and block decommissioning with live dependencies.
Check both installation and run restoration roots and reject scope, owner, kind, or profile mismatches.

##### Typed restoration receipts v1

The restoration-receipt kind is a closed union selected by receipt_kind.
Its common body fields are `receipt_kind, manifest_ref, state, evidence_refs`.
State remains checking, passed, failed, or uncertain.
Only the trusted restoration controller records a passed result after checking actual bound evidence.
A worker label, uploaded result, or receipt identifier alone cannot establish restoration.

| receipt_kind | Scope | Exact manifest_ref target | Additional required fields |
|---|---|---|---|
| filesystem | Run | Immutable captured preservation-manifest | content_set_ref, source_resource_ref, source_generation, destination_resource_ref, destination_profile_ref, comparison_receipt_ref |
| database | Run | recovery-manifest containing the selected snapshot | database_snapshot_ref, target_resource_ref, environment_ref, actor_retirement_ref, catalog_ref, data_check_ref, history_refs |
| restoration_set | Installation or run | Immutable recovery-manifest for the complete restoration set | target_resource_ref, child_receipt_refs, verified_object_set_ref, control_check_ref, source_check_ref |

RestorationReceipt uses the local closed definitions FilesystemRestorationReceipt, DatabaseRestorationReceipt, and RestorationSetReceipt.
Unknown variants and fields fail schema checks.
Database-only actor, catalog, data, and history fields are absent from filesystem receipts.
A caller cannot supply dummy database references to qualify a filesystem result.
Filesystem-only comparison fields are absent from database and aggregate receipts.

The database variant retains every selected pg-logical-custom-v1 authority, retirement, schema, data, and history check.
database_snapshot_ref is an ObjectRef to the exact snapshot manifest within the recovery manifest.
It binds the selected source database, generation, archive, and ownership recipe.
An unrelated snapshot or passed receipt for another database cannot qualify this target.

The filesystem variant uses a separate filesystem-comparison record.
That kind uses preservation-manifest-v1.schema.json at `#/$defs/FilesystemComparisonReceipt` with run scope.
Its closed body contains:

- manifest_ref to the exact captured preservation-manifest revision.
- content_set_ref, an ObjectRef to the canonical sorted set of required file and attribute objects.
- source_resource_ref to the captured resource-metadata revision and source_generation.
- destination_resource_ref to a new registered restoration_workspace.
- destination_profile_ref to that workspace's exact qualified compatibility-profile.
- comparison_result_ref, an ObjectRef to the actual complete comparison result.
- outcome: pass, fail, unsupported, or incomplete.
- coverage and evidence_refs.

Coverage contains `expected_entry_count, checked_entry_count, fields, complete`.
The closed field set is path, entry_kind, content, mode, ownership, mtime_ns, xattrs, and link_target.
Apply fields only to their declared entry variants, without dropping a required applicable field.
A pass requires all expected entries, all required applicable fields, and complete output.
It cannot include a mismatch, unknown entry, unsupported comparison, lost writer fence, or truncated required result.

The comparison preserves the selected filesystem contract.
It claims no atime, creation-time, inode, device-number, or ctime equality.
It checks Linux and macOS outputs only under their matching qualified profiles.
Destination identity, source generation, content set, and profile must agree across the manifest, comparison, and filesystem receipt.

Capture and verification use an acyclic publication sequence:

1. Publish capture manifest P0 after a stable complete inventory.
2. P0 contains state preserved and the exact captured inputs. It contains no capture_manifest_ref, comparison_receipt_ref, or restoration_receipt_ref.
3. Restore P0 into a new registered empty workspace and publish comparison C0 pointing to P0.
4. Publish filesystem receipt F0 pointing to P0 and C0.
5. Publish a new manifest revision P1 with capture_manifest_ref P0 and the C0/F0 verification references.
6. Mark P1 checked only when both C0 and F0 pass and all final cleanup guards still hold.

Capture fields are inventory_id, run_id, resource_refs, source_ref, entries, unknown_entries,
open_writers, unresolved_operations, retained_refs, archive_ref, expected_generations,
filesystem_profile_ref, metadata_object_refs, and refusal_reasons.
capture_payload_digest hashes canonical JSON containing exactly those fields.
It excludes the digest field itself, state, and the three verification-reference fields.
Omit a capture field only when its declared variant permits absence.
Retain explicit null only where the field schema permits it.
P0 and P1 must have equal capture_payload_digest and equal captured field values.
Changed captured inputs require a new capture and new evidence.

The preservation-manifest state variants are collecting, preserved, checked, and blocked.
A complete preserved P0 has every required byte and metadata object.
A checked P1 requires capture_manifest_ref to an earlier preserved revision of the same inventory.
It also requires passed comparison_receipt_ref and filesystem restoration_receipt_ref.
Collecting and blocked states cannot authorize cleanup.
A captured manifest with unknown entries, unresolved operations, live writers, or refusal reasons cannot produce a pass.

The final cleanup transaction checks current P1, its pinned P0, C0, F0, actual ownership,
closed writers, unchanged capture inputs, and current resource generation.
It never treats a receipt from another inventory or generation as current.
Verification output does not change the immutable capture it verifies.

A restoration_set receipt checks the entire referenced recovery manifest.
Each declared database snapshot needs its exact passed database child.
Each declared preserved filesystem capture needs its exact passed filesystem child.
Child receipts use only database or filesystem variants, not nested restoration_set variants.
An explicitly empty child list is valid only when the manifest declares no such resources.
verified_object_set_ref binds the complete checked artifact closure, including required control and source objects.

control_check_ref and source_check_ref target passed qualification-result records with result_purpose restoration_check from this attempt.
Their case IDs are control_restore_v1 and source_restore_v1.
Their actual inputs bind the exact recovery manifest, destination resource, profiles, and retained object identities.
Control restoration checks the schema, durable records, counters, and unresolved-operation history.
Source restoration checks all required protected Git and source identities.
A historical profile qualification cannot replace either actual restoration result.

A complete restoration set requires all children and both control/source checks to pass.
The aggregate target is a new registered restoration_workspace of the matching installation or run scope.
Its required object and child lists derive from the manifest, not caller-selected subsets.
Keep failed targets and uncertain results under the existing preservation policy.

backup_copies.check_receipt and backup-destination-receipt.restoration_receipt_ref require a passed restoration_set variant.
preservation-manifest.restoration_receipt_ref requires the filesystem variant.
Its comparison_receipt_ref requires filesystem-comparison.
Domain checks reject a valid receipt of the wrong variant.

The input recovery manifest binds the restore-role recipe and required retirement checks, not a future retirement result.
The actual retirement reference belongs in the database receipt.
Publish the immutable recovery manifest before database or aggregate receipts reference it.
Store verification results in receipt records and copy/acknowledgement projections, never inside that same input manifest.
All immutable record references point to already encoded revisions.
This rule permits later checked wrapper revisions without a digest cycle.

**Acceptance:** Construct P0, C0, F0, P1, database, and aggregate receipts in dependency order.
Reject wrong variant, manifest, inventory, generation, profile, incomplete coverage, or substituted evidence domain.
Check absent database-only fields on filesystem records and exact backup-versus-cleanup receipt selection.
Cover failed comparisons, uncertain targets, new writers, changed capture payloads, missing children,
stale control/source checks, and restoration into a nonempty or symlinked root.

##### Installation and run receipt encoding v1

Receipt scope is a closed value: the internal literal `@installation` or a registered run ID.
The literal is valid only in declared scope fields. It is never an ordinary Identifier or a run_id.
The service derives scope from the authenticated operation or trusted backup workflow.
A caller cannot choose installation authority by supplying that value.

Both operation-receipt and backup-destination-receipt permit installation or run scope.
Their bodies contain scope, equal to their immutable reference scope and record key.
Their existing Body definitions select exactly one scope variant.
Reject mixed variants, missing required fields, forbidden fields, and undeclared null values.
Existing lifecycle states and state-specific result fields retain their selected rules.

OperationReceipt uses these local definitions in operation-receipt-v1.schema.json:

| Definition | Required scope fields | Forbidden scope fields | Exact meaning |
|---|---|---|---|
| InstallationOperationReceipt | scope equal to @installation, installation_ref, authority_epoch | run_id and generation | Installation identity and the operation's recorded authorization epoch. Resource generations remain in their typed resource identities. |
| RunOperationReceipt | scope equal to run_id, run_id, generation | installation_ref and authority_epoch | Owning run ID and the operation's recorded feature generation. |

Both variants retain the existing operation identity, request digest, outcome, result, retry, reconciliation, time, and error fields.
Scope selection does not create another operation kind, retry allowance, state, or permission.

installation_ref targets the immutable installation-registration for this installation.
authority_epoch identifies the epoch recorded when the operation received authorization.
It is not a resource generation or a replacement for current authority checks.
Replay retains the recorded epoch and original receipt bytes.
Reconciliation under a later epoch still requires current authority and preserves the original operation lineage.

Run generation equals the feature generation bound by the recorded semantic request.
An installation receipt omits both run_id and generation. Null, an empty string, and a synthetic run are invalid substitutes.
Each affected resource retains its own exact generation through ResourceRef or the creation result's ResourceIdentity.

operation-receipt.intent_ref targets operation-intent, not intent-revision.
This property-specific rule overrides the generic intent_ref mapping only for operation receipts.
The referenced intent must belong to the same logical operation and scope.
Its request_ref identifies the checked SemanticRequest and original LogicalOperationKey.
The receipt's operation_id, logical_operation_id, request_digest, and scope must match that request and its relational mapping.
Other intent_ref fields retain their existing targets, including normative intent-revision references.
Run operations still bind normative intent through their checked requests and workflow guards.
The receipt property change does not remove that requirement.

Creation results retain the selected ResourceIdentity representation.
The receipt's resource_refs may contain existing resources whose creation receipts already exist.
They cannot contain a ResourceRef whose creation receipt is that same new receipt.
The new resource appears in result_ref as ResourceIdentity with checked backend provenance.
Result provenance cannot point forward to the receipt it helps construct.

Encode the creation result and receipt before encoding dependent ResourceMetadata.
Publish the receipt, metadata, projections, references, event, and operation result through the registered atomic transaction.
Commit before acknowledging resource readiness. A failed transaction cannot publish a partial registered resource.
An uncertain backend creation remains uncertain until the trusted controller reconciles ownership and actual effects.

DestinationReceipt uses these local definitions in backup-destination-receipt-v1.schema.json:

| Definition | Required ownership fields | Required binding |
|---|---|---|
| InstallationDestinationReceipt | scope equal to @installation, owner_ref to installation-registration | Exact installation-scoped recovery manifest and restoration_set receipt |
| RunDestinationReceipt | scope equal to the registered run ID, owner_ref to that run's run-admission | Exact same-run recovery manifest and restoration_set receipt |

Both variants retain backup_id, destination_id, restoration_set_ref, copy_ref, manifest_digest, protection, state,
completed_at, check_ref, and restoration_receipt_ref under their existing lifecycle conditions.
They add scope and owner_ref. Neither variant invents a feature generation for a backup.

restoration_set_ref targets the exact immutable recovery-manifest, not a result receipt.
restoration_receipt_ref targets a passed restoration-receipt with the restoration_set variant.
That receipt's manifest_ref equals restoration_set_ref, including scope, revision, and digest.
check_ref targets a passed qualification-result with result_purpose restoration_check and case_id destination_copy_v1.
It must identify this actual destination attempt in the same owning scope.
Its actual_inputs bind the copy, manifest, destination registration/profile, and independent restoration result.
A historical compatibility qualification cannot replace the current copy check.

copy_ref is an ObjectRef to the checked immutable destination-copy descriptor.
That descriptor binds destination identity, exact manifest digest, and retained object identities.
It contains no reference to the destination receipt that depends on it.
manifest_digest equals the digest in restoration_set_ref.
destination_id must resolve to the admitted installation destination registration and its selected local-only profile.
Lookup grants no worker access to that registration or its path.

A complete destination receipt requires the actual copy check and matching restoration_set receipt to pass.
An incomplete or uncertain copy cannot authorize backup completion or destructive cleanup.
Installation restoration sets may retain run content only under the existing explicit preservation exception.
They cannot depend on a live run grant or confer authority over another run.

Publish immutable recovery inputs before results that reference them.
Encode the copy descriptor, restoration evidence, aggregate restoration receipt, copy check, and destination receipt in that order.
Each result references only already encoded inputs.
The input recovery manifest never acquires its own resulting receipts.
This order preserves the selected acyclic record contract.

Physical projections retain the existing tables and keys:

- operations.scope and operation_requests.scope equal the checked operation receipt scope.
- operation_requests.receipt targets the matching scope variant and exact request identity.
- activation_jobs.receipt requires an installation operation receipt matching its installation plan and logical operation.
- backup_copies derives ownership from manifest scope. Its check_receipt targets the matching passed restoration_set receipt.
- Destination receipt fields must agree with the backup_id, destination_id, manifest, and check_receipt of that copy row.
- record_refs retains exact reference kinds and scopes. A scalar scope or epoch is not an R reference.

The single writer checks these equalities before commit.
This encoding requires no additional run row, scope column, table, index, or migration file.
The internal scope marker does not relax run-only cleanup_jobs or feature authority.
Receipt lookup and replay still require current read authority for that scope.

The local command envelope remains unchanged.
For an installation command, the service normalizes semantic input with installation scope, identity, and recorded authority epoch.
It includes the command, typed payload, and relevant expected preconditions in the semantic digest.
The service fabricates no run_id or feature_generation for that normalized installation request.
Run requests retain their existing run and feature-generation binding.
LogicalOperationKey remains service-owned bookkeeping outside semantic_input.
Replay preserves the original service-derived identity fields.
It still hashes supplied semantic command fields and rejects changed payloads or expected preconditions.
A new authority epoch cannot rewrite the original normalized input or request digest.

The operator operation-lookup scope_id accepts the exact internal scope literal or a registered run ID.
Current operator authorization must permit the requested scope and domain.
Worker lookup derives run scope from its grant and cannot select the installation variant.
The scope literal grants no authority and does not change ordinary identifier grammar.

**Acceptance:** Start with a registered installation and no feature records.
Publish shared-service creation and its resource metadata without a run_id or dummy generation.
Create a checked installation restoration set and local destination receipt before a reviewed activation.
Also publish corresponding run-scoped receipts after normal feature admission.
Reject wrong owner, wrong scope, mixed variant fields, null substitutes, mismatched generations, and substituted manifest/check references.
Exercise lost acknowledgement, original-epoch replay, current-authority denial, atomic rollback, and uncertain backend creation.
Check digest construction order and reject receipt-to-result or receipt-to-metadata self-cycles.

**Receipt verification cases:**

| Case | Required outcome | Existing planned targets |
|---|---|---|
| Shared database service before the first feature | Installation receipt and ResourceMetadata publish with matching scope, ownership, epoch, and actual resource generation. No run row exists. | tests/operations.rs, tests/store.rs |
| Pre-activation backup without an active feature | Installation manifest, actual copy/restoration evidence, and destination receipt publish without a synthetic owner. | tests/backup_recovery.rs, tests/activation.rs |
| Normal feature operation and backup | Run fields and feature generation remain required. The feature cannot claim installation receipt ownership. | tests/operations.rs, tests/backup_authority.rs |
| Mixed or malformed scope fields | Reject installation run_id/generation, run installation_ref/authority_epoch, null substitutes, and mismatched body/reference scope. | crates/spec-relay-protocol/tests/wire_contract.rs, tests/operations.rs |
| Wrong record or evidence substitution | Reject wrong intent kind, wrong logical operation, wrong owner, another scope's manifest, wrong copy, and stale qualification. | tests/operations.rs, tests/backup_authority.rs |
| Publication interruption and replay | Preserve atomicity, original receipt identity, current read authority, uncertainty, counters, and the named fault outcomes. | tests/store.rs, tests/operations.rs, tests/fixtures/state/faults.jsonl |
| Digest dependency order | Construct result, operation receipt, and metadata in order. Construct backup input, copy descriptor, restoration evidence, aggregate receipt, copy check, then destination receipt. | tests/operations.rs, tests/backup_recovery.rs |

##### Qualification review and operational checks v1

qualification-result has the closed discriminator result_purpose: qualification_case or restoration_check.
Its existing Body entry point selects QualificationCase or RestorationCheck in qualification-result-v1.schema.json.
Both variants permit installation or run scope. Body scope must equal the immutable record scope.
The trusted controller derives purpose and scope from the registered operation. Worker input cannot select them.

| Variant | Required fields | Conditional or forbidden fields |
|---|---|---|
| QualificationCase | result_purpose, scope, result_id, milestone_id, case_id, candidate_profile_ref, implementation_digests, fixture_refs, actual_inputs, limits_ref, outcome, measurements, denials, unresolved, evidence_refs, evidence_payload_ref, execution_receipt_ref, review_status | review_status is pending or reviewed. Pending forbids review_ref. Reviewed requires review_ref to qualification-review. checker_profile_ref and check_output_ref are absent. |
| RestorationCheck | result_purpose, scope, result_id, case_id, checker_profile_ref, implementation_digests, actual_inputs, limits_ref, outcome, measurements, denials, unresolved, evidence_refs, check_output_ref, execution_receipt_ref | review_ref, review_status, candidate_profile_ref, milestone_id, fixture_refs, and evidence_payload_ref are absent. |

QualificationCase retains the admitted milestone's existing outcome rules.
RestorationCheck outcome is pass, fail, unsupported, incomplete, or uncertain.
Neither variant can silently supply omitted fields or replace unknown evidence with success.

**Qualification evidence and review**

evidence_payload_ref identifies an immutable ObjectRef of kind qualification-evidence-v1.
Check its canonical JSON against QualificationPayload in the existing qualification-result schema.
Its fields are contract_version, scope, result_id, milestone_id, case_id, candidate_profile_ref,
profile_input_digest, implementation_digests, fixture_refs, actual_inputs, limits_ref, outcome, measurements,
denials, unresolved, evidence_refs, and execution_intent_ref.

execution_intent_ref targets the already recorded same-scope operation-intent for that case.
The payload excludes the result envelope, review_status, review_ref, execution_receipt_ref, and future qualified profile revisions.
Its provenance cannot depend on a future result, receipt, or review.

The case execution receipt references that payload as its result_ref.
QualificationCase.execution_receipt_ref targets that same-scope operation-receipt.
The receipt, payload, case identity, and original operation mapping must agree.
The controller derives duplicated result fields from the payload. Conflicting fields abort publication.

qualification-review is a separate stored kind with scope I/R.
It uses qualification-result-v1.schema.json at #/$defs/QualificationReview.
Its closed body contains scope, target_kind, target_payload_ref, candidate_profile_ref, reviewer_provenance,
coverage, verdict, findings_ref, review_artifact_ref, recorded_operator_principal, and authority_epoch.

target_kind is exactly qualification_evidence.
target_payload_ref identifies the exact qualification-evidence-v1 object under review.
candidate_profile_ref must equal the candidate reference inside that object.
findings_ref and review_artifact_ref are immutable ObjectRefs containing the findings and complete review output.
The review targets the measured payload, not a qualification-result revision that will later reference the review.

verdict is pass, changes_required, or unsupported. The record has no independent lifecycle state.
coverage contains required_case_ids, covered_case_ids, required_assertions, covered_assertions, and complete.
The admitted qualification manifest supplies the required sets. The importer cannot reduce them.
A pass requires complete coverage, no unresolved required review finding, and the selected independent-review policy.

QualificationReview contains no assignment_ref, feature intent_ref, run_id, or feature_generation.
Reviewer assignment identity is external provenance, not an R pointer to a feature assignment.
Run-scoped qualification evidence still uses its owning run scope and admitted data authority.
It cannot confer access to another run or installation administration.

reviewer_provenance contains source, workflow_input_ref, review_policy_ref, reviewer_assignment_id,
producer_identities, native_session_id, requested_model, observed_model, and observation_source.
Assignment and session identities use qualified external identifier formats.
producer_identities is a complete nonempty set from the recorded producing workflow.
Each entry contains kind, identity, and an immutable provenance_ref ObjectRef.
kind is native_assignment, registered_controller, local_operator, or human_author.
The reviewer assignment must differ from every native_assignment producer identity.
The provenance must also identify the actual code producers and case executor, including workflows with no native coding agent.
The admitted workflow must demonstrate independent review context through retained workflow evidence.
A different caller label alone cannot establish independence.

source is external_development_review for v1.
workflow_input_ref and review_policy_ref are immutable ObjectRefs admitted for the existing operator-approved development workflow.
They identify its source inputs, independent-review rules, and approved model policy. They are not executable worker input.
Qualification reviews request gpt-6-luna or a separately recorded admitted escalation.

observation_source is native_metadata, operator_attestation, or unavailable.
observed_model is null unless retained native metadata supplies it.
Operator attestation cannot turn requested_model into an observed model or prove native parent-child dispatch.
The record preserves that assurance limit.
Missing model provenance still blocks any qualification case whose required assertion depends on that observation.
External code review cannot substitute for real gateway, runner, credential, sandbox, or model-attribution qualification.

Only the trusted qualification controller may publish qualification-review.
It checks the local operator identity, current epoch, expected result revision, admitted workflow evidence, and exact payload digest.
recorded_operator_principal and authority_epoch come from that checked invocation, never the imported document.
The record preserves review evidence. It is not a capability, permission grant, or replacement for current authorization.
Workers and ordinary browser commands cannot publish or import it.

A pending QualificationCase may record any actual case outcome without review_ref.
It cannot qualify a profile or satisfy activation.
After review, publish a new immutable result revision with review_status reviewed and review_ref to the exact matching qualification-review.
The two revisions must retain identical measured fields, evidence_payload_ref, and execution_receipt_ref.
Changed measured input requires a new case execution and new review.

Only a passing QualificationCase with reviewed status and a matching passing review can satisfy profile qualification.
A failed, skipped, incomplete, uncertain, stale, or unsupported required case remains blocking.
A review verdict cannot override the actual case outcome.

**Profile promotion and bootstrap**

profile_input_digest hashes canonical JSON containing profile_id, scope, exact_inputs, artifact_digests, features,
process_policies, supported_operations, exclusions, required_results, database_envelope_ref, shared_availability_scope,
required_enforcement_results, privilege_vocabulary, membership_mapping, and data_encoding_profile.
Use the field-presence rules of the exact compatibility profile variant.
The digest excludes state, qualified_results, and security_status.

Those excluded fields are qualification projections, not permission to change the tested input tuple.
Promotion requires the same profile_input_digest and all required passing reviewed cases.
security_status derives only from the referenced required security results.
A changed operation set, authority boundary, artifact, limit, or process policy requires new qualification.
The result pins the earlier candidate profile. The later qualified profile may reference that result without a digest cycle.

Qualify the checker component before using it for an installation backup or routine restoration check.
Candidate checker tests produce qualification_case evidence under admitted qualification authority.
They cannot publish operational passing checks or authorize cleanup before component qualification.
The checker candidate cannot require its own future routine checks as evidence for its initial qualification.
Full-workflow qualification may later use the already qualified checker component.

**Operational restoration and copy checks**

RestorationCheck uses the exact qualified checker_profile_ref and current implementation identities.
That profile must admit the selected case and resource scope.
Its case_id is exactly control_restore_v1, source_restore_v1, or destination_copy_v1.
Only the trusted restoration/copy controller creates this variant.

actual_inputs contains manifest_ref, destination_resource_ref, destination_profile_ref, and the case-specific source bindings.
manifest_ref targets the exact same-scope recovery-manifest.
destination_resource_ref targets the registered restoration_workspace for that attempt.
destination_profile_ref targets its qualified compatibility-profile.

control_restore_v1 binds the preserved control snapshot, schema revision, event position, counters, and unresolved-operation closure.
source_restore_v1 binds the complete required Git/source object identities derived from the manifest.
destination_copy_v1 additionally requires copy_ref, destination_registration_ref, and restoration_receipt_ref.
Those identify the exact copy descriptor, admitted destination, and already published passed restoration_set receipt for that manifest.
The case derives its required object set from the manifest, not a caller-selected subset.

check_output_ref identifies immutable actual checker output with those inputs, measured outcome, and retained diagnostics.
The checker execution receipt's result_ref equals check_output_ref.
execution_receipt_ref identifies that same-scope operation-receipt and its original registered checker operation.
The output and receipt cannot reference the RestorationCheck record they help construct.
The controller derives the record from those checked outputs and rejects conflicting duplicate fields.
If execution returns no complete output, the controller records bounded diagnostic output tied to that execution lineage.
The record reports incomplete or uncertain, as supported by the actual execution evidence. It cannot invent measured success.

A pass requires successful bounded execution, complete required coverage, exact inputs, and no unresolved mismatch or uncertainty.
Failed or incomplete checks remain durable evidence and cannot authorize backup completion or removal.
RestorationCheck never qualifies a checker or adapter. Its absence of review_ref is specific to this closed operational variant.
Historical qualification proves checker capability. It never replaces the actual restoration or copy check.

control_check_ref and source_check_ref require passed RestorationCheck records with their exact case IDs.
Backup destination check_ref requires a passed destination_copy_v1 RestorationCheck for that exact copy and restoration attempt.
The record and receipt scopes must match the owning recovery manifest.
Generic feature review_ref fields continue to target the existing run-only review kind.
The installation retrieval-evaluation exception follows the [evaluation publication contract](#retrieval-evaluation-review-and-publication-v1).

###### Qualification review import v1

Extend the allocated rust/qualification.rs CLI with this future interface:

`qualify review import --input-file "$SPEC_RELAY_QUAL_REVIEW" --profile-file "$SPEC_RELAY_QUAL_PROFILE" --evidence-dir "$SPEC_RELAY_QUAL_EVIDENCE"`

SPEC_RELAY_QUAL_REVIEW identifies an operator-owned, non-secret JSON input file.
Use the existing qualified repository/state selection, checked local operator identity, finite limits, and private evidence-root rules.
This is an operator-only qualifier subcommand, not a worker tool, browser command, or generic file-execution interface.
It starts no agent, probe, model request, or external write.

The input has exactly contract_version, operation_id, expected_result_ref, evidence_payload_ref,
review_artifact_ref, findings_ref, reviewer_provenance, coverage, and verdict.
Scope, candidate identity, operator principal, epoch, and required coverage derive from current checked state.
Reject duplicate or unknown fields, raw credentials, paths outside admitted input roots, symlink substitution, and stale expected revisions.
Check all imported object bytes and retained provenance before publication.

For an equal replay, return the existing receipt without importing another review or revising the measured outcome.
Reusing operation_id with changed semantic input returns REQUEST_DIGEST_CONFLICT.
An unavailable review remains pending or blocked under the admitted finite policy. It does not become a passing default.

The import transaction records qualification-review and the next reviewed result revision together with the existing event/receipt bookkeeping.
It uses ordinary current authority, scope, revision, budget, codec, and immutable-reference guards.
An acknowledgement loss cannot duplicate the review or change its target.
The import receipt may reference the published review/result. Neither record depends on that future acknowledgement receipt.

For retrieval_judgments_v1, the same transaction publishes its review and reviewed judgment case.
For retrieval_evaluation_v1, the registered callback also publishes the matching final retrieval-evaluation.
Encode the review, reviewed case, and normalized evaluation in that order before the shared commit.
The [evaluation publication contract](#retrieval-evaluation-review-and-publication-v1) defines exact inputs, equality guards, and replay checks.
The input envelope and target_kind remain unchanged. The caller cannot supply arbitrary writes or replacement evaluation results.

###### No-feature evidence construction v1

Every edge in this acceptance sequence must pass the ordinary typed codec and reference checks.

| Order | Artifact or record | Required earlier inputs |
|---|---|---|
| 1 | Installation registration and admitted qualification inputs | Current local setup authority and finite limits. No feature, assignment, or review-target record. |
| 2 | Candidate checker profile P0 and case operation O0 | Exact candidate tuple and admitted qualification case. P0 contains no reference to its own future qualification. |
| 3 | Qualification payload E0 and execution receipt R0 | E0 pins P0 and O0. R0 targets E0. Neither points to Q0, the later review, or a promoted profile. |
| 4 | Pending QualificationCase Q0 | P0, E0, and R0. No review_ref. It grants no readiness. |
| 5 | External review artifact and QualificationReview V0 | Exact E0/P0 and retained independent workflow provenance. No feature assignment or future result reference. |
| 6 | Reviewed QualificationCase Q1 | Same measured inputs, E0, R0, and V0. Changed evidence cannot retain this review. |
| 7 | Qualified checker profile P1 | Passing reviewed required cases, including Q1, and the same tested profile_input_digest. |
| 8 | Recovery manifest M0 and registered restoration root | Preserved control/source inputs, qualified profiles, and earlier resource creation receipts. M0 contains no current verification output. |
| 9 | Actual control/source RestorationCheck records | M0, P1, actual outputs, and their execution receipts. No review_ref or feature records. |
| 10 | Aggregate restoration_set receipt | M0 and complete passed actual checks/children, under the selected restoration contract. |
| 11 | Actual destination_copy_v1 RestorationCheck | M0, exact copy descriptor, actual execution evidence, and the earlier passed aggregate receipt. |
| 12 | Installation destination receipt | M0, exact copy, actual copy check, matching aggregate, and installation owner. |

For the first-installation case, M0 declares no feature databases or feature filesystem captures.
Its empty child list is valid only under the existing exact-manifest rule.
Control/source checks still cover the complete declared installation state.
Add a later case with admitted run content and the existing explicit preservation authority. It cannot revive old run grants.

Require negative cases for wrong purpose, wrong scope, wrong review kind, stale payload, changed candidate tuple,
producer/reviewer identity overlap, incomplete coverage, forged provenance, missing native attribution where required,
pending or failing review, unqualified checker, substituted output/receipt, unknown execution outcome, and forward digest references.
Exercise import loss before commit and after commit with the retained named fault boundaries.

##### Common projection bindings

An operation identity expands to `(scope, principal, domain, logical_id)` and its foreign key.
The nullable event identity permits service-start events without inventing a worker request.
The full identity is either present or absent. A partly NULL identity fails a CHECK.
Operation intents and semantic request bodies remain durable even before a result exists.
They exclude transport credentials and bind the original digest. Recovery never reconstructs a dispatched request from a digest alone.

`record_revisions.body_json` stores the complete versioned wire record, including its common envelope and typed body.
The record kind selects one closed definition in the existing 39 schema targets and their nested definitions.
Check that definition before insertion. No arbitrary kind selects a schema path or a Rust deserializer.
Runtime state variants extend the appropriate nested definition in those existing targets, rather than bypassing schema checks.

Every relational row with an R pointer projects that exact record revision.
The single writer derives its columns from the checked body, not separate caller arguments.
It compares the projection against the body before commit. A mismatch aborts the complete transaction.
Fixtures must reject changed projected keys, state, role, generation, or digest even when the body remains schema-valid.
Readers never accept an orphaned or conflicting projection.

Use packaged triggers to reject `UPDATE` or `DELETE` on record revisions, event rows, and budget postings.
Heads and current-state indexes change only through the registered transaction handlers.
Schema migration records include exact packaged migration hashes. A changed applied migration blocks startup.

##### Exact transaction rules

Use `BEGIN IMMEDIATE` for authority mutations. Bound busy waiting by the admitted store deadline.
Within the transaction, read the current head and recheck actor, epoch, generation, scope, budget, and relevant revisions.
Insert the next immutable record revision.
For expected absence, insert its head subject to the primary-key uniqueness constraint.
For an existing head, conditionally update it from the expected revision.
Exactly one head row must be inserted or updated. Otherwise roll back and return REVISION_CONFLICT.
Insert projections, references, event, and receipt in that same transaction.
Publish required artifact bytes before this transaction can acknowledge their references.

A reservation claim checks all active and fencing claims in its resource domain before inserting claims.
Path overlap uses exact component prefixes, not SQL LIKE or caller-supplied glob interpretation.
Two files overlap only at an equal normalized path.
A directory overlaps its exact path and descendants separated by `/`.
Non-path resources overlap at equal registered keys.
Overlapping claims conflict if either claim requests write access.
The serialized writer makes the overlap read and insertion indivisible.
An expired reservation remains fencing until old writers stop and preservation succeeds.

For receipt replay, look up the composite request identity before checking obsolete mutation preconditions.
Check current read authority first. An equal digest returns the recorded receipt.
A different digest returns REQUEST_DIGEST_CONFLICT.
A pending or uncertain request returns its original logical-operation status for reconciliation.
A linked successor references the same logical operation and business-key row.
It retains counters and cannot run while a conflicting prior effect remains uncertain.

Reserve every applicable installation, run, and provider account in one transaction.
Use a conditional account update that keeps reserved + consumed + uncertain within limit.
All affected account updates must succeed or all roll back.
Dispatch transfers the existing charge between buckets. It does not create another allowance.
Known consumption settles the charge. Unknown consumption remains reserved as uncertain.
Only adapter evidence of no effect can release its unused amount.
The immutable posting and account update commit together.

**Acceptance:** Fresh migrations produce exactly these tables, keys, checks, and indexes.
Fault cases cover every transaction boundary and projection mismatch.
Two racing claims cannot both own overlapping write scope.
Receipt replay creates no second event or charge. Restoration retains all counters and rejects a newer unknown schema.

SQLite documents the underlying constraint mechanisms in [CREATE TABLE](https://www.sqlite.org/lang_createtable.html).
The author accepted this physical model through C-02. It does not rely on SQLite interpreting JSON payloads as permission checks.

#### Transactions and concurrency

The trusted state authority checks a transition before committing its state changes, event, and idempotent result in one SQLite transaction.
Lease acquisition and conflicting scope checks share that transaction.
The authority checks the current generation and expected state revision at the commit boundary.
An event cannot report acceptance when the state transition did not commit.

Use WAL and `synchronous=FULL` for durable control writes.
Check the effective configuration at startup and for each connection where a setting applies.
Every connection must enforce foreign keys and check schema compatibility.
The build must pin a SQLite release that resolves the documented WAL-reset bug.
The implementation must report its actual linked SQLite version, not only a Rust package version.
[SQLite WAL requirements](https://www.sqlite.org/wal.html).

SQLite documents the additional WAL commit synchronization supplied by `synchronous=FULL`.
It also provides a platform-specific full-flush control on macOS.
The durability profile must specify and check the supported platform's synchronization behavior.
[SQLite durability settings](https://www.sqlite.org/pragma.html#pragma_synchronous), [macOS synchronization control](https://www.sqlite.org/pragma.html#pragma_fullfsync).

No SQLite file crosses a network filesystem or feature mount.
All database transactions remain short.
Model inference, tests, network calls, source materialization, and archive copying run outside write transactions.
Long-lived application subscriptions consume event pages rather than holding a database transaction open.

Busy handling has a finite configured budget.
Contention must produce a typed retryable result or an actionable failure rather than an unlimited retry loop.
Database retries cannot repeat a dispatched external operation.
The final runbook must set write queue, transaction, checkpoint, and storage budgets under O-11.

#### Artifact publication and checkpoint acknowledgement

Publication uses immutable objects followed by an authoritative database reference.
This is an application protocol across stores, not a claim that SQLite transactions also commit filesystem or Git writes.

1. Authenticate the request and check its scope, operation identity, generation, and upload budget.
2. Receive content into a service-owned staging location.
3. Check its size, declared type, digest, and supported filesystem representation.
4. Publish required artifact and source objects with the supported durable synchronization sequence.
5. Start a short database transaction.
6. Recheck ownership, generation, expected revision, and the operation identity.
7. Commit the checkpoint references, task revision, event, and result receipt together.
8. Return acknowledgement after the durable commit succeeds.

Content publication must not overwrite an existing immutable object with different bytes.
The host adapter must define safe publication, file synchronization, and directory persistence for each supported filesystem.
An interrupted publication leaves staged or unreferenced content, never an acknowledged checkpoint with missing content.
The service retains enough upload metadata to reconcile those objects under the preservation policy.

Git source publication needs the same content-before-reference guarantee through the version service.
The selected Git implementation and source materialization mechanism must prove that boundary under P-03.
Writing a Git object name into SQLite does not establish that the object reached durable storage.

A repeated committed request returns the recorded receipt.
A reused operation identity with a different request digest fails.
An uploaded object alone does not establish task progress or accepted scope.
Secret scanning and artifact retention rules cannot silently remove already acknowledged required content.
Any policy conflict requires an explicit preservation or redaction decision with a recorded result.

#### Recovery outcomes

| Interruption point | Required outcome |
|---|---|
| Before content publication | Preserve or quarantine the incomplete upload. Do not return a checkpoint receipt. |
| After content publication but before the state commit | Reconcile the unreferenced object. Do not report accepted progress. |
| After the state commit but before acknowledgement | Return the committed receipt when the same request repeats. |
| During a competing claim or head update | Accept one valid transition and return a conflict for the obsolete expected revision. |
| During an external write | Reconcile provider state independently of the database transaction retry. |
| When required referenced content is missing | Mark the affected state as damaged and block dependent work. Do not claim successful recovery. |
| When storage fills | Stop new acknowledgements that cannot meet durability. Preserve accepted state and report the storage blocker. |

Service startup checks schema identity and incomplete publication or integration records before scheduling new work.
It must not infer permission to repeat an external action merely because a local operation remains incomplete.
A restored database starts a fresh authority epoch and invalidates prior execution grants before any worker resumes.
The final workload identity contract must ensure that restored counters cannot reactivate a previously issued capability.

#### Backup and restore

A backup is complete only when its snapshot and all required referenced content form one checked restoration set.
The backup lifecycle remains separate from feature completion and cleanup.

1. Record a backup intent and establish a deletion barrier for the relevant artifact and Git stores.
2. Create a consistent SQLite snapshot through the supported backup interface.
3. Read the exact source and artifact references from that snapshot.
4. Preserve those artifacts and the Git objects needed by its source references.
5. Write a manifest containing snapshot identity, event position, schema version, object identities, and completeness checks.
6. Restore the set into a fresh isolated destination.
7. Check database integrity, record relationships, source objects, artifact digests, and required recovery state.
8. Publish the successful backup receipt and release the deletion barrier.

SQLite provides a snapshot backup API.
A live copy of only the main database file does not satisfy this backup contract.
[SQLite backup interface](https://www.sqlite.org/backup.html).

An interrupted backup cannot count as complete.
Its deletion barrier must remain visible until the backup controller reconciles, completes, or safely abandons that intent.
The restore operation never overwrites an active state root automatically.
It must not start workers or external writes as part of checking a restored backup.

Rebuildable vector indexes may use a declared rebuild path.
Approved intent, accepted findings, source revisions, receipts, and their required artifacts are not replaceable by a fresh search index.
The manifest must identify unavailable external dependencies before execution resumes.
D-11A defines protected evidence retention and the initial backup frequency below.
D-25B selects local checked restoration sets for v1. D-25A remains the preferred deferred external-backup extension.
Cache expiry and concrete operating limits remain under O-11. Primary disk-loss recovery is outside the active v1 profile.

#### P-01 verification cases

The eventual Rust tests must cover these cases:

1. A process stops before an uploaded artifact reaches durable storage.
2. The artifact becomes durable before its metadata transaction commits.
3. Metadata commits before the client receives its acknowledgement.
4. A retry presents the same operation identity with different content.
5. Two controllers try to claim continuation or the same write scope.
6. A backup includes metadata but omits a referenced artifact.
7. The database restores successfully but Git or a required artifact does not.
8. Storage fills during a checkpoint, integration receipt, or cleanup archive.

The service must never acknowledge a checkpoint with missing required content.
It must preserve or identify unreferenced uploads without treating them as accepted work.
A restored generation must not silently reactivate old grants or an obsolete worker.
State and artifact backups need one verified manifest of referenced identities before restoration can count as complete.

Tests must also cover a stale generation at commit, exhausted busy budget, a wrong artifact digest, and an interrupted deletion barrier.
Database integrity checks alone cannot establish artifact completeness.
Process fault injection cannot by itself prove survival of a physical storage failure or every power-loss scenario.
Verification reports must retain that limit.

### P-02: One modular trusted Rust service

The logical responsibilities remain those defined in the approved Technical Plan.
The author selected one modular trusted Rust service for v1 on 2026-11-11.
The service owns the laptop's trusted coordination lifecycle and SQLite control transitions.
The in-container Rust runner bridge and the external Codex and embedding runtimes remain separate.
Workers receive no direct SQLite or artifact root access.

| Option | Decision | Mechanism and trade-offs | Revisit condition |
|---|---|---|---|
| D-02A: One modular trusted service | Approved for v1 | One Rust process hosts workflow, version, knowledge coordination, gateway policy, and drift modules. One service lifecycle and fewer internal network contracts. A service fault can interrupt coordination for every feature. | Independent restart, resource controls, or enforced privilege separation require a different process boundary. |
| D-02B: Separate trusted services | Not selected for v1 | Separate supervisor, version, knowledge, and gateway processes add independent lifecycle controls and service communication contracts. | A measured operating need justifies an approved separation and state-transition design. |

This choice preserves the approved one-worker-container-per-feature topology.
Process separation alone does not prove a security boundary between services running with equivalent host authority.
The single service still needs constrained interfaces and protection of provider credentials.
The exact identity and transport mechanisms remain part of P-04 and P-05.

#### Internal module contracts

| Module | Owns | Boundary rule |
|---|---|---|
| Coordinator | Scheduling, run transitions, continuation ownership, retries, recovery, and completion | Uses recorded state and policy before dispatch or acceptance. |
| Version | Git revisions, task views, reservations, proposal preparation, and integration | Uses current ownership and expected revisions before advancing source state. |
| Knowledge | Source provenance, findings, context assembly, retrieval, and embedding coordination | Applies access and source-version rules before returning context. |
| Gateway | External operation authorization, credential resolution, quotas, dispatch, and reconciliation | Supplies provider credentials outside feature environments and records uncertain outcomes before replay. |
| Drift | Requirement relationships, mechanical checks, review requests, and amendment tracking | Evaluates the approved intent revision and cannot authorize a new one itself. |

Shared persistence code supplies transactional state and immutable artifact operations through narrow internal interfaces.
Sandbox and runner adapters supply bounded lifecycle and control operations.
The modules must not bypass the persistence contract with independent writes to database files or published artifacts.
Internal module access is a code organization boundary, not protection against a compromised trusted service process.

The service must not execute feature source, generated shell commands, or repository tests on the host.
Those operations stay inside the approved feature environment.
Local model inference runs through the separately supervised engine and must not hold control-state transactions open.
Slow inference, provider requests, and test execution must not block the service's control path.
D-15A below selects the runtime and database library families. Exact versions, features, and compatibility evidence remain open.

#### Failure and extraction rules

A service failure can interrupt coordination for every active feature.
Recovery uses the P-01 state and artifact contract to reconstruct ownership and reconcile in-flight work.
The restart must not dispatch duplicates merely because a feature process remains alive.
The interface can reconnect to the restored service without owning its lifetime.

An eventual service split requires an explicit design decision.
The motivating evidence must identify an independent restart, deployment, resource, or privilege requirement.
That decision must also preserve atomic transitions, idempotency, fencing, and credential boundaries.
V1 does not need unused network interfaces between internal modules in anticipation of that split.

The deployment choice now permits concrete Rust file allocation for these responsibilities.
The approved P-11 inventory and closing contracts define schema allocation, library families, migration behavior, and component boundaries. Exact build pins and qualification evidence remain Q-00 inputs and later gates.

### P-02 extension: approved Rust service foundation

The author approved D-15A for the single modular Rust service.
It does not select a PostgreSQL broker, model engine, frontend framework, or a new service boundary.

#### Foundation options

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-15A: Tokio, Axum, and rusqlite | Use Tokio for asynchronous coordination, Axum and Tower for bounded HTTP handlers, and rusqlite through a dedicated control-state writer. | Exposes SQLite transactions and backup behavior directly. Requires explicit blocking-work isolation and queue management. | Required database hooks, linked SQLite features, native builds, or transport controls fail acceptance. |
| D-15B: Tokio, Axum, and SQLx | Use the same runtime and HTTP stack with SQLx's asynchronous SQLite API and an explicitly constrained write path. | Offers an asynchronous database interface and migration tooling. Adds pool and driver behavior to reconcile with the existing transaction contract. | Pool, cancellation, backup integration, or linked SQLite behavior cannot satisfy the same durability and authority checks. |

**Author decision:** Use D-15A. D-15B remains an unselected alternative.
The control database needs explicit transaction, backup, and recovery handling more than a multi-database abstraction.
Both choices must preserve one coordinated write path. Neither creates additional concurrent SQLite writers or changes the approved storage model.
This selection approves the library families and execution contracts below, not exact versions or implementation.

#### Approved supporting libraries and boundaries

| Responsibility | Selected family | Required configuration and limit |
|---|---|---|
| Async coordination | Tokio | Bound queues, timers, concurrent work, shutdown, and process I/O. Do not use unbounded task creation as admission control. |
| HTTP routes and middleware | Axum and Tower | Separate worker and operator route tables. Enforce body, connection, timeout, origin, authentication, and response limits. |
| Outbound HTTP | Reqwest | Use explicit destination and proxy rules, TLS configuration, deadlines, and streaming limits. Disable redirects and automatic side-effect replay. |
| TLS | Rustls with a single explicitly configured AWS-LC provider | Require TLS 1.3 for internal worker and operator transport. Separate private service trust from upstream provider trust. |
| Certificate issuance | rcgen using the same supported crypto provider family | Generate the approved P-256 certificates with exact purposes, names, validity, and CA constraints. Never rely on example defaults as production policy. |
| macOS Keychain | security-framework behind a host-only Rust adapter | Demonstrate approved login-Keychain item access, service identity restrictions, lock behavior, and update handling. |
| SQLite | rusqlite with a pinned bundled SQLite build and backup support | Check linked source version, FTS5, WAL, FULL durability, backup, cancellation, and required security patches. |

Axum documents its Tokio and Hyper integration and use of Tower middleware.
[Axum documentation](https://docs.rs/axum/latest/axum/).
Rusqlite exposes SQLite connection and online backup interfaces. Its bundled feature supplies SQLite source rather than selecting the system library.
[Rusqlite interfaces](https://docs.rs/rusqlite/latest/rusqlite/), [bundled feature declaration](https://docs.rs/crate/rusqlite/latest/source/Cargo.toml.orig).
SQLx also links through `libsqlite3-sys`. Changing the wrapper does not remove the need to pin and inspect the native library.
[SQLx SQLite linking](https://docs.rs/sqlx/latest/sqlx/sqlite/).

Rustls supports TLS 1.3 and explicit cryptographic providers. Provider selection and trust configuration remain application responsibilities.
[Rustls configuration](https://docs.rs/rustls/latest/rustls/).
Rcgen supplies certificate issuance and P-256 key generation interfaces.
[Rcgen key interface](https://docs.rs/rcgen/latest/rcgen/struct.KeyPair.html).
The security-framework crate exposes macOS Security wrappers, not proof that the selected signing and Keychain policies work together.
[macOS Rust binding](https://docs.rs/security-framework/latest/security_framework/).

Use one explicit AWS-LC provider family across TLS and certificate issuance to avoid an accidental mixture of default providers.
The exact versions and feature combination require a checked compatibility manifest.
Native SQLite and cryptographic build dependencies remain third-party dependencies within the full Rust rewrite policy.
Do not claim an all-Rust dependency graph, hardware-backed keys, or FIPS validation from these library names.
If the provider or Keychain binding cannot meet the selected contracts, report a dependency blocker before changing the security design.

#### Approved execution and storage integration

A dedicated writer thread owns the control connection and executes bounded typed transaction requests.
It checks the current generation, authority, budget, and expected revisions when committing, not just when a request enters the queue.
It returns only after the required database and artifact publication conditions hold.
Provider calls, Git operations, parsing, certificate prompts, and inference never run inside its transaction.
Read connections and immutable retrieval generations use bounded query execution outside that writer transaction.
Do not execute blocking SQLite or native Keychain calls directly on async request workers.

Queue saturation produces a bounded retryable result or durable wait, rather than unbounded memory growth.
Cancelling an HTTP request does not imply that an accepted durable operation rolled back.
The caller recovers its result through the existing operation identity and receipt contract.
Certificate and authentication values remain outside generic request tracing and error formatting.
The same service process still hosts the modules. A writer thread is not a separate trusted service or isolation boundary.

Keep worker and macOS host build features distinct. The Linux feature image must not inherit macOS Keychain linkage or host credential access.
Dependency declarations must not let a repository enable host-specific features or replace trusted crates at runtime.
D-22A selects Askama templates and bundled browser modules within the approved browser interface.

#### Pinning and eventual acceptance

The documentation review establishes API candidates, not a compiled, compatible, or security-approved dependency set.
Do not copy a documentation site's `latest` version into the final implementation plan without a compatibility check.
Before implementation readiness, record exact direct and transitive versions, features, source checksums, minimum Rust version, licenses, and native build inputs.
Include the actually linked SQLite identity and compile options. A crate version alone cannot establish the required SQLite patches.
The final plan must produce a lockfile and dependency manifest through an explicitly authorized implementation phase.

Required eventual checks cover TLS trust separation, provider configuration, P-256 certificate renewal, Keychain restrictions, interrupted writer commits, and bounded request handling.
They also cover live backup restoration, FTS5 availability, cancellation, service restart, and rejection of stale authority at commit.
Library examples and successful compilation alone cannot satisfy the backend or authorization acceptance gates.

The root Cargo manifest, lockfile, toolchain profile, dependency manifest, platform features, and integration tests use the approved P-11 allocation.
The [unified target list](#unified-target-list) supplies their paths, rationale, dependency batches, and checks.
D-21A selects the PostgreSQL adapter design, and D-17A selects the MLX evaluation path.
Their exact dependency tuples still need protocol, authority, and model compatibility evidence.

### P-03: Private snapshot directories and integration planning

The author requested continued planning and advice on the next decisions.
The author selected private snapshot directories for v1.
That selection resolves source-view materialization strategy without selecting a Git library or every integration detail.
The author approved the serialized candidate protocol. D-28A and the closing contracts define its source and revision guards.
It preserves the approved Git backend, one container per feature, private task views, and durable checkpoint contracts.

#### Source view alternatives

| Option | Decision | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|---|
| D-03A: Private snapshot directories | Approved for v1 | Materialize the admitted source tree into one private directory per active task attempt inside its feature container. Preserve versions through the MCP. | Uses ordinary filesystem operations without task-specific Git administration. Requires copying and a manifest-based change collector. | Required tools depend on local Git metadata or measured copy costs exceed the resource budget. |
| D-03B: Linked Git worktrees inside the feature | Not selected for v1 | Keep a private repository inside the feature environment and use linked worktrees for task views. The MCP still owns durable versions. | Supplies local Git behavior and shared object storage. Retains worktree administration and cleanup inside the feature. | Git administration permits accidental cross-task changes, or the workflow cannot reliably reconcile local and service-owned versions. |
| D-03C: Filesystem overlays | Not selected for v1 | Give tasks private writable layers over an immutable source baseline inside the feature. | May reduce copied content. Adds mount, privilege, filesystem, and backend compatibility requirements. | The selected sandbox cannot supply the required mounts safely or recovery cannot reproduce layer contents. |

**Author selection:** D-03A, private snapshot directories.
This keeps task identity in the version MCP and requires no host task worktree.
The selection concerns how files appear inside the feature environment.
It does not add a container per task or make a filesystem directory an authoritative checkpoint.

Linked worktrees remain a technically different option inside the feature boundary.
Git documents that they share repository data while retaining separate files such as the index and HEAD.
They do not copy the full repository history for each task.
[Git worktree documentation](https://git-scm.com/docs/git-worktree).

#### Snapshot and checkpoint contract

The version service supplies the selected admitted source manifest and exact bytes through the [scoped read protocol](#scoped-source-and-artifact-reads-v1).
The worker bridge creates each task directory inside the feature environment and records its manifest identity.
The baseline includes permitted source required for normal build and test behavior.
Task write scope remains narrower than the source that a build may need to read.
Context packets still provide only task-relevant instructions and selected knowledge.

The source manifest identifies each path, object type, content identity, executable mode, and supported link representation.
The service checks submodules, large-file pointers, nested repositories, case collisions, and unsupported objects during admission.
Missing required support produces a blocker rather than an incomplete source view.
It must not follow a source link into host or service storage.

Snapshot copies must not create shared writable hard links between task directories or their baseline.
The bridge may use a checked copy optimization only when it preserves independent writes.
A task attempt owns its view until it releases writers and preserves required content.
Reusing a directory requires a checked reset to an explicit manifest after preservation.
Reusing a feature container does not authorize retaining unrecorded task edits in a new view.

A plain snapshot does not claim to supply a local Git checkout.
Admission must check commands that require Git metadata, history, version derivation, hooks, or repository discovery.
Such a requirement may justify the worktree alternative or a separately reviewed compatibility adapter.
The implementation must not forge Git command output or silently change a required repository workflow.

The bridge collects proposed source against the baseline manifest.
The service checks additions, edits, removals, modes, and path scope from actual submitted content.
A claimed diff or worker statement cannot replace those checks.
New source outside the approved write scope requires an authorized scope extension.
Generated and ignored files need explicit classification for preservation even when they are not part of the proposed source tree.

Checkpoint collection needs a consistent source identity.
The bridge coordinates writers during collection or detects a changing file and retries within its budget.
Passing evidence must bind to a reconstructed immutable candidate, not an actively changing task directory.
The same-feature security limitation remains: sibling agents do not gain adversarial filesystem isolation from separate directories.

The exporter must reproduce the admitted source manifest rather than assume that a default archive matches every Git tree.
Git documents archive attributes that can omit files or substitute content, and configurable archive commands that execute through a shell.
Any chosen export path must account for those behaviors under trusted configuration.
[Git archive attributes and configuration](https://git-scm.com/docs/git-archive#_attributes).

#### Scoped source and artifact reads v1

The coordinator creates a durable read session before sending source or artifact bytes.
A session pins exact immutable content, an assignment, a purpose, and current feature authority.
A content digest identifies bytes. It grants no access.

The two opening tools use the existing mutation envelope and operation identity:

| Tool | Exact payload | Required guards |
| --- | --- | --- |
| `source_read_open` | `assignment_ref, source_ref, purpose` | Current run generation, assignment revision, admitted source, and current grant. Purpose is `task_materialize` or `candidate_check`. |
| `artifact_read_open` | `assignment_ref, artifact_ref, purpose` | The artifact belongs to this run and is visible to the assignment. Purpose is `context_attachment`, `check_input`, or `owned_diagnostic`. |

The coordinator derives the read set. A caller cannot add a repository, path, object, or purpose.
Task materialization receives the complete admitted build baseline selected by the task plan.
A write reservation does not narrow required build reads or widen allowed writes.
Candidate checks receive their exact reconstructed immutable candidate.
Artifact reads exclude credentials, privileged database dumps, control-state archives, operator records, and unrelated diagnostics.

Opening returns `read_ref, assignment_ref, source_ref?`, an exact `root_object` descriptor, and `expires_at`.
A descriptor contains `object_id, kind, sha256, byte_length, chunk_bytes, chunk_count`.
The root object is a canonical source manifest or the one admitted artifact.
The source manifest contains ordered entries and descriptors for every required regular-file or link-target byte object.
Directories have no byte payload. Link entries retain the checked representation from the materializer profile.
Manifest entries cannot select objects outside the session's server-checked membership set.

The worker listener exposes this route:

| Method and path | Contract |
| --- | --- |
| `GET` `/worker/v1/reads/{read_id}/objects/{object_id}/chunks/{ordinal}` | Return one exact authenticated byte chunk from the current read session. |

Chunk size is 1,048,576 bytes, except the final chunk.
Zero-byte objects have zero chunks. Their descriptor still binds the empty-byte SHA-256.
A manifest larger than one chunk uses this same byte protocol.
Chunks contain `application/octet-stream`. The response includes exact Content-Length and `Spec-Relay-Chunk-Sha256`.
Offsets derive only from ordinal and chunk size. V1 accepts no Range header or caller byte offset.
Out-of-range ordinals fail INPUT_INVALID after object visibility checks.
Unknown and unauthorized session or object IDs return the same 404.

Every chunk request rechecks grant, run generation, assignment, session state, deadline, and object membership.
A session lasts at most 15 minutes and never beyond its assignment or grant.
A revoked grant, fenced assignment, cancelled job, or replaced generation fences the session immediately.
The response uses Cache-Control `no-store` and permits no redirect or alternate download host.

Before opening, reserve retained-object pins and the admitted transfer allowance.
Charge every transmitted byte, including a repeated chunk, against the existing allowance.
Transport retries retain the same read session and operation lineage. They do not replenish allowance.
A byte-limit failure stops the stream. It cannot publish partial content as a complete view.

The worker checks each chunk hash and the complete object's length and digest.
It stages bytes privately and publishes a materialized file only after complete checks.
It checks the complete root manifest before interpreting paths.
A resumed transfer retains verified chunks and exact session identity.
After session expiry, a new open requires current authority and allowance.
It may reuse checked local bytes only against the same immutable object identity.
An interrupted transfer cannot acknowledge a checkpoint or establish check evidence.

Use the existing worker-message schema for ReadOpen, ReadSession, and descriptor definitions.
Use the existing source-manifest schema for entry descriptors.
Persist ReadSession under the [persisted-kind registry](#persisted-kinds-and-reference-targets-v1). Bound session count and retained pins through the admitted transport budget.
No filesystem path, upstream credential, or signed public URL appears in a result.

**Acceptance:** Full and empty objects, multi-chunk manifests, interrupted resumption, changed grants, stale generations,
out-of-scope objects, bad hashes, exhausted byte allowance, and reconstructed-candidate checks.
Use the allocated source-view, worker-transport, worker-message, and grant-recovery fixtures.

#### Approved integration protocol

**Approved v1 policy:** Allow one active integration candidate per feature while task coding continues in parallel.
Use a durable integration reservation, not a long-lived SQLite transaction.
The candidate records immutable expected head, proposal, specification, and relevant environment identities.
The slot records ownership, generation, and bounded recovery behavior.

1. Preserve the submitted revision and check its task ownership and scope.
2. Acquire the feature integration slot and record its expected accepted head.
3. Prepare a candidate from the expected head and the proposal.
4. Return conflicts with the base, current head, proposal, and affected contracts when preparation cannot proceed.
5. Materialize the exact candidate in a verification view inside the feature.
6. Run current checks and independent review against that candidate and its declared environment.
7. Record an integration intent before changing the service-owned Git reference.
8. Advance the reference only if its current value still equals the expected head.
9. Commit the reconciled accepted state and receipt, then release the integration slot.

Git supports reference updates conditioned on the expected old object identity.
This can implement the reference check, but does not atomically commit the SQLite outcome as well.
D-28A selects the pinned Git executable adapter. Its actual build and process-policy tuple still need qualification.
[Git conditional reference updates](https://git-scm.com/docs/git-update-ref#_description).

| Observed recovery state | Required response |
|---|---|
| Git still names the recorded expected head | Establish current integration ownership before completing or cancelling the recorded intent. |
| Git names the exact recorded candidate | Check the operation and content identities, then reconcile the missing database receipt. |
| Git names another revision | Record divergence and require reconciliation. Do not overwrite it automatically. |
| Candidate content or required evidence is unavailable | Block landing and preserve the proposal and intent for inspection. |

An expired slot does not authorize a replacement writer until the service reconciles the previous writer and reference outcome.
Database and environment changes that affect verification invalidate the corresponding evidence.
The implementation must preserve the required environment identity through verification or rerun the affected checks.
The same expected-head rule applies when multiple features compete for staging delivery.

Service-owned Git operations must not execute repository-provided programs on the host.
The adapter needs trusted configuration and a closed operation catalog.
Source hooks, filters, helpers, custom merge programs, and build commands must not become implicit host execution paths.
Repository tests and required project commands remain inside feature environments.

#### P-03 proposed verification cases

- Two task views change the same baseline file without changing each other's contents.
- A submission includes an unauthorized added, removed, renamed, or executable path.
- Source changes while the bridge collects a checkpoint.
- An ignored file contains work that cleanup must preserve.
- A required tool expects Git metadata in a plain snapshot.
- Archive attributes would omit or transform a source file.
- A link, submodule, or large-file pointer lacks approved materialization support.
- The feature head advances after a candidate starts verification.
- A process stops after the Git update but before the SQLite receipt commits.
- A worker or controller returns with an obsolete integration generation.
- An environment change invalidates a previously passing check.
- A repository supplies executable Git configuration that must not run on the host.

The author approved private snapshot directories. Their implementation and compatibility checks remain pending.

#### Approved Git source adapter

D-03A selects private filesystem views and D-11A limits each feature to one active integration candidate.
The author approved D-28A as the concrete Git implementation adapter. This choice grants workers no general Git command endpoint.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-28A: Pinned Git executable behind a Rust adapter | Use typed Rust operations to invoke a pinned Git executable with predefined arguments, isolated configuration, and bounded subprocess access. | Reuses Git's own object and reference behavior. Adds process supervision, output parsing, executable packaging, and configuration controls. | Required operations cannot preserve source fidelity, conditional updates, transport restrictions, or access bounds on the qualified tuple. |
| D-28B: Rust helper using git2/libgit2 | Implement the same typed operations in a separate pinned Rust helper using git2 and its libgit2 dependency. | Supplies structured library results and avoids parsing most command output. Adds native library packaging and separate compatibility work for required Git behavior. | Required object, merge, transport, or reference semantics fail qualification, or the native integration exceeds v1 scope. |

**Author decision:** Use D-28A for source backing and delivery, with the Rust service retaining all policy and durable intents.
The strongest counterargument is subprocess control: Git configuration can select executable hooks, filters, helpers, and other programs.
A shell-free argument array alone is insufficient. Require the configuration, process, object, and transport rules below.
D-28B remains unselected. Exact executable inputs and process-policy evidence remain qualification requirements.
Git remains an external tool under the approved Rust rewrite boundary. This choice does not rewrite Git itself.

Git documents an expected-old-object condition for reference updates.
That condition applies to the Git reference, not a combined Git and SQLite transaction.
[Git conditional reference updates](https://git-scm.com/docs/git-update-ref).
The git2 alternative binds the separately maintained libgit2 C library rather than providing a pure Rust implementation.
[git2 library contract](https://docs.rs/git2/latest/git2/).

#### Approved command, configuration, and process boundary

The service owns a private bare repository and registered staging directories. Workers never receive its administrative directory, config, hooks, or object-store mount.
Import selected objects and refs through checked operations, not a copied worker repository directory or the prepared parent's `.git` configuration.
Use an explicit repository identity and path. Disable repository discovery from an arbitrary current directory.
The adapter receives typed object identifiers, bounded paths, registered refs, operation identifiers, and expected revisions.
It accepts no command text, arbitrary Git options, worker-selected executables, host paths, or unregistered remotes.

Use a pinned executable path and predefined argument arrays. Supply bulk object and path data through bounded length-aware or NUL-aware channels.
Check object types, identifier syntax, ref namespaces, and path bytes before dispatch.
Object format must match the admitted repository profile. Do not assume every repository uses a 40-character object identifier.
A content hash does not establish repository authority or permission to update a ref.

Start each operation with a clean environment and service-owned configuration.
Exclude inherited global and system configuration, unknown include paths, repository templates, replacement objects, and alternate object-store paths.
Disable hooks, external diff and merge drivers, text conversion, filters, editors, pagers, and automatic maintenance.
Only the approved transport profile can enable its pinned credential helper and required remote executables.
Do not execute a repository's hook or filter on the host merely because that repository expects it during ordinary development.
Git documents both configuration-source controls and a setting that disables hooks.
[Git configuration sources](https://git-scm.com/docs/git#Documentation/git.txt-GIT_CONFIG_GLOBAL), [Git hook controls](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corehooksPath).

Qualify a dedicated host Git process profile, separately from the MLX and parser profiles.
Local object operations need only their registered repository, bounded staging, and pinned runtime files. Deny network, Keychain, and unrelated host files.
Remote operations need a separate bounded HTTPS transport profile and an approved credential input channel.
Restrict required child executables and resources. A child process alone does not establish an operating system security boundary.
Unknown policy or runtime inputs block the affected operation rather than start an unconfined fallback.
Exact process policy, signing, executable dependencies, and allowed resources belong in the compatibility manifest.

Remote operations target only the registered repository, canonical HTTPS endpoint, and permitted branch or read refs.
Disable unregistered protocols, external remote helpers, unchecked redirects, automatic submodule recursion, and worker-controlled transport configuration.
The trusted credential bridge releases only the registered operation's scoped provider credential to the trusted-side transport process.
No remote password or token enters a worker, ordinary command argument, stored remote URL, source artifact, or diagnostic log.
PR creation remains a separate typed provider operation. Git push authority cannot imply PR merge or release permission.

#### Approved source fidelity, integration, and recovery checks

Read tree entries and blob bytes through Git object operations without checkout transformations or attribute-based archive omissions.
Preserve exact bytes, executable modes, object types, supported symlinks, and path identities in the source manifest.
Treat source `.gitattributes` as data unless a named supported built-in behavior explicitly requires it.
Do not enable a corresponding repository-supplied program.
Git distinguishes raw object output from filter and text-conversion modes.
[Git object reading](https://git-scm.com/docs/git-cat-file).

Reject administrative path collisions, escaping links, unsupported encodings, case collisions, unsupported submodules, and unresolved large-file materialization at admission.
A separate adapter can add support later. Never silently omit required content or fabricate Git behavior inside snapshot directories.
Normal builds that require local Git history still need their own approved compatibility path under D-03A.
Selecting a host Git adapter does not turn each task snapshot into a Git checkout.

Candidate preparation must preserve the recorded base, accepted head, proposal, and integration generation.
Use a qualified built-in merge operation against immutable objects. Do not run external merge tools or infer success from a candidate tree alone.
Git's merge-tree interface exposes explicit conflict and exit behavior that the adapter must interpret and retain.
[Git merge-tree contract](https://git-scm.com/docs/git-merge-tree).
Unresolved conflicts return the existing conflict packet to the orchestrator. They cannot advance the accepted ref.
Materialize and check the exact combined candidate inside the feature before the expected-head update.

Preserve the integration intent before changing the service-owned ref. Use the recorded old object identity in the conditional update.
After interruption, inspect the exact ref and intent as P-03 specifies before completing the SQLite receipt or dispatching another writer.
A timeout, cancelled process, or lost push response cannot establish that the local or remote ref stayed unchanged.
Remote publication must reconcile the observed target and receipt before retrying. It cannot force overwrite a changed branch.
Require the exact expected remote ref condition and the admitted history policy. A matching ref cannot authorize an otherwise forbidden non-fast-forward update.
Keep required Git objects pinned through unresolved intents, retained evidence, backups, and preservation receipts.
No automatic garbage collection can remove those objects merely because their task completed.

Qualification needs byte-level round trips, unusual paths, modes, symlinks, archive attributes, executable configuration canaries, and denied host access.
It also needs real merge conflicts, simultaneous expected-head updates, partial output, process loss, disk exhaustion, and interruption across Git and SQLite commits.
Transport cases include wrong repository, changed ref, credential leakage, redirects, denied protocols, and ambiguous publication outcomes.
These are future tests under D-24A.

| Future target | Action | Rationale |
|---|---|---|
| `git_adapter.rs`, `git_process.rs` | Create | Enforce typed source operations, configuration isolation, process bounds, and receipt reconciliation. |
| `schemas/git-profile-v1.schema.json` | Create | Bind executable, object format, operations, transport, process policies, and qualification evidence. |
| `tests/git_adapter.rs`, `tests/git_recovery.rs` | Create | Check fidelity, conflicts, configuration execution denial, conditional updates, and interrupted publication. |
| `docs/source-adapter.md` | Create | Explain supported source objects, snapshot limits, delivery authority, and failure recovery. |

Use P-11's approved package, process-policy, credential-bridge, and repository-fixture paths. Exact executable builds remain Q-00 inputs.
D-29A defines the [approved database schema adapter](#approved-database-schema-adapter). Source integration grants no permanent database authority.

### P-04: Short-lived feature tokens and bridge planning

The author selected short-lived feature tokens for v1 authentication between the feature environment and the trusted host service.
This selects opaque capabilities with server-side authority records over protected transport.
D-13A below defines the approved transport, provisioning sequence, and initial renewal parameters.
Implementation libraries, signing, and compatibility evidence remain open. D-14A below selects certificate key storage and operator login.
The host must enforce feature authority, revocation, and recovery without placing provider secrets inside the feature.
This proposal does not claim a separate authenticated security boundary for each agent within one feature container.

#### Identity alternatives and advice

| Option | Decision | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|---|
| D-04A: Opaque capabilities over protected transport | Approved for v1 | Issue a short-lived random token whose server-side record restricts a feature, generation, authority epoch, audience, operations, resources, and quotas. Check it on every request. | Direct revocation and one local authority fit the selected host service. Possession permits use until the service rejects or expires the token. | Secure bootstrap, transport protection, audience checks, or timely revocation cannot be demonstrated. |
| D-04B: Mutual TLS with scoped authorization | Not selected for v1 | Issue a client certificate and key for the feature generation. Authenticate the connection and apply a separate operation policy. | Adds proof of key possession and certificate-bound identity. Requires issuance, rotation, expiry, revocation, and compatible TLS termination. | The sandbox or proxy path cannot preserve client authentication, or certificate lifecycle exceeds the supported operating model. |

**Author selection:** D-04A with a server-side grant ledger and protected transport.
An opaque token keeps permissions in the trusted service and supports direct revocation.
The worker cannot edit token contents to expand its authority.
The service must still check the active policy and generation rather than accept a token merely because it recognizes its value.
The transport and token implementation must use established libraries rather than custom cryptography.

A bearer token conveys authority to whoever possesses it.
It is a credential and must remain outside logs, retrieval, URLs, source files, archives, and model context.
Provider credentials remain separate and never enter the feature.
[Bearer-token security properties](https://www.rfc-editor.org/rfc/rfc6750.html).

Mutual TLS can bind authentication or access tokens to a client certificate.
It does not by itself authorize an operation or protect a key from a compromised process that can read it.
[Mutual TLS and certificate-bound authorization](https://www.rfc-editor.org/rfc/rfc8705.html).

#### Proposed principal and grant records

| Record | Fields and invariant |
|---|---|
| Feature principal | Repository, run, admitted policy revision, sandbox instance, worker generation, and authority epoch. The host creates this mapping from its own provisioning records. |
| Service grant | Grant identity, opaque-token verifier, principal, audience, permitted operations and resources, quota reference, expiry, and revocation state. Store no raw token in ordinary control records. |
| Runner assignment | Task, attempt, native agent identifier, requested model, and provenance. This records attribution within the feature and cannot independently authenticate an agent role. |
| Operation receipt | Authenticated principal, grant identity, operation identity, checked request digest, policy revision, outcome, and relevant artifact references. Exclude authentication headers and token values. |

The grant's audience is the intended Spec Relay service endpoint and protocol.
A model gateway grant cannot authorize a database administrator operation or a host lifecycle command.
A request's run identifier must match the authenticated principal.
The server derives effective authority from its records rather than worker-supplied role labels.
Database and object queries apply those checks before returning any run-scoped result.

The token must use unpredictable random bytes and an approved verifier representation.
D-13A specifies initial expiry, randomness, renewal intervals, and token handling below.
Grant storage and lookup need bounded request costs and no credential-dependent logging.
The final plan must assign the Rust libraries and remaining bounded request parameters under P-02 and O-11.

#### Proposed bootstrap, renewal, and revocation

1. The host admits the run and creates the feature principal from trusted provisioning state.
2. It creates the sandbox and worker instance under the current generation.
3. It delivers a generation-bound bootstrap capability through a protected backend-controlled provisioning channel.
4. The bridge establishes the approved service connection and proves possession of that capability.
5. The host checks instance identity and issues the permitted short-lived service grant.
6. The bridge uses the grant only for declared operations through the approved endpoint.

The provisioning channel must not place capability values in command arguments, image layers, source snapshots, or general environment exports.
Bootstrap exchange is single-use and short-lived.
Its implementation must demonstrate confidentiality, instance binding, replay handling, and removal after exchange.
No agent receives a long-lived refresh token that can independently restore revoked authority.
If bootstrap or renewal loses its response, the host must reconcile the issued grant before supplying another.
Recovery may revoke the uncertain grant and repeat protected provisioning without resetting the feature's consumed quotas.

The host may renew grants while the run and generation remain active within policy.
Renewal cannot expand scope or reset a consumed budget without separate authority.
Worker replacement, cancellation, completion, and explicit revocation invalidate previous-generation grants.
Restoring state requires a fresh authority epoch before issuing new grants.

Revocation prevents new authorized actions.
An already dispatched external operation may still complete and requires its own reconciliation.
Unknown or unavailable authorization state must reject state-changing requests.
Authorized recovery can preserve uploaded content while refusing an obsolete worker's attempt to accept it.

#### Proposed transport and MCP boundary

Use a small MCP shim inside the feature container for the agent-facing tools.
The shim can communicate over local STDIO with Codex while the Rust bridge calls the trusted service through its authenticated channel.
D-13A selects the STDIO shim and protected HTTP bridge approach. The actual adapter and backend tuple still require qualification.
Neither component exposes host shell execution, arbitrary host paths, or unrestricted proxy operations.

The MCP authorization specification distinguishes HTTP transport authorization from STDIO credential handling.
If the final design exposes an HTTP MCP endpoint, its authorization must follow the applicable MCP profile.
An internal bridge token is not automatically a compliant public MCP authorization implementation.
[MCP transport authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization).

The protected bridge route must work through Docker's enforced network policy.
Opening a host endpoint must not permit access to the rest of the host network or bypass operation checks.
The feature needs server authentication, checked destination rules, and finite connection and request limits.
Mutual TLS, if selected, also needs a verified path through any TLS-terminating proxy.

Docker documents a policy-controlled route for access to host services.
The chosen route still needs a pinned-version compatibility probe for the proposed bridge.
[Docker host-service access](https://docs.docker.com/ai/sandboxes/workflows/development/).

#### Authority levels within the feature workflow

| Requester or operation | Allowed boundary |
|---|---|
| Coding task | Read permitted context, maintain an assigned view, submit checkpoints and proposals, and request configured checks. |
| Feature orchestrator | Request task assignments, scope changes within policy, reviews, integration preparation, and recovery status. |
| Schema proposal | Submit a proposed change and evidence. The trusted coordinator owns the reviewed application operation. |
| Host lifecycle or permission change | Requires host authority. A worker request cannot create a sandbox backend grant, expose host storage, or broaden the run policy. |
| Review attribution | Record supported native identity and evidence. A worker-supplied reviewer name cannot establish independent execution. |

These are workflow roles within one feature boundary, not separate security principals guaranteed by the shared container.
Code running in that feature may access another local agent's available grant.
The host therefore limits the feature's total authority independently of internal role instructions.
Stronger per-agent authority requires a separate isolation decision.

#### P-04 verification requirements

- Reject a feature token used with another run, repository, audience, generation, or authority epoch.
- Reject expired, revoked, malformed, and replayed bootstrap capabilities.
- Renew an active grant without broadening scope or resetting consumed quotas.
- Revoke a generation with queued requests and an external write already in flight.
- Restore a control-state backup without reactivating any old token.
- Prevent capability values from appearing in logs, source checkpoints, task context, or cleanup archives.
- Reject a role label that attempts to turn a worker request into host authority.
- Preserve content but refuse acceptance when ownership expires during an upload.
- Demonstrate server authentication and safe routing through the actual Docker Sandbox network path.
- Detect wrong MCP transport assumptions and required shim initialization failures.
- Reject unknown operations, excessive request bodies, and arbitrary URL or host path parameters.

D-13A selects the bridge transport, bootstrap mechanism, and initial grant parameters. P-05 defines the approved gateway operation catalog.
Exact implementation bindings and compatibility results remain open.

### P-04 extension: approved secure transport and bootstrap

The author approved D-13A for v1 and requested continued planning without implementation.
These contracts define transport and provisioning within the approved opaque feature-token model.
It does not replace operation-specific gateways, select mutual TLS, or create a public HTTP MCP service.
The host operating system, trusted Rust service, and sandbox backend remain part of the trusted computing base.
The design limits feature authority. It does not protect service secrets from an attacker who controls the host account or backend.

#### Transport and provisioning options

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-13A: HTTPS bridge with protected ticket delivery | Deliver a one-use bootstrap ticket and public trust bundle through backend-controlled STDIN. Exchange the ticket over authenticated HTTPS for short-lived feature grants. | Uses established TLS and HTTP libraries for requests, streaming, and cancellation. Requires certificate lifecycle and a checked proxy route. | The backend records credential input or the selected route cannot preserve service authentication and deny unrelated host access. |
| D-13B: Backend-mediated persistent stream | Carry authenticated, bounded operation frames through a backend-controlled bidirectional process channel, without a worker-facing host HTTP listener. | Avoids a network listener for the bridge. Adds multiplexing, backpressure, reconnection, and protocol-compatible adapter work. | The backend cannot maintain or recover bounded streams without lost receipts or unsafe host command handling. |

**Author decision:** Use D-13A, subject to the compatibility and leakage checks below.
D-13B remains an unselected alternative.
If D-13A fails, return a design blocker. Do not silently adopt D-13B, plain HTTP, or disabled certificate checks.

Docker documents host service access through `host.docker.internal` with an explicit destination-port policy.
That documents a candidate route, not proof of Spec Relay's TLS and authorization behavior.
[Docker host-service routing](https://docs.docker.com/ai/sandboxes/workflows/development/).
Docker also documents `sbx exec` with STDIN support and separate TTY control.
Those flags do not establish that the complete provisioning path avoids credential persistence.
[Docker backend execution interface](https://docs.docker.com/reference/cli/sbx/exec/).

#### Approved listener and TLS contract

Use a dedicated worker listener within the same modular Rust service.
Keep operator, installation, host lifecycle, and intent approval handlers outside that listener's route table.
The browser interface retains its separate authenticated operator boundary and the approved D-14A local-account pairing mechanism.
An approved worker route must not expose the UI, raw database administrator access, or another host service.

The service binds the worker listener to the narrow host interface supported by the checked backend route.
Do not broaden it to a LAN listener merely to solve a routing failure.
The provisioning manifest specifies the exact scheme, host, port, service audience, protocol version, and trust identity.
Worker requests cannot substitute a destination, proxy, trust anchor, or callback URL.
Reject redirects rather than forwarding an authorization header to another endpoint.

Use TLS 1.3 with normal certificate chain, service name, and validity checks through an established library.
The bridge trusts only the dedicated Spec Relay CA supplied through the protected provisioning channel for this service connection.
This scoped trust does not replace the sandbox's general system trust store.
CA and endpoint private keys remain on the trusted side, outside feature images, source views, artifacts, and ordinary backups.
The feature receives only public trust material and its limited capabilities.
D-14A defines key storage and initial validity periods. D-15A selects library families. Exact issuance, signing, and renewal artifacts still require admitted inputs and qualification.
Explicit host-controlled trust rotation can provision a new public bundle. Workers cannot authorize a replacement trust identity.

Disable TLS early data for authenticated operations, including bootstrap and renewal.
TLS 1.3 describes additional replay risks for early data. Application idempotency still applies after the handshake.
[TLS early-data replay considerations](https://www.rfc-editor.org/rfc/rfc8446.html#section-8).
Do not implement a new cryptographic handshake, encrypt tokens with an invented scheme, or use trust on first connection.

The actual Docker route must preserve the intended authenticated TLS endpoint.
Docker documents different proxy paths, including a TLS-terminating forward path and paths that pass encrypted traffic onward.
The selected configuration must demonstrate the intended behavior on the pinned backend build.
[Docker proxy and TLS paths](https://docs.docker.com/ai/sandboxes/troubleshooting/).
Do not accept a proxy-generated substitute certificate by silently adding a broad trust root to the bridge.
Any need to change the trusted termination boundary requires an explicit design decision.

The worker listener accepts only the versioned operation catalog and bounded request shapes.
Authorize each new operation and check current authority again before committing a state change.
An authenticated connection or stream is not permanent authority for later actions.
No worker endpoint forwards arbitrary URLs, accepts host command strings, or exposes a host filesystem path parameter.
Authentication errors contain no token values or raw verifier material.

#### Approved provisioning sequence

1. Admit the run with its exact repository, intent, policy, budgets, image, and environment manifest.
2. Record a provisioning intent with the backend instance identifier, feature generation, and authority epoch.
3. Create the mountless feature environment and establish the restrictive network policy before starting agents.
4. Start the image-owned bridge receiver through a predefined backend command and an authenticated local backend control connection.
5. Deliver the endpoint, public trust bundle, provision identifier, and bootstrap ticket through a non-TTY STDIN pipe.
6. Exchange the ticket over the checked TLS route after the bridge verifies the service identity.
7. Atomically consume the ticket and record the permitted grant, principal binding, and issuance receipt.
8. Return the limited grant through TLS, then acknowledge bridge readiness without echoing credential values.
9. Start the agent runtime only after the service records successful provisioning and the required boundary checks.

The host chooses the backend instance and bridge command from its admitted records and trusted image contract.
Repository content, model output, and worker-supplied instance identifiers cannot select the host command or principal.
The backend starts a predefined image-owned receiver. It does not pass provisioning input to a repository setup script.
Routing input to the inner feature container must remain inside that selected microVM and its private engine.
Exact command construction and control-channel authentication need a version-specific compatibility probe.
The worker receives no host Docker socket, backend credential, or general backend execution tool.

Bootstrap tickets contain unpredictable random data and identify a pending issuance record through a stored verifier.
The host record binds the ticket to the admitted instance, run, generation, epoch, audience, and policy.
The service derives this binding from trusted provisioning state, not a claim inside the request.
The design combines backend-controlled delivery with bearer authentication.
It does not establish hardware attestation or prove which process acts inside the feature.
Another process inside the same compromised feature can use a readable feature credential within its remaining authority.

No ticket or access token enters command arguments, shell expansion, general environment exports, image layers, or source snapshots.
The receiver must not echo STDIN, enable shell tracing, allocate a TTY, or write credentials to a workspace file.
Keep credentials in bridge memory and exclude them from logs, crash diagnostics, telemetry, checkpoints, retrieval, and cleanup archives.
The implementation must check backend and supervisor output handling, not merely redact the final application log.
In-memory handling does not establish secrecy against root inside the same feature or compromise of the trusted host.

#### Approved token parameters and verifier handling

| Parameter | Approved initial value | Required rule |
|---|---|---|
| Ticket and grant randomness | 32 bytes from the operating system's cryptographic generator | Encode with an established base64url implementation. Do not derive credentials from run identifiers or timestamps. |
| Bootstrap ticket lifetime | 60 seconds after delivery starts | Deliver only to a ready receiver. Expired or consumed tickets cannot issue another grant. |
| Access grant lifetime | 5 minutes | Bound authority to current principal, policy, generation, epoch, audience, operations, resources, and remaining budgets. |
| Renewal time | Start 2 minutes before expiry | Renew only while the admitted run remains active and within policy. Apply D-11A retry and wait limits. |
| Rotation overlap | At most 30 seconds, never beyond the old grant's expiry | Permit at most the old grant and one successor for this rotation. Revocation and generation changes override overlap. |
| Service authority epoch | Fresh 32-byte random identity at each trusted service start | Record the new epoch before serving requests. A restored database cannot reactivate grants from an earlier epoch. |
| Authorization state | Check the current ledger for every operation and mutation commit | Never use a stale permission cache to accept a revoked action. |

Store only SHA-256 verifiers of these high-entropy random values in ordinary control records, with bounded parsing and indexed lookup.
Use maintained cryptographic and comparison libraries. This verifier choice is not a password-storage scheme.
Grant identifiers and redacted issuance receipts support audit without recording raw tokens or their verifier bytes in logs.
Use the Authorization header for access grants and protected, non-logged credential handling for ticket exchange.
Do not use query strings, browser cookies, source files, or model messages as the worker credential transport.
Bearer credentials require protected transport and handling. Possession still conveys their remaining authority.
[Bearer-token handling](https://www.rfc-editor.org/rfc/rfc6750.html#section-5).

The bridge can request renewal with a currently valid grant. It receives no independent long-lived refresh credential.
Renewal can extend permitted operation time within the run deadline, but cannot widen permissions or reset consumed budgets.
When issuing a successor, the service records the old grant's retirement time within the overlap limit.
Expiry uses service time and elapsed-time accounting that includes host suspension.
A clock anomaly blocks issuance until the service reconciles its epoch and time state.
Expiry rejects new operations and prevents a stream from retaining authority indefinitely.
Durable jobs retain their operation identifiers. Reconnection with a new grant queries their state rather than repeating their side effects.
Revocation stops new authorized actions immediately at the service boundary.
Cancellation of an already dispatched provider or database operation remains a separate best-effort action with reconciliation.

#### Approved lost-response and restart behavior

| Failure | Required recovery | Prohibited shortcut |
|---|---|---|
| Connection fails during ticket delivery | Reconcile the pending issuance, revoke any uncertain ticket or grant, and provision a new ticket through the trusted backend. | Logging the credential to recover it later or reusing a consumed ticket. |
| Bootstrap reply is lost after commit | Read the non-secret issuance receipt through host authority and revoke the uncertain grant before reissuing. | Keeping a raw-token response in the general idempotency store or issuing a second grant from the same ticket. |
| Renewal reply is lost | Reconcile the rotation receipt. Revoke an unacknowledged successor before replacement, or use protected rebootstrap if no valid grant remains. | Resetting the feature budget or leaving an unbounded set of successors active. |
| Bridge restarts without a token | Let the trusted supervisor check the current run and instance, fence obsolete bridge authority, and repeat protected provisioning. | Reading a token from a source snapshot or accepting a worker's claimed identity without host records. |
| Trusted service restarts or restores state | Start a fresh service authority epoch, reject old grants, and reconcile active operations before reprovisioning bridges. | Replaying external writes or restoring old bearer authority from a backup. |
| TLS, route, or authority state is unavailable | Preserve durable work and wait or block under the admitted deadlines. | Disabling checks or switching to an unrestricted endpoint. |

Sensitive credential delivery is separate from ordinary operation result replay.
A durable issuance receipt records what the service issued, not the raw value needed to use that grant.
This permits recovery from a committed issuance with a lost response without storing reusable credentials in audit artifacts.
Restart or rebootstrap never resets task attempts, source revisions, accepted checkpoints, consumed quotas, or intent history.
The controller reconciles active task ownership and uncertain operations before resuming dispatch.

#### Approved MCP and other protocol boundaries

Use the in-container Rust shim as a local STDIO MCP server for Codex.
It routes finite semantic operations through the authenticated bridge rather than accepting raw host commands.
The internal worker HTTP protocol remains separate from the agent-facing MCP transport.
This avoids claiming that a custom bearer exchange implements the public HTTP MCP authorization profile.
MCP defines separate STDIO and Streamable HTTP transports.
[MCP transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).
Any later public HTTP MCP endpoint needs its own compliant authorization design.

Model-client compatibility adapters may present local worker endpoints, but upstream requests still require the feature's admitted operation authority.
The feature must not gain a direct provider route that bypasses model, resource, or spending restrictions.
Database sessions keep a distinct database audience and restricted role through the approved PostgreSQL broker.
The bridge grant cannot become an upstream database password or administrator capability.
D-21A selects the database lease gate, TLS mapping, pooler paths, and active-session fencing contract. Exact supported tuples and revocation behavior require qualification.

#### Planned compatibility and security evidence

| Check | Required result |
|---|---|
| Nested topology | Provision the bridge inside the feature container using only its selected microVM's backend connection. No host workspace mount or management socket appears. |
| Confidential delivery | Check process arguments, environments, backend diagnostics, logs, workspace snapshots, archives, and crash handling for ticket or grant leakage. |
| TLS authentication | Reject a wrong CA, hostname, expired certificate, downgrade, redirect, and proxy substitute identity. Demonstrate the intended endpoint through the real route. |
| Host routing | Exercise permitted and forbidden ports through host aliases, literal IPv4/IPv6, forward and transparent proxy paths, and direct connection attempts. |
| Bootstrap races | Permit one issuance from simultaneous ticket exchanges. Reject expiry, replay, wrong audience, and retired generations. |
| Renewal and revocation | Check bounded overlap, lost replies, exhausted budgets, old streams, revoked grants, and replacement without additional authority. |
| Durable recovery | Interrupt before and after issuance commit, restart each component, and restore a backup without duplicate external effects or revived grants. |
| Authority separation | Reject worker access to operator controls, intent approval, backend execution, another feature, and administrator database operations. |

Policy preview output alone cannot establish network denial. The checks must attempt actual connections on the pinned supported build.
An upstream report for `sbx` 0.38.0 describes inconsistent handling of host aliases between policy checks and actual requests.
It motivates the alias tests. It does not establish that the installed or eventually selected version has the same behavior.
[Upstream host-alias report](https://github.com/docker/sbx-releases/issues/546).

Run these probes only during a separately authorized implementation or compatibility phase.

#### Future target inventory additions

These are future implementation targets with exact locations in the [unified target list](#unified-target-list).

| Planned target | Action | Rationale |
|---|---|---|
| `schemas/worker-provisioning-v1.schema.json` | Create | Define admitted endpoints, public trust, instance binding, protocol identity, and non-secret provisioning receipts. |
| `worker_listener.rs`, within the gateway module | Create | Expose only bounded worker operations with current authorization and endpoint checks. |
| `bootstrap.rs`, within the identity module | Create | Consume one-use tickets, bind admitted principals, and reconcile uncertain issuance. |
| `grant_rotation.rs`, within the identity module | Create | Enforce expiry, bounded overlap, revocation, renewal, and fresh authority epochs. |
| `bridge_transport.rs`, within the worker module | Create | Authenticate the service, retain limited credentials in memory, and reconnect through durable operation identities. |
| `tests/worker_bootstrap.rs` | Create | Exercise delivery, concurrent exchange, lost replies, expiry, audience, generation, and credential leakage. |
| `tests/worker_transport.rs` | Create | Exercise TLS failures, route isolation, bounded requests, stream expiry, and operator route rejection. |
| `tests/grant_recovery.rs` | Create | Exercise renewal overlap, revocation, service restart, and restoration without budget reset or duplicate effects. |
| `docs/worker-identity.md` | Create | Explain trust boundaries, protected provisioning, renewal, revocation, recovery, and the absence of process attestation. |

The author selected key storage and operator login through D-14A below.
The approved sections below select library families and signing-identity policy. Exact build pins and provider-route compatibility remain qualification inputs.
D-21A selects the database adapter design, and D-17A selects the initial native MLX evaluation path. Exact dependency pins and compatibility evidence remain open.

### P-04 and P-10: approved certificate storage and operator login

The author approved D-14A for the initial macOS host and single local operator.
It does not select a remote login service, multi-user sharing, or a new desktop client.
The host account and trusted backend remain trusted. Feature workers retain their restricted boundary.
This selects certificate key storage and operator login without authorizing implementation, installation, or trust changes.

#### Storage and login profiles

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-14A: Keychain storage and local-account pairing | Store persistent CA keys in the user's macOS Keychain. Authorize a browser through an owner-authenticated local CLI and a short-lived, browser-bound pairing code. | Reuses local account authority without a cloud identity dependency or reusable application password. Requires Keychain, browser certificate trust, and local socket compatibility. | The service cannot enforce narrow Keychain access or the threat model requires proof of human presence beyond host account control. |
| D-14B: Private key files and local-account pairing | Store keys in a private owner-only directory and use the same local pairing flow. | Simpler native integration and easier portability. File permissions do not provide Keychain access controls or independent protection of copied keys. | The host storage and local process threat model cannot accept readable key files. |
| D-14C: Keychain storage and presence-gated login | Store CA keys in Keychain and require a separately enrolled, presence-gated signing credential for each operator login challenge. | Can distinguish login from ordinary host command execution when the platform enforces the credential policy. Adds enrollment, native authentication, recovery, and signed packaging work. | The selected platform cannot demonstrate challenge-bound authentication without a reusable host-readable bypass. |

**Author decision:** Use D-14A under the existing trusted-host threat model. D-14B and D-14C remain unselected alternatives.
Requiring human presence against unrestricted host agents would need an explicit amendment to select a stronger authentication profile.
Local account pairing alone cannot make that stronger claim.
Neither alternative is a silent fallback when the selected profile fails.

#### Approved persistent key contract

Use separate worker and operator CA identities. Never put the worker CA in the browser trust store.
Store each private CA key as a dedicated non-synchronizing Keychain item associated with the installation identity.
The control database stores only its item reference, public certificate, fingerprint, purpose, and lifecycle metadata.
No private certificate key enters artifacts, source snapshots, feature environments, ordinary backups, or model context.
This contract covers Spec Relay's own key handling. It does not claim to control separate operating-system backup behavior.

Use a Rust adapter to Apple's Security APIs rather than invoking a shell command that exports keys into arguments or files.
Constrain item access to the approved service identity and document the signing and upgrade requirements.
Do not grant access to all applications or silently broaden an item policy after an update.
The CLI does not need access to the CA private key merely to authorize browser pairing.
The service may hold an exportable signing key briefly in memory while issuing a certificate.
Keychain storage alone does not imply Secure Enclave protection or a non-exportable key.

Apple distinguishes file-based and data-protection Keychains, with different access-control and packaging requirements.
Their policies are not interchangeable. The Rust integration must select and test the intended implementation explicitly.
[Apple Keychain implementation guidance](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains).
For this local CLI-oriented v1, use dedicated items in the user's existing login Keychain with the file-based access model.
Do not create a separate password-managed vault or require an entitlement-based Keychain implementation without revisiting packaging.
Apple documents application access controls for these items.
[Apple Keychain access controls](https://developer.apple.com/documentation/security/access-control-lists).

Generate short-lived endpoint keys in service memory and retain them only for the active certificate lifecycle.
Load a CA signing key only when issuance or renewal needs it. Avoid retaining that key for ordinary requests.
Use the maintained certificate and cryptographic library families selected under D-15A. D-14A selects Keychain-backed persistent identity. Exact artifacts and signing behavior still require qualification.
Disable private-key export in diagnostics and installation receipts. Do not claim perfect memory erasure or protection against a compromised service.

Initial certificate settings are P-256 keys, 365-day CA validity, and 24-hour endpoint validity with renewal starting after 12 hours.
Start CA rotation planning 30 days before expiry.
These are initial policy values, not measured compatibility claims.
Endpoint renewal within the current trust identity is routine maintenance and does not require repeated operator confirmation.
Changing browser trust or replacing the CA identity requires an explicit managed operation and receipt.

An unavailable, locked, denied, or missing Keychain item blocks issuance. It never creates a plaintext fallback key file.
An existing valid endpoint certificate can continue serving within its lifetime and current authority policy.
If renewal cannot complete before expiry, preserve work and enter a certificate-related wait or blocker.
Screen lock, Keychain lock, and user logout are distinct lifecycle events. Do not assume they have identical behavior.

If the CA key is lost, recover through an explicit new identity and protected trust reprovisioning.
Do not restore an old bearer grant, reuse a guessed key reference, or treat a changed certificate as automatically trusted.
Removal or rollback affects only items and trust entries whose identities match the installation receipt.
It must preserve unrelated Keychain and trust settings.

#### Approved browser TLS and installation boundary

Serve the operator interface over HTTPS on a dedicated loopback-only origin.
Use an installation-specific hostname under `.localhost`, subject to browser and resolver compatibility checks.
The service binds to explicit loopback addresses rather than an address supplied by the browser or repository.
The worker listener uses its distinct endpoint, trust identity, audience, and route table.
Feature network policy must deny access to the operator origin through every host alias and proxy path.

Browser trust requires an explicit user-scoped installation step for the dedicated operator CA.
Show its fingerprint, purpose, scope, and planned removal before applying that future trust change.
Record the exact managed trust entry and any prior state in the activation receipt.
Do not silently install a system-wide root, change trust through a worker request, or advise bypassing a certificate warning.
Trusting a CA can affect browser trust beyond the intended application.
An issuance policy alone does not constrain a stolen CA key. The installation review must disclose that consequence.
Any claimed certificate name constraints require evidence from the supported browsers and trust implementation.

Test hostname resolution, trust, and certificate renewal on each supported browser profile before accepting that profile.
Do not silently edit the hosts file, choose a public resolver, or use HTTP when `.localhost` or local trust fails.
Return an actionable compatibility blocker and revisit the operator origin design.
This design approval changes no current trust settings and does not authorize installation during drafting.

#### Approved local pairing sequence

1. Open the trusted operator HTTPS origin. Before login, show only the login flow and non-sensitive service identity.
2. Create a pending browser challenge with a random pre-login cookie, a CSRF value, and a non-secret request identifier.
3. Use the local CLI to select that pending request and inspect its exact operator origin and installation identity.
4. Authenticate the CLI connection through a private Unix-domain socket owned by the service account.
5. Check socket ownership, peer credentials, installation identity, pending challenge, and service epoch before issuing a pairing code.
6. Show the one-use code only in the explicitly requested interactive terminal. Exclude it from Spec Relay logs and output capture.
7. Enter that code into the original browser challenge through a same-origin HTTPS POST with the required CSRF checks.
8. Atomically consume the code and issue a new operator session bound to the installation, operator principal, and authority epoch.

Use 32 random bytes and a 60-second lifetime for the pairing code, with at most 5 failed submissions per challenge.
The service stores its verifier and binds it to the specific pending browser challenge.
A browser that lacks the matching pre-login state cannot redeem that code for another session.
If the final pairing response is lost, require a fresh challenge and CLI authorization instead of replaying a consumed code.
Do not preserve raw session credentials in an ordinary operation receipt to recover that response.
The private socket lives in an owner-only directory with an owner-only socket and checks against path substitution.
Its exact macOS peer-credential API and signed binary handling need a compatibility check.
No pairing capability appears in a URL, clipboard automation, browser storage, task packet, or worker response.
Non-interactive pairing-code requests fail rather than returning a credential to an agent tool transcript.
The service cannot detect every external terminal recorder. D-14A relies on trusted handling by the controlling host account.
The pre-login cookie uses the same protected cookie attributes as the resulting session, with a distinct short lifetime and identifier.

An interactive terminal requirement is an output-handling rule, not proof of human presence.
A host process with the same unrestricted account authority might create a terminal and request pairing.
D-14A therefore authenticates local account control and excludes a hostile host account from its protection claim.
It does not label a CLI request, typed code, or model assertion as biometric or human authentication.
Stronger presence-gated login requires D-14C and a checked signing credential, not a worker-supplied approval flag.

#### Approved operator session contract

Use a new random opaque session cookie with a server-side verifier and operator authority record.
Set `Secure`, `HttpOnly`, `SameSite=Strict`, no `Domain`, and a host-prefixed cookie name with `Path=/`.
Do not persist the session credential in JavaScript storage, model messages, or URLs.
Use a 15-minute idle timeout and an 8-hour absolute lifetime, enforced by the service.
Automatic SSE traffic and background polling do not count as operator activity.
Browser restoration cannot override server expiry. Logout, explicit revocation, and a new service epoch invalidate the session.

Check the exact Host and Origin, an anti-CSRF value, the active session, and command-specific authority on every mutation.
Reject cross-origin requests and unsupported content types before processing an operator action.
An authenticated session does not approve an arbitrary amendment. Decisions still bind exact proposal digests and expected revisions.
Cookie attributes do not replace those checks.
[OWASP session guidance](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

Cookies do not provide port isolation. A separate listening port alone cannot isolate mutually distrusting services on the same hostname.
The distinct operator hostname, exact-origin checks, and worker route denial must address that boundary together.
[Cookie port-isolation limit](https://www.rfc-editor.org/rfc/rfc6265.html#section-8.5).
Treat source, logs, artifacts, and retrieved text as untrusted data. Serve bundled assets with a restrictive content policy and no executable repository markup.
An HttpOnly cookie limits direct script access but does not prevent injected code from issuing requests as the operator.
The final UI plan must include rendering and content-policy tests.

Operator logout or session expiry does not revoke an already admitted run's separate execution authority.
Within-policy execution, grant renewal, recovery, checks, and cleanup continue without an open authenticated browser.
A new intent or permission decision waits for a current operator session.
This preserves autonomous execution without treating browser presence as permanent approval.

#### Planned validation and future targets

| Area | Required acceptance evidence |
|---|---|
| Key access | The approved service can issue certificates. Unapproved access, locked items, changed signing identity, and missing keys cannot trigger a plaintext fallback. |
| Renewal and recovery | Endpoint renewal preserves service identity. Expiry, CA loss, restore, and interrupted rotation preserve work and invalidate obsolete authority. |
| Trust installation | Show and record the exact user-scoped change. Conditional removal leaves unrelated trust untouched and rejects an unexpected existing entry. |
| Pairing | Reject wrong peers, path substitution, cross-browser redemption, expired or reused codes, excessive attempts, and codes returned through non-interactive output. |
| Operator boundary | Feature grants, hostile pages, host aliases, and the worker listener cannot establish or use an operator session. |
| Session and UI | Check cookie policy, hostile content, exact origin, CSRF, idle and absolute expiry, logout, service restart, and current-revision approvals. |
| Autonomy | Closing or expiring the UI session leaves authorized feature work running. A request for additional authority remains blocked. |

Future targets extend the existing identity and UI plans.

| Planned target | Action | Rationale |
|---|---|---|
| `certificate_store.rs`, within the host identity module | Create | Enforce purpose-bound Keychain access, public references, issuance, renewal, and missing-key recovery. |
| `operator_pairing.rs`, within the host identity module | Create | Check local peers and pending browser challenges, issue one-use codes, and reject unsafe output modes. |
| `operator_session.rs`, within the application module | Create | Enforce session verifiers, cookie policy, expiry, revocation, origin, and CSRF requirements. |
| `schemas/operator-auth-v1.schema.json` | Create | Define non-secret challenge, session, trust, and authorization metadata without raw credentials. |
| `tests/certificate_lifecycle.rs` | Create | Cover denied Keychain access, renewal, trust changes, restore, rotation, and conditional managed removal. |
| `tests/operator_auth.rs` | Create | Cover local peer checks, pairing races, replay, session expiry, worker denial, CSRF, and unchanged autonomous runs. |
| `docs/local-security-setup.md` | Create | Explain managed certificate trust, local account authentication, pairing, lock behavior, recovery, and the presence limitation. |

P-11 allocates the CLI, packaging, signing, browser assets, platform tests, and validation commands. Installation needs the selected candidate's actual evidence.
D-15A selects the Rust library families. D-21A selects the broker adapter. D-17A selects the MLX evaluation path. Exact builds remain candidate inputs.

### P-05: Approved gateways and feature database access

The author requested advice on gateway operations and database access after selecting short-lived feature tokens.
The author approved the operation-specific gateway catalog and brokered feature database access model for v1.
This selects their authority boundaries and database topology, while exact provider bindings and broker implementation remain open.
SQLite continues to hold Spec Relay's control state.
The application database is a separate feature resource. PostgreSQL is the approved first database adapter.

#### Approved operator-selectable model authentication profiles

The worker-to-gateway feature grant and the gateway-to-provider credential are different authorities.
D-13A selects the former. It does not select the provider account, billing mode, or upstream authentication route.
The author selected D-26B as the first qualification target and requested optional D-26A support with operator choice.
Both routes remain subject to independent qualification. Selection does not establish subscription gateway compatibility.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-26A: API-backed gateway for v1 | Keep a purpose-scoped OpenAI API credential on the trusted host. Configure the container runner for the Spec Relay Responses-compatible gateway using only a short-lived feature grant. | Gives a documented separation between client and upstream credentials. Requires API account access, API usage billing, budgets, and complete runner/gateway qualification. | The admitted API account cannot access the approved models, or the runner cannot preserve required behavior without receiving the upstream credential. |
| D-26B: Qualify subscription-backed access first | Make a documented subscription or workspace credential route the next bounded qualification target, while keeping provider credentials outside the feature. | May preserve existing account entitlements when supported. Adds authentication, refresh, routing, account-policy, and entitlement uncertainty. | The only supported route requires an upstream token or auth cache inside the feature, or the account cannot authorize the intended automation. A different route then requires an operator decision. |

**Author decision:** Use D-26B first and support optional D-26A through operator-selectable provider profiles.
Keep the provider adapter separate from the runner and feature grant ledger. Never select API billing silently.
The API route remains a distinct billing and data-handling choice, not an automatic subscription fallback.
D-26B is an evaluation path, not a claim that subscription-backed credential brokering already works.
It cannot justify copying the operator's login cache into a worker or silently switching to API billing after failure.

OpenAI distinguishes ChatGPT subscription access from API-key usage and states that API-key use follows API billing rather than included plan credits.
Its headless auth-cache copying example gives credentials to the target machine, so that example does not satisfy this design's worker-secret boundary.
[OpenAI authentication and billing modes](https://learn.chatgpt.com/docs/auth).
The gateway documentation describes separate client and upstream identities and requires Responses streaming, continuation, tools, routing, and useful errors.
A working text response or model-list endpoint alone does not establish that compatibility.
[OpenAI gateway compatibility](https://learn.chatgpt.com/docs/enterprise/gateway-compatibility).

#### Approved operator choice and admission behavior

Register profiles separately for subscription-backed and API-backed access.
Each profile records its identity and revision, authentication mode, non-secret account or workspace reference, permitted model routes, and qualification state.
It also records billing mode, applicable data-handling scope, quota policy, and references to trusted-side credentials.
Worker grants never include the upstream credential itself.

The operator selects a configured profile during setup or run admission.
A configured installation default can preselect that choice, but the admission summary must show the actual account, mode, and usage limits.
An admitted run pins the exact profile revision and records its operator or preauthorized runbook authority.
An agent, repository file, login cache, environment variable, or failed request cannot select a different billing profile.
Changing the installation default affects future admissions, not existing runs.

Show configured but unqualified profiles as unavailable for execution, with the failed or missing qualification condition.
Subscription-first describes the qualification priority and intended initial choice. It does not authorize production use before that route passes.
D-26A remains optional and needs its own credential setup, model access, billing authority, and qualification before the operator can use it.
No operator must create an API account merely to configure or evaluate the subscription path.

If subscription refresh, entitlement, quota, or gateway compatibility fails, preserve work and wait or block under the existing retry policy.
Do not spend API funds, copy an upstream token into the worker, bypass the gateway, or change models to keep the run moving.
An API-enabled profile does not grant subscription access, and a subscription-enabled profile does not grant API spending.
The user can select another already qualified profile for a new admission.
V1 does not switch authentication modes during an active run.
A change requires preserved cancellation, reconciliation of uncertain operations, and explicit resubmission with the new profile and its remaining authorized work.
Do not repeat completed delivery, database effects, or already accepted work merely because the new run uses another account.

Credential renewal can preserve the admitted profile only within its existing account, model, quota, and policy boundaries.
Revocation or removal of that profile stops new affected model dispatch. It does not remove checkpoints or authorize a fallback.
Restart and restoration reload the pinned profile reference and check current authority before issuing replacement worker grants.
A missing or revoked profile cannot inherit authority from an unrelated installation default.
Review and evidence retain the actual routed model, provider mode, and account reference without credential values.

Qualification must test both profile selection and refusal to switch after failure.
Subscription qualification must establish a documented, permitted route with all provider credentials outside the entire feature sandbox.
A supported login flow by itself cannot establish that credential boundary.
If no compliant subscription route exists, retain D-26B as blocked and present the operator's explicit optional API choice.
Do not label the subscription adapter complete or rewrite the security requirement to make that path pass.

#### Provider qualification contract and API-specific mechanism

Keep the upstream credential in the trusted credential service. Use only a registered provider target and account reference, never a worker-supplied base URL.
Configure the worker runner through its image-owned user-level configuration and a version-qualified credential helper or bridge adapter.
That helper returns only the current model-audience feature grant to the runner, outside agent-facing MCP results.
It cannot read the host Keychain, forward arbitrary commands, or return an upstream token.
Command-backed provider authentication is a documented candidate. Its exact App Server, helper, renewal, and failure behavior still needs Q-01 evidence.
[OpenAI custom provider authentication](https://learn.chatgpt.com/docs/auth#alternative-model-providers).

The trusted gateway checks feature, generation, epoch, operation, model policy, quota, request size, and deadline before upstream dispatch.
Native task and agent records provide attribution. They do not establish adversarial isolation between processes in the same feature container.
Only admitted model routes and supported request fields can reach the provider. Direct provider routes remain denied by the backend policy.
Preserve required SSE event ordering, completion and failure events, tool-call identifiers, follow-up input, and cancellation behavior.
Enable an additional transport only after its actual continuation and recovery behavior passes qualification.
Do not treat a public MCP handshake or the runner's local login state as proof of model gateway compatibility.

Preserve Luna coding and Luna review without silent substitution.
Each selected account and route must demonstrate access to `gpt-6-luna`, plus `gpt-6.1-terra` when explicit coding escalation requires it.
A model catalog or account in this chat does not prove access for another API project.
OpenAI documents that API-key model availability follows the API organization and project.
[OpenAI model availability](https://learn.chatgpt.com/docs/models).
Missing access blocks the profile and requires a decision. It cannot weaken the approved model policy.

Record finite request, token, concurrency, retry, elapsed-time, and declared cost limits before admission.
Reserve bounded usage before dispatch and reconcile actual or uncertain usage afterward. A lost stream does not make a repeated request free.
If a currency ceiling is mandatory, unavailable pricing cannot turn it into unlimited permission.
Keep enforceable token and request limits and stop dispatch that cannot fit the admitted envelope.
Do not promise control over API project usage made outside this gateway.
Raw credentials, authorization headers, and credential-helper output stay outside request logs, diagnostic artifacts, backups, and RAG.

Q-01 must test the actual runner through this gateway, native child dispatch, approved model routes, streaming tools, renewal, revocation, and provider denial.
It must also test malformed requests, lost responses, retry accounting, credential leakage, and attempts to bypass the configured provider.
The approval selects both profile contracts with subscription-first qualification. It creates no credential, billing change, or model request.
The API-specific credential-helper mechanism above does not prove that the same mechanism works for subscription entitlements.

| Future target | Action | Rationale |
|---|---|---|
| `model_gateway.rs`, `worker_model_auth.rs` | Create | Separate upstream account credentials from short-lived worker authentication and preserve the qualified runner protocol. |
| `schemas/model-provider-profile-v1.schema.json` | Create | Bind account references, model routes, transports, token limits, cost policy, and supported client features. |
| `tests/model_gateway.rs`, `tests/worker_model_auth.rs` | Create | Check route policy, credential exclusion, renewal, streaming tools, usage reconciliation, and denied bypasses. |
| `docs/model-provider-setup.md` | Create | Explain credential setup, billing mode, model availability, qualification, and failed access without exposing secrets. |

The table lists future implementation targets. P-11 assigns their exact package and protocol-fixture paths for the supported routes.

#### Gateway operation alternatives

| Option | Decision | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|---|
| D-05A: Operation-specific adapters | Approved for v1 | Admit named operations with checked request shapes, resource identities, upstream destinations, and permission requirements. Retain provider credentials outside the feature. | Gives the service a finite authority catalog. Each supported provider and protocol needs compatibility work. | A required application or model operation cannot fit a checked adapter without breaking its protocol. |
| D-05B: General forwarding proxy | Not selected as the authorization model | Forward worker requests to approved upstream domains and inject credentials outside the feature. | Supports more existing clients with less translation. Domain permission alone does not restrict branches, models, database targets, or destructive operations. | The proxy cannot enforce the runbook's resource and operation limits. |

**Author selection:** D-05A, with protocol-compatible adapters where normal clients need them.
The network proxy remains an outer route control rather than the source of application authorization.
A broad domain allowlist must not bypass the adapter by exposing the same upstream directly.
Unsupported requests produce an actionable denied or unsupported result.
The worker cannot authorize a new service merely by asking for it.

The proposed catalog separates requests that a feature can make from operations the trusted coordinator can execute.
Names below describe semantic operations, not an approved public wire schema.

| Operation | Feature-facing request | Trusted-side authority and limits |
|---|---|---|
| Model execution | Submit the supported model request through the configured runtime adapter. | Permit approved provider routes and model policy. Enforce request, concurrency, and usage limits. Preserve streaming and tool behavior. |
| Repository read | Request admitted repository content, source revisions, and approved metadata. | Resolve registered repository identities. Reject arbitrary remotes and unrelated repositories. |
| Candidate publication | Request delivery of a verified candidate to its authorized feature branch. | Check candidate evidence, repository identity, target ref, and the delivery policy. Record an intent and upstream receipt. |
| Pull request operation | Request the configured create or update operation when the runbook includes it. | Restrict repository, branch, fields, and side effects. No implicit merge or release permission. |
| Package retrieval | Request dependencies declared by the environment or an authorized update. | Restrict sources and credential scope. Record artifact identity. Execute installation scripts only inside the feature environment. |
| Database session | Request a feature database connection with its approved read or test-data-write mode. | Map it to one database, one restricted role profile, current environment identity, and a database-specific grant. |
| Schema proposal | Submit the proposed schema artifact, expected baseline, and required review evidence. | Preserve the proposal. Submission supplies no permission to execute schema changes. |
| Schema application | Request coordinator evaluation of a reviewed proposal. | The trusted coordinator checks exact artifact, target, policy, environment lease, and review before its own scoped execution. |
| Artifact and knowledge access | Read permitted source context and submit findings or durable content. | Use registered run and object identities. Reject arbitrary filesystem access and cross-run data. |

The exact initial runbook determines which optional operations exist in v1.
There is no general-purpose `request_url`, `run_host_command`, `execute_admin_sql`, or unrestricted credential lookup operation.
Deployment, messaging, payments, staging merge, and main changes require separate explicit authority if a future runbook needs them.
The approved catalog defines future execution authority. It authorizes no action against external services during drafting.

Every state-changing adapter uses an operation identity, checked request digest, current grant, and durable intent.
It must classify success, failure, and uncertainty before it permits a retry.
An adapter must not log authorization headers, raw feature grants, provider credentials, or unrestricted request and response bodies.
Response fields also need a declared data policy. Hiding an API key does not make all returned data safe to expose.

#### Database access alternatives

| Option | Decision | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|---|
| D-06A: PostgreSQL-compatible broker | Approved for v1 | Keep a private database for each feature on a trusted PostgreSQL service outside all feature microVMs. Authenticate through a broker that maps a short-lived database grant to restricted upstream authority. | Preserves normal application and ORM connections while retaining server credentials and schema authority outside workers. Requires protocol and revocation compatibility checks. | A required driver operation, authentication flow, or active-session revocation cannot meet the contract. |
| D-06B: Structured database RPC | Not selected for normal application data access | Expose only named data operations and coordinator database commands through MCP or an internal service API. | Keeps a small operation surface. Existing applications and ORMs need an adapter or cannot use their ordinary database connection. | Required end-to-end application tests need direct PostgreSQL protocol behavior. |

**Author selection:** D-06A for application data access and narrow coordinator operations for schema administration.
The initial data topology is a trusted local PostgreSQL service with a separate database for each feature.
It does not require a separate PostgreSQL server process for every task or feature.
Cluster-level metadata isolation, if required, needs a stronger separately approved database topology.

The coordinator copies the private database from the approved prepared-parent baseline.
It is not the parent, staging, or production database itself.
The adapter records baseline identity, schema fingerprint, fixture or data state, ownership, and retention.
Copied grants and privileged functions need inspection before the database becomes available to workers.

A database inside an agent-controlled microVM cannot enforce a trusted schema boundary against that microVM's administrator.
The enforced application database and its owner credentials therefore stay outside the entire feature sandbox.
No database administrator socket, host Docker socket, or upstream credential file crosses into the worker.
The feature reaches only the broker endpoint permitted by the network policy.

The broker maps the authenticated principal to the registered feature database and role.
A client-provided database name, username, connection parameter, or role request cannot change that mapping.
The client receives a short-lived database-specific grant, not the upstream role password.
That grant is still a credential and inherits the handling and revocation rules in P-04.

#### Database permission profiles

| Profile | Permitted behavior | Excluded authority |
|---|---|---|
| Feature reader | Read allowed feature tables and required catalog metadata through the broker. | Object ownership, permanent schema creation, role changes, privileged functions, and access to other databases. |
| Feature test writer | Perform declared data changes needed by integration or application tests in the feature database. | Permanent schema changes, owner role membership, arbitrary database creation, and unrestricted administrative reset. |
| Schema coordinator | Apply an exact reviewed schema artifact to the registered feature target under an exclusive environment lease. | Unrelated databases, unreviewed package scripts, arbitrary host execution, and unnecessary superuser authority. |
| Provisioning coordinator | Create or restore declared feature databases and assign reviewed role profiles. | Worker delegation of its administrative credential or unrestricted provisioning command. |

Read access is the initial worker profile.
The runbook can preauthorize named tests or app phases that need data writes.
The coordinator grants that mode automatically only within the existing policy and current environment lease.
It cannot infer write permission from the worker's request alone.

PostgreSQL ownership supplies inherent rights to change or remove owned objects.
The worker's upstream role must therefore own no permanent database objects and inherit no owner role.
The adapter must also inspect effective grants and default `PUBLIC` privileges after restoring the baseline.
[PostgreSQL ownership and privileges](https://www.postgresql.org/docs/current/ddl-priv.html).

Superuser, role creation, database creation, replication, row-security bypass, server-file access, and server-program execution need exclusion from worker profiles.
Disabling a migration command in the agent's instructions does not enforce those exclusions.
[PostgreSQL role attributes](https://www.postgresql.org/docs/current/role-attributes.html).

Callable privileged functions can confer their owner's authority.
The role audit must include `SECURITY DEFINER` functions, their execution grants, and search paths.
Temporary object permissions and administrative reset operations also need explicit policy rather than inherited defaults.
[PostgreSQL privileged function guidance](https://www.postgresql.org/docs/current/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY).

The broker does not rely on a SQL keyword blacklist to prohibit schema changes.
The database enforces the restricted upstream role, while the broker enforces feature identity, target, lifetime, and resource limits.
Required database extensions, foreign connections, or unusual privileges must appear in admission rather than bypass these restrictions.

#### Database execution boundary alternatives

| Option | Mechanism | Trade-off and failure condition |
|---|---|---|
| R-09A: one bounded trusted database microVM | Run the shared PostgreSQL service in one dedicated auxiliary microVM. Bound its virtual CPUs, RAM, process count, and virtual disk. Retain one private database per feature. | One shared server remains simpler but can interrupt all feature databases. The selected backend must qualify every required bound. |
| R-09B: one bounded database microVM per feature | Give each feature database a separate server and resource envelope outside its worker. | Stronger database availability separation, with more VM, memory, storage, and recovery overhead. |
| R-09C: shared host server with monitoring only | Keep current server placement and stop offending sessions after detection. | Lower setup cost, but monitoring alone cannot enforce the required aggregate memory or disk boundary. It does not close this finding. |

**Author decision:** Use R-09A for v1. The author accepted this selection with C-09.
It preserves the existing shared PostgreSQL option and one worker container per feature.
The additional microVM hosts a trusted auxiliary database service, not another coding agent or task view.
R-09B remains an explicit alternative if cross-feature database availability requires stronger isolation.

#### Database resource envelope v1

The host service provisions the PostgreSQL service through a dedicated trusted database profile using the selected sandbox backend.
Its image, mounts, endpoints, resources, and lifecycle operations are separate from every feature-worker profile.
No feature token can create, inspect, resize, enter, or remove this database microVM.
No host Docker socket or database administration credential enters a feature worker.

The backend must enforce the admitted virtual-CPU, RAM, process, and virtual-disk ceilings for this resource.
The PostgreSQL data directory, WAL, temporary files, and logs reside inside that bounded storage envelope.
Do not place an unbounded host bind mount or tablespace outside it.
Require recorded host capacity reservation for its maximum growth plus backup/restore workspace and preservation headroom.
An unsupported bound blocks this profile. It cannot become a monitor-only fallback.

The exact backend version must demonstrate these controls during qualification.
The design does not claim that an untested Docker Sandboxes version already supplies the complete auxiliary profile.
If it cannot, return to this choice rather than selecting another VM backend in implementation.

| Scope | Enforcement and observation |
|---|---|
| Installation | Host admission reserves the database envelope separately from the 8 GiB knowledge budget, workers, host coordination, and preservation. |
| Database microVM | Backend-enforced CPU, RAM, process, and virtual-disk ceilings contain aggregate database execution. |
| Server | Registered PostgreSQL configuration bounds connections and maintenance concurrency. Keep prepared transactions disabled in v1. |
| Feature and role | Gate admission, broker pools, database target, phase lease, connection ceilings, and query/transaction deadlines limit active use. |
| Query | Default statement, lock, idle-transaction, and temporary-file settings reduce routine risk. Session-changeable settings are not hard isolation claims. |
| Watchdog | Attribute sessions through registered backend roles and generations. Observe database growth, active work, and pressure at a finite admitted interval. Fence the affected feature first. |
| Recovery | Stop or reconcile affected backend activity using the trusted registered controller. Uncertain dispatched work remains uncertain until proved otherwise. |

Do not equate work_mem with total query or server memory.
Do not assume role defaults prevent a session from changing a user-settable parameter.
PostgreSQL explains these limits in [resource consumption](https://www.postgresql.org/docs/current/runtime-config-resource.html) and [role attributes](https://www.postgresql.org/docs/current/role-attributes.html).

The operator supplies finite values for all resource-envelope fields before admission.
The profile records which limits are backend-enforced, server-enforced, admission-enforced, or monitored.
No numeric value becomes unlimited through zero, missing fields, or an example profile.
The watchdog cannot promise that every query stops before a monitoring sample.

The remaining shared availability risk is explicit: one feature can pressure or crash the shared database service within its bounded envelope.
Other database-dependent runs may wait or recover.
Host control state, acknowledged source, and required preservation capacity remain outside that envelope and retain their reserved resources.
Register the shared service through the [installation resource ownership contract](#installation-and-run-resource-ownership-v1).
Feature databases bind its exact resource identity and generation. Feature cleanup cannot remove that service.
The UI must not present per-feature database availability isolation under R-09A.

When the database envelope fills, stop new data-writing phases and preserve the current outcome.
Never grow the virtual disk automatically, remove required data, or borrow the control-store reserve.
A full disk or stopped controller does not prove a transaction rolled back.
Restore the database service only through checked logical recovery and new authority, without repeating uncertain writes.

Use existing database provisioning, backend, budget, and qualification targets for this contract.
The existing packaging Dockerfile may add a separately named trusted-database target and digest.
It must not turn the feature worker image into a database administration image.
Extend the existing database profile and installation manifests. This requires no new first-party service or unlisted tracked file.

**Acceptance:** Test expensive allowed queries, parallel sessions, attempted setting changes, temporary-file growth, persistent-data growth, OOM, disk full, and controller loss.
Observe actual backend ceilings rather than only configuration text.
Check that source/control acknowledgements and preservation retain their admitted capacity while database-dependent work fails or recovers.
Report shared database interruption honestly. If the required availability target forbids it, choose R-09B through an explicit amendment.

#### Normal application compatibility and broker selection

The broker must preserve the PostgreSQL behavior required by the actual application driver.
Its conformance cases include transactions, prepared statements, connection pools, type handling, startup parameters, cancellation, and supported bulk operations.
It must reject unsupported behavior explicitly rather than corrupt or partially reinterpret the protocol.
[PostgreSQL client protocol](https://www.postgresql.org/docs/current/protocol.html).

Evaluate an existing maintained broker before committing to a new PostgreSQL protocol implementation.
D-21A selects a PgBouncer-based adapter design. Its exact build and deployment readiness remain subject to compatibility gates.
Its configuration supports mapping a client database entry to a chosen backend user.
That mapping alone does not establish Spec Relay's generation checks, grant expiry, or revocation behavior.
[PgBouncer backend mapping](https://www.pgbouncer.org/config.html#user).

D-21A below defines the selected broker arrangement. Exact broker and protocol-library versions still require qualification.
The implementation plan must prove opaque grant authentication, target restriction, and active-session behavior for the chosen backend.
Pooled sessions must not retain another feature's identity, settings, transactions, or permissions.
If compatibility fails, the adapter blocks the affected workflow rather than sending an upstream password into the worker.

#### Approved broker evaluation order

The author approved D-16A as the evaluation order, not a demonstrated authentication adapter or deployment-ready broker.
The database topology, role restrictions, and token authority remain approved. The product integration remains unresolved.
No database, broker process, protocol implementation, or compatibility probe starts during drafting.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-16A: Evaluate PgBouncer session pooling first | Pin a maintained PgBouncer candidate and test a trusted-side grant adapter against the full contract below before committing to deployment. | Reuses an existing PostgreSQL endpoint and preserves session-oriented client behavior. Grant enforcement, target restrictions, and crash behavior still need a complete adapter. | No reviewed adapter can enforce the current ledger, bounded session authority, target isolation, and safe recovery without exposing upstream credentials. |
| D-16B: Plan a Rust wire broker around maintained protocol libraries | Use the selected Rust service with existing PostgreSQL codecs and authentication implementations, then specify exact supported messages and upstream handling. | Allows direct ledger integration and session ownership. Adds protocol, cancellation, compatibility, and maintenance work. | The required driver behavior cannot pass conformance or the implementation exceeds v1 scope. |

**Author decision:** Use D-16A as the first compatibility path. D-16B remains unselected.
D-21A below supplies the approved grant-adapter design. Final broker readiness still requires passing compatibility evidence.
Failure requires a design decision. It does not authorize a custom wire implementation or direct upstream access automatically.

PgBouncer documents session pooling as retaining a backend connection for the client's session.
Transaction pooling changes session behavior and restricts some PostgreSQL features.
Start with session mode to reduce application compatibility changes rather than optimize connection reuse prematurely.
[PgBouncer pooling behavior](https://www.pgbouncer.org/features.html).

Its authentication and forced backend-user configuration provide candidate integration points, not evidence of Spec Relay grant enforcement.
An authentication lookup or a configuration reload must not count as proof of timely active-session revocation.
[PgBouncer authentication and mapping](https://www.pgbouncer.org/config.html).
PgBouncer documents client and database connection termination controls. The adapter still needs accurate ownership, race handling, and reconciliation.
[PgBouncer administration controls](https://www.pgbouncer.org/usage.html).

A Rust alternative could reuse pgwire protocol types and handlers rather than invent packet encodings.
The upstream describes its client API as incomplete and evolving, so a library choice alone cannot establish a transparent broker.
[pgwire scope and API limits](https://docs.rs/pgwire/latest/pgwire/).
Do not implement SQL-text translation or a new authentication algorithm merely to complete a compatibility checkbox.

#### Required grant-adapter design before broker readiness

| Contract | Evidence needed before product commitment |
|---|---|
| Credential separation | Show the exact client authentication path and backend role mapping. A worker's limited broker credential must not authenticate directly as an upstream database role. |
| Live authority | Define where audience, run, generation, epoch, expiry, revocation, role, and remaining resource limits enter the decision. Document any cache and its invalidation. |
| Target confinement | Reject every other feature database, administrative database, wildcard target, and startup option that changes the admitted role or destination. |
| Session lifetime | Specify credential renewal, connection lifetime, active-session revocation, and the behavior of an already authenticated connection after its grant expires. |
| Driver credentials | Demonstrate how an actual application pool receives renewed limited credentials without leaked files, indefinite acceptance of expired credentials, or unsafe transaction replay. |
| Controller loss | Explain how a broker rejects new authority and bounds existing sessions if the service crashes or cannot consult current authorization state. |
| Connection reuse | Prevent inherited identity, settings, transactions, temporary objects, and privileges from crossing feature or role boundaries. |
| Secrets and administration | Keep backend credentials and administrative endpoints outside all workers, captured diagnostics, artifacts, and ordinary backups. |

An external authentication mirror, if required, must remain a derived projection of the SQLite authority ledger.
Its publication, version, expiry, and removal need explicit crash and reconciliation rules.
It cannot silently become a second authority source or continue accepting retired generations after restore.
Adding a PAM module, PostgreSQL authentication function, credential file, proxy process, or new trusted daemon requires an explicit design and file inventory.
Those components are not implicitly selected by the PgBouncer-first recommendation.

Grant issuance expiry, a connection idle timeout, and revocation of an established session are different controls.
The adapter must specify each without assuming that changing a password stops existing database work.
When authority ends, prevent further authorized work and reconcile any operation already in flight.
Closing a connection does not establish rollback of a transaction whose commit reply was lost.

#### Future compatibility probe plan

1. Pin the candidate build, configuration, authentication adapter design, and actual application driver profiles.
2. Provision only disposable feature databases under the already approved trusted-side topology.
3. Exercise transactions, prepared statements, startup parameters, cancellation, bulk transfer, pooling, schema coordination, and fixture resets.
4. Test expired credentials, role and database substitution, obsolete generations, denied grants, and administrative endpoint access.
5. Interrupt authentication, renewal, active queries, commits, service supervision, and broker restart at persistence boundaries.
6. Check that restart or restoration cannot revive expired authority or repeat an uncertain write.
7. Preserve a result matrix, configuration digests, supported operations, rejected operations, and unresolved failures.

These are future implementation-phase probes. They do not run under the current design-only authorization.
D-21A below resolves the adapter design. Each grant-adapter row above still needs passing evidence before broker readiness.
The final plan must distinguish approved architecture from completed compatibility evidence.

Future targets include a broker adapter contract, process or library integration, grant projection if selected, driver fixtures, and revocation tests.
D-21A selects the mechanism. P-11 assigns its exact files. Schema-coordinator authority and database ownership rules remain mandatory.

#### Approved database grant adapter

D-16A selected PgBouncer-first evaluation. The author then approved D-21A as the concrete authority adapter.
This decision selects the design, not a claim that its protocol and lifecycle checks already pass.
The trusted Rust service remains one modular service. PgBouncer remains an external dependency.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-21A: Lease gate with a worker connection facade | Use a Rust lease gate and private trusted-side PgBouncer instances. Give each feature an in-container PgBouncer facade with stable local application endpoints and managed limited credentials. | Keeps upstream secrets outside workers and credential rotation outside application connection settings. Adds broker processes, private configuration, and a bounded PostgreSQL connection preface adapter. | Required clients, cancellation, privilege separation, renewal, or crash behavior cannot satisfy the contract without broader authority. |
| D-21B: Lease gate with direct driver credentials | Use the same trusted gate and broker isolation, but deliver limited broker credentials directly through each admitted driver's private credential mechanism. | Removes the worker facade and its configuration lifecycle. Requires driver-specific credential refresh and safe delivery for each application profile. | A required ORM or pool cannot refresh credentials without secret-bearing URLs, unsafe files, broken transaction behavior, or application-specific changes outside scope. |

**Author decision:** Use D-21A, retaining stable local application connection settings. D-21B remains unselected.
The approval includes the initial lease intervals, relay limits, process layout, and qualification gates below.
This is an explicit new adapter decision within the PgBouncer evaluation. It does not select a custom full PostgreSQL server or SQL translator.
The private facade is not a security boundary against another process in the same feature container.

#### Approved data path and authority

```mermaid
flowchart LR
  subgraph feature[Feature container inside its microVM]
    App[Application or test]
    Facade[Local connection facade]
    Bridge[Worker bridge]
    App -->|Stable local connection| Facade
  end
  subgraph trusted[Trusted side]
    Gate[Rust TLS and lease gate]
    Ledger[SQLite authority ledger]
    Broker[Private PgBouncer for feature and role]
    DB[Private feature PostgreSQL database]
    Gate -->|Current lease and epoch| Ledger
    Gate -->|Private Unix socket| Broker
    Broker -->|Forced restricted backend role| DB
  end
  Bridge -->|Authenticated lease request| Gate
  Facade -->|TLS and limited broker authentication| Gate
```

Lease requests use the existing authenticated control API. Database streams use a separate PostgreSQL endpoint governed by that lease.
The Rust service creates a dedicated listener and trusted-side broker binding for each active feature role profile.
Use a separate trusted-side PgBouncer process for each active feature-role binding and one facade process per feature.
The facade has at most two local aliases: reader and test writer. Only currently admitted roles have an active remote route.
At three active features, this permits up to six trusted-side brokers and three worker facades, subject to their declared resource budgets.
Bind only the registered feature database and either its reader role or preauthorized test-writer role.
The schema owner and provisioning roles never enter this path.
One feature database remains shared by its permitted role profiles. D-21A creates no database per agent or new feature container.

The trusted-side broker exposes only a private owner-restricted Unix socket, with no worker-reachable TCP listener.
Its configuration contains no wildcard database mapping and no worker-provided upstream host, role, or connection string.
Its forced backend identity differs from the limited frontend identity.
The worker receives no password usable as an upstream PostgreSQL role.
PgBouncer documents forced backend users and separate client authentication. Its SCRAM verifier cannot generally substitute for a backend password.
[PgBouncer authentication and backend mapping](https://www.pgbouncer.org/config.html).

The Rust gate serves as the worker-side TLS endpoint with the approved in-memory private-key handling.
It performs bounded PostgreSQL TLS negotiation and checks the encrypted startup database, user, protocol, and allowed parameters before opening the private broker connection.
Reject console databases, reserved administrative usernames, role-changing options, wrong feature identities, and unknown destinations.
This check is mandatory because a private socket alone cannot distinguish a relayed worker request from a trusted local administrative connection.
PgBouncer documents special same-user Unix-socket administration behavior.
[PgBouncer console access](https://www.pgbouncer.org/usage.html#admin-console).

Evaluate the maintained `pgwire` message layer for bounded preface decoding. Exact versions and supported protocol forms remain subject to qualification.
PgBouncer handles client authentication, session state, queries, prepared statements, and result encoding after that checked preface.
The gate does not parse SQL to infer permissions or re-encode application query results.
PostgreSQL role privileges still enforce permanent DDL and administrative exclusions.
Additional preface behavior requires an explicit supported-protocol contract rather than permissive packet forwarding.

#### Approved credentials, leases, and application endpoints

Use three distinct records: the existing HTTP feature grant, a database phase lease, and a limited broker login credential.
The HTTP feature grant retains its approved five-minute lifetime and rotation policy.
The database lease has its own database audience, feature, generation, epoch, role, phase, resource limits, and finite phase deadline.
Use a 180-second active lease renewed every 60 seconds through a currently valid HTTP feature grant.
Renewal cannot extend the admitted phase deadline, change role, reset quotas, or survive cancellation or generation replacement.

The broker login credential alone is insufficient. Access also requires the gate's current active lease and admitted endpoint binding.
Keep that credential stable only within its finite admitted phase, so lease heartbeats do not force transaction or pool resets.
At a phase boundary, revocation, or generation change, close affected routes and retire the old frontend identity before issuing a new one.
This is a renewable authorization lease, not an independently usable long-lived refresh credential.
Record the credential's phase deadline and retire it even if no client disconnects voluntarily.

Generate 32 random bytes for each frontend password and a fresh generated frontend username.
Store its ordinary control verifier under the approved high-entropy credential contract.
Publish a separate SCRAM verifier only into the private broker authentication projection, using a maintained implementation.
Do not treat a SHA-256 capability verifier as a SCRAM verifier or invent a new password protocol.
The projection records its lease, policy, epoch, content identity, and publication intent. It is never an independent authority source.

The worker bridge receives the limited frontend credential through a protected runtime channel, outside agent-facing MCP results.
It configures the feature-local facade through registered private runtime files on an in-container ephemeral filesystem, outside source views and archives.
Applications receive a local endpoint with no upstream password or secret-bearing remote URL.
The facade holds only the limited frontend credential. A compromised feature might read it, but cannot expand its authority at the trusted gate.
The local endpoint provides no adversarial separation between agents in that feature.

Keep actual upstream role passwords in dedicated trusted-side Keychain items through the approved host adapter.
PgBouncer may receive necessary password material only in owner-restricted managed runtime configuration outside ordinary backups and artifact publication.
CA private keys and Rust endpoint private keys do not enter those files or the worker facade.
Exact secret delivery, redaction, and cleanup behavior for the pinned broker build require a probe before readiness.
Unexpected files in a reserved credential directory remain an inventory issue, not permission to archive secrets or remove arbitrary work.

#### Approved activation and revocation order

1. Record the admitted phase, target role, lease, frontend identity, limits, and broker-publication intent while its route remains closed.
2. Publish checked private broker configuration and its authentication projection without exposing a public direct broker listener.
3. Start or reconcile the scoped broker and check its exact database and effective restricted role.
4. Deliver the limited credential to the worker facade and require a readiness receipt without raw credential values.
5. Open the gate only after the current ledger, projection, worker generation, epoch, and phase all match.

Commit the activation receipt before opening the route. A lost activation reply requires receipt reconciliation, not another unchecked activation.
Projection files and a running broker cannot establish authority without that current ledger transition.

Every connection and forwarding permit checks the active lease, current epoch, and stream owner.
Use bounded 64 KiB relay buffers per direction, with separately declared TLS and broker buffer limits.
Connection, queue, packet, query, transaction, and cancellation timeouts must have finite values in the admitted driver profile.
Do not inherit unlimited library defaults.

For revocation, stop new admissions and forwarding permits before recording the completed revocation receipt.
Admission and revocation share serialized per-lease coordination. A stale permission projection cannot issue new permits after the enforced fence.
Close all affected streams, retire authentication projection entries, and stop or kill the scoped broker connections as required.
The receipt must distinguish requested revocation, enforced gate closure, broker cleanup, and uncertain already-dispatched work.
If database state persistence fails during this transition, keep the route closed until reconciliation establishes current authority.
If an admission or forwarding permit preceded the fence, record that bounded work as already dispatched rather than claiming atomic external rollback.

Because the gate is inside the Rust service, service loss closes its network paths rather than leaving an autonomous public broker listener.
An orphaned private broker may still have already-dispatched work. Recovery must inventory and reconcile it before opening replacement routes.
New service epochs reject all old leases and require fresh broker and facade provisioning without resetting task progress.
Trusted-side broker query and transaction limits remain required when the controller is unavailable.
Those timeouts and connection closure do not prove that a commit did not occur.
PostgreSQL documents that a statement can complete before the backend notices disconnection.
[PostgreSQL connection and cancellation behavior](https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-TERMINATION).

Schema application closes incompatible phase routes through the existing exclusive lease workflow.
Readers never gain writer or owner authority by reconnecting to a facade.
Credential changes at phase boundaries require checked pool retirement, not gradual reuse of connections with obsolete authority.
No proxy, pool, driver, or supervisor automatically replays an uncertain write.

#### Required protocol and driver qualification

This approved layout still needs evidence that two poolers and the connection gate preserve every required driver operation.
Use session pooling at both layers initially. Transaction pooling remains unselected.
Check actual application and ORM profiles, not only a successful `SELECT` through a command-line client.

Require TLS for remote authenticated sessions and support only explicitly admitted negotiation forms.
Cancellation uses another connection and must preserve target confinement and current authority.
PostgreSQL permits TLS negotiation before a cancel request. The exact facade and driver must demonstrate that behavior.
[PostgreSQL encrypted connection flow](https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-SSL).
If a required cancellation path cannot satisfy transport policy, block that profile rather than introduce an unreviewed plaintext exception.
Also check channel-binding requirements for the Rust TLS endpoint and private broker.
Do not advertise end-to-end binding that this layout does not provide.

| Qualification area | Required cases |
|---|---|
| Authentication | Separate frontend and upstream identities, wrong credentials, retired projections, wrong feature, console database, and reserved username attempts. |
| Authority | Lease expiry with open sessions, missed renewal, changed epoch, reader-to-writer substitution, quota exhaustion, and schema-phase exclusion. |
| Protocol | TLS startup bounds, malformed packets, supported parameters, transactions, prepared statements, cancellation, bulk transfer, notifications, and connection pools. |
| Recovery | Loss before projection publication, activation, facade receipt, renewal, revocation, and commit acknowledgement. No old authority or write replay after restart. |
| Secrets | Process arguments, runtime files, logs, source snapshots, archives, credentials in URLs, and direct upstream login attempts. |

The final admitted profile must state connection and process ceilings for each feature and role, including both poolers and their administrative connections.
Their resource cost is part of D-11A admission, not free auxiliary capacity.
The worker facade is another process inside the existing feature container, not another trusted host service or container.
If stock PgBouncer cannot satisfy D-21A, return to the author for a decision.
Do not add PAM, an authentication database, a broker fork, or a full wire server without approval.

Future targets are `database_lease_gate.rs`, `broker_projection.rs`, `worker_database_facade.rs`, and `schemas/database-lease-v1.schema.json`.
P-11 supplies their approved package paths, private configuration templates, process ownership rules, driver fixtures, and activation, expiry, and recovery tests.

#### Schema application and data-test coordination

Workers can edit schema source and prepare an offline proposal where the repository supports that workflow.
They cannot run a database push or apply permanent DDL through their application connection.
The schema coordinator checks the proposed artifact against its exact source and prior schema identities.
Independent review precedes any authorized schema application.

1. Preserve the proposed schema artifact and its expected environment baseline.
2. Check review, source identity, target database, and runbook authority.
3. Acquire the database schema lease and pause dependent checks, applications, background jobs, and data writers.
4. Record the application intent and observed prior schema fingerprint.
5. Apply only the reviewed change through the trusted restricted schema adapter.
6. Reconcile the actual schema and data effects before recording the new environment identity.
7. Refresh affected context, generated code, permissions, and task views.
8. Invalidate affected evidence before dependent checks resume.

The trusted Rust service must not execute a repository's package scripts on the host with owner credentials.
A repository-specific workflow such as `npm run db:push` needs a compatible reviewed execution adapter.
The new design must not infer command safety merely from an approved command name.
Offline schema generation, shadow database requirements, and non-transactional changes need explicit compatibility and recovery contracts.

A private database per feature still contains shared mutable state among that feature's tasks.
The proposed v1 policy serializes data-mutating test phases and pauses incompatible database-dependent readers.
Each test phase records its schema and fixture identities.
Parallel write tests need separately provisioned test databases or stronger fixture isolation through an approved extension.
Source snapshot isolation alone cannot establish data isolation.

A lost database response must not cause the broker to replay a query or transaction automatically.
The database may commit before the client observes success.
The coordinator must reconcile or rebuild a declared disposable fixture under policy and invalidate uncertain test evidence.
It cannot reset user data or the parent database as a generic recovery step.

Revocation blocks new sessions and queued work.
The broker must close or stop affected active sessions under the defined policy and report any uncertain in-flight result.
Session revocation, transaction completion, database deletion, and feature cleanup remain separate operations.
Database cleanup needs its own ownership, preservation, and retention checks.

#### Approved database schema adapter

D-06A keeps each feature database on the trusted side. D-21A gives workers restricted reader or admitted test-writer sessions.
The schema coordinator retains permanent DDL authority, independent review, exclusive leases, and interruption reconciliation.
The author approved D-29A as the artifact contract for this privileged coordinator.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-29A: Structured schema plans compiled by Rust | Accept a versioned list of typed schema operations. The trusted compiler renders exact SQL, binds review to that output, and applies supported changes in one transaction. | Avoids arbitrary privileged SQL and repository script execution. Adds a schema operation model and limits v1 database and framework compatibility. | The required schema change or ORM metadata cannot fit a qualified operation profile without accepting raw code, broader authority, or non-transactional behavior. |
| D-29B: Reviewed SQL migration artifacts | Accept exact ordered SQL artifacts through a maintained PostgreSQL parser, semantic policy, review, and restricted execution adapter. | Fits more existing migration workflows and PostgreSQL features. Adds SQL grammar, expression, server-code, privilege, and recovery policy work. | The adapter cannot establish the required target, permission, supported-statement, transaction, and recovery contract. A keyword blacklist cannot satisfy this gate. |

**Author decision:** Use D-29A with a deliberately bounded PostgreSQL schema profile.
The strongest counterargument is framework compatibility: a small schema language does not automatically replace an ORM's migration system.
Require explicit repository-profile support and exact migration-history reconciliation before admitting that workflow.
D-29B remains unselected. The approval authorizes neither arbitrary owner-level SQL nor a worker database push.

#### Approved structured plan and supported scope

A proposal identifies its run, source revision, intent revision, target database, expected schema fingerprint, and ordered typed operations.
It includes the operation profile and compiler identity, schema diff, data-loss classification, required permissions, and expected postconditions.
Represent identifiers as structured fields with checked namespaces and lengths. Defaults and expressions use typed values, not SQL fragments.
The trusted compiler quotes identifiers and renders only predefined statement shapes.
Workers may prepare proposals and offline previews, but cannot select executable templates or submit SQL strings for privileged execution.

| Initial operation group | Approved v1 support and limits |
|---|---|
| Tables and columns | Create or rename objects, add columns, and change supported nullability or literal defaults within registered application namespaces. Use a finite PostgreSQL type profile. |
| Constraints and indexes | Add supported primary, foreign, and unique constraints and ordinary column indexes. Check existing data, dependency order, and finite lock limits. |
| Removal | Remove explicitly named objects only when the runbook preauthorizes their data-loss class and preservation requirements pass. No implicit `CASCADE`. |
| Predefined permission recipes | Reapply the registered worker grants and ownership policy. A proposal cannot name another role, grant owner membership, or edit arbitrary privileges. |
| Framework history | Use only a named metadata adapter that reproduces the admitted framework's expected migration records and checked source artifacts. A generic success receipt is insufficient. |

Do not include arbitrary backfills, stored functions, procedures, triggers, extension installation, role administration, foreign connections, or server-file operations in this initial profile.
Exclude arbitrary expression indexes, executable defaults, custom type transformations, and transaction-control commands.
RLS changes and advanced PostgreSQL objects require a separate supported profile. Preserve and audit existing policies rather than silently dropping them.
A new object that cannot satisfy its admitted access policy blocks the plan.

Non-transactional operations remain unsupported in v1. PostgreSQL documents that `CREATE INDEX CONCURRENTLY` cannot run inside a transaction block.
A required online migration therefore needs an explicit adapter extension, not an automatic non-transactional fallback.
[PostgreSQL index transaction restrictions](https://www.postgresql.org/docs/current/sql-createindex.html#SQL-CREATEINDEX-CONCURRENTLY).
Data movement remains a separately scoped data operation with its own review and recovery policy. Schema authority cannot imply unrestricted data migration.

Offline schema generation and ORM client generation run inside the feature without owner credentials.
If a generator requires a shadow database, that database needs separate provisioning and restricted broker authority within the existing feature topology.
It cannot become an owner connection to the application database or a route to the prepared parent.
The worker receives no schema-owner access, including to a shadow database. Generators needing arbitrary shadow DDL remain unsupported until a trusted adapter exists.
An unsupported generator or migration-history format blocks repository admission before execution depends on it.
Do not claim Prisma, Drizzle, another ORM, or an existing `db:push` script works merely because ordinary application queries pass Q-02.

#### `pg-typed-v1` and `pg-catalog-v1`

`pg-typed-v1` permits only these new column types:

- `smallint`, `integer`, `bigint`, `boolean`, `text`, `bytea`, `uuid`, `jsonb`, `real`, `double precision`, and `date`.
- `varchar(n)` with n from 1 through 65,535.
- `numeric(p,s)` with p from 1 through 38 and s from zero through p.
- `timestamp(p) without time zone` or `timestamp(p) with time zone`, with p from zero through six.

This is a bounded creation profile. Existing audited baseline types retain fingerprint coverage.
Recovery also requires the registered data encoder or an explicitly approved rebuildable classification.
Arrays, domains, enum creation, generated columns, identity/serial creation, custom types, and executable defaults remain unsupported new DDL.
The first Drizzle pilot must choose a supported change, such as adding a nullable scalar column.
It cannot introduce an unsupported default or identity merely to satisfy the pilot.

Literal variants are `null`, `boolean`, `integer_decimal`, `decimal_string`, `finite_float`, `utf8`, `hex_bytes`, `uuid`, `date`, `timestamp`, and `json`.
Each carries its declared target type. Integers and decimals use checked canonical strings rather than rounded JSON numbers.
UUIDs use lowercase canonical hyphenated text. Byte values use even-length lowercase hexadecimal.
Dates and timestamps require exact ISO representations. Zoned timestamps normalize to UTC.
JSON uses the bounded canonical JSON codec. Reject duplicate keys, non-finite numbers, NUL, and invalid encoding.

Identifiers are explicit registered names with at most 63 UTF-8 bytes.
Reject embedded NUL and any name that would need server truncation.
Quote every schema, table, column, index, and constraint name independently. Double an embedded identifier quote.
The profile uses the documented default identifier bound, checked against its actual server build.
See [PostgreSQL lexical structure](https://www.postgresql.org/docs/current/sql-syntax-lexical.html).
The compiler emits all keywords and punctuation. No field can supply SQL syntax.
Use standard-conforming strings. Escape string-literal quotes through the renderer, never interpolation from agent text.
Use explicit typed constant casts where required. No arbitrary function call can appear in a default.

The initial constraint recipes are non-deferrable primary key, unique, and foreign key.
Foreign-key actions are NO ACTION or RESTRICT. Other actions require a profile amendment.
An ordinary index is a non-concurrent btree over one through eight explicit columns, in declared order, with default null placement.
Reject expression, predicate, INCLUDE, operator-class override, storage parameter, and caller SQL suffix fields.
Drop operations use RESTRICT and exact prior-definition identity. Data-loss authority remains mandatory.

The permission recipes are `private_table_v1`, `private_sequence_v1`, and `history_table_v1`.
Each resolves logical roles from the registered feature role map.
`private_table_v1` assigns the admitted schema owner, reader `SELECT`, and backend test-writer `SELECT/INSERT/UPDATE/DELETE` permissions.
The gate permits use of the test-writer role only during its admitted lease.
It revokes PUBLIC access and grants no ownership, CREATE, TRUNCATE, REFERENCES, TRIGGER, or grant option to workers.
`private_sequence_v1` assigns ownership to the registered schema owner.
It revokes every sequence privilege from PUBLIC and worker roles before applying the exact recipe.
The leased test-writer receives USAGE and SELECT, without grant option.
The reader receives no sequence privilege.
The recipe grants no UPDATE, ownership, owner membership, or schema CREATE authority.
USAGE permits sequence consumption. SELECT permits sequence inspection.
The test-writer cannot use setval through this recipe.
Required schema USAGE comes from the separately checked namespace recipe.
A need for sequence-state mutation requires another reviewed profile, not an implicit extension.

This recipe governs newly managed objects.
An audited baseline with different authority needs its exact admitted ownership/grant recipe.
It cannot silently inherit this recipe or broaden worker authority.
`history_table_v1` gives journal writes only to the trusted coordinator identity. Worker roles receive no write access.
Existing RLS policies and grants remain audited baseline authority. A recipe cannot silently disable or broaden them.

The generic renderer orders operations as the reviewed plan states and emits one deterministic statement per operation.
The Drizzle renderer is a distinct pinned `drizzle-kit-0.30.4` formatting profile.
Its exact SQL templates and statement-breakpoint formatting come from independently generated golden fixtures.
Generated SQL, compiler SQL, source migration hash, and applied SQL must match byte for byte for that profile.
A formatting or semantic mismatch blocks application. Do not rewrite framework history to pretend another SQL file ran.

##### Fingerprint inputs

`pg-catalog-v1` starts with all fourteen catalog groups in `parent_database.py::SCHEMA_QUERIES`:
schemas, relations, columns, constraints, indexes, views, triggers, rules, sequences, policies, functions, types, enums, and extensions.
Port their selected definition fields into the trusted Rust collector.
Retain relation ownership, RLS/forced-RLS flags, partition definitions, validity flags, and complete deparsed object definitions.

##### Authority fingerprint rows v1

The `privileges` group is a closed union of the following row variants.
Each row includes its `row_kind` discriminator. Unknown fields or variants fail collection.

| row_kind | Exact fields after row_kind |
| --- | --- |
| `object_grant` | `object_class, object_key, owner_role, grantor_role, grantee_role, privilege, grant_option` |
| `default_grant` | `owner_role, namespace_key, object_class, grantor_role, grantee_role, privilege, grant_option` |
| `effective_right` | `actor_role, object_class, object_key, privilege, allowed` |

`object_class` is `database, schema, relation, column, sequence, function,` or `type`.
Default grants use only PostgreSQL-supported default-ACL object classes from that set.
An unknown catalog class blocks this profile rather than disappearing.
`namespace_key` is a qualified namespace or null for a database-wide default.
`privilege` is the server-supported uppercase privilege name for that class.
The exact server profile freezes the complete allowed privilege-name set.
`grant_option` and `allowed` are booleans.

An `object_key` is a closed typed identity:

| Class | Object key |
| --- | --- |
| database | Logical registered feature-database ID |
| schema | Namespace name |
| relation or sequence | Namespace and object name |
| column | Namespace, relation name, and column name |
| function | Namespace, function name, ordered qualified input-type identities, and function/procedure kind |
| type | Namespace and type name |

Use exact name bytes. Do not case-fold, hash an OID, or concatenate ambiguous dotted strings.
Normalize service-managed databases and roles through the recorded logical role/database map.
A restored database name can differ while its logical identity remains equal.

Expand null ACLs to the server's actual class defaults.
An empty ACL remains empty. Never treat it as default authority.
Include PUBLIC grants and grant options explicitly.
Object ownership remains in the definition groups and `owner_role`.
The roles group captures implicit owner authority and membership separately.
Collect default ACLs that can affect any registered feature namespace.
Preserve global and schema-specific defaults as distinct rows.

Compute effective-right rows for every admitted reader, test-writer, and trusted logical feature role.
Enumerate every applicable privilege for every admitted object, including denied values.
Use server privilege checks under the pinned role semantics.
Column checks include applicable relation-level rights.
These rows describe immediately available authority, not hypothetical SET ROLE authority.
Do not infer them only from explicit ACL text.

The `roles` group is this closed union:

| row_kind | Exact fields after row_kind |
| --- | --- |
| `role` | `role_key, superuser, inherit, create_role, create_database, can_login, replication, bypass_rls, connection_limit, valid_until, settings` |
| `membership` | `member_role, granted_role, grantor_role, admin_option, inherit_option, set_option` |
| `feature_binding` | `logical_role, role_key` |

Role booleans retain exact meaning. Connection limit is a signed integer, including the server's finite/unlimited sentinel.
`valid_until` is null or canonical UTC. Sort settings as `name,value` pairs with exact values.
A role setting that contains a secret or external connection string blocks admission until removed or separately represented.
Never place authentication verifiers, passwords, or provider credentials in this group.

Start with registered feature roles and owners of every admitted object.
Add all roles reachable through membership in either direction from those roles.
Include roles that receive grants on admitted objects and repeat membership closure.
Preserve membership paths even when their effective rights currently match.
For server majors without per-membership inherit/set options, normalize their documented semantics through the qualified major-specific collector.
An unqualified server-major mapping blocks collection.

Trust alone cannot remove temporary snapshot or restore actors from an audit.
Before the equality fingerprint, retire operation-only actors and their grants.
Persistent logical recovery roles remain in the role map and equality inputs.
Any actor that retains a baseline grant, membership, or ownership remains in the closure.

Sort rows by canonical bytes. Sort set-valued settings and privilege lists the same way.
Keep exact false values, nulls, and PUBLIC. Do not omit a denial because it looks uninteresting.
The equality input includes all sixteen groups and the exact normalization-profile revision.

**Acceptance:** USAGE/SELECT versus UPDATE, setval denial, PUBLIC defaults, null versus empty ACL,
column grants, grant options, inherited rights, SET ROLE paths, role attributes/settings, changed defaults,
logical-role renaming, and equal authority after restoration.
Use the allocated database-role, schema, and recovery fixtures.

Collect the groups in one read-only repeatable-read transaction through the registered trusted connection.
Set a predefined admitted search_path, UTC timezone, and stable numeric/text formatting settings.
Qualify each exact PostgreSQL major and native artifact tuple. A different deparser version does not inherit equality evidence.

Replace OIDs and transient backend identities with qualified logical names.
Resolve service-managed roles through their stable feature-role IDs. Preserve PUBLIC explicitly.
Preserve SQL definition text exactly as returned under the pinned session settings.
Do not rewrite function bodies or reorder expressions to guess semantic equivalence.

Represent each group as an array of typed rows with named columns.
Sort rows by the UTF-8 bytes of their canonical row encoding. Sort set-valued privilege and role lists similarly.
Preserve logical column, enum, index-key, and argument order.
For each relation, sort non-dropped user columns by attnum and assign dense one-based column ordinals.
Retain exact column names and definitions.
Exclude raw attnum values from equality bytes.
For each enum, sort labels by enumsortorder and assign dense one-based label ordinals.
Retain exact label bytes.
Exclude raw enumsortorder values and enum OIDs from equality bytes.
Resolve all column-number references to the registered relation, exact column name, and dense logical ordinal.
This includes index keys, constraints, column privileges, dependency references, and data-check column descriptors.
Preserve expression and system-column variants explicitly.
An unsupported reference blocks collection rather than retaining an unexplained physical number.
Keep index-key and function-argument order, including their existing explicit non-column variants.
Do not sort those ordered lists as sets.
Distinguish NULL from an empty string or empty list.
Hash canonical JSON containing profile ID/revision, exact server profile, namespace scope, role-map revision, and all sixteen groups.
Use SHA-256. Include the canonical input artifact reference in the receipt.

Exclude table rows, sequence current values, statistics, physical file identifiers, backend PIDs, passwords, and temporary session objects.
Data and sequence values follow [pg-logical-custom-v1](#pg-logical-custom-v1) and the [logical data equality format](#logical-data-equality-format-v1).
Journal and framework-history table definitions remain included. Their rows have separate exact history checks.
An exclusion cannot conceal ownership, grants, policies, triggers, security-definer behavior, or extension version changes.

**Acceptance:** Catalog insertion order and OID renumbering leave equal logical state equal.
Changes to any selected definition, owner, privilege, RLS flag, policy, trigger, view, sequence definition, or extension produce a changed fingerprint.
Include negative cases for unknown objects, missing fields, different profiles, and changed worker-role authority.
Preserve existing regression coverage from `tests/test_parent_database.py`.
Test the following logical-restoration cases:

- Dropped middle column.
- Drop then add.
- Renamed column.
- Reordered visible columns.
- Enum value inserted between labels.
- Changed enum order.
- Privileges on a surviving column.
- Index references.
- Catalog and data equality after a real logical round trip.

#### Approved review and privileged execution contract

Compile the structured plan to an immutable SQL preview and execution manifest before independent Luna review.
Bind that review to the plan digest, SQL digest, compiler profile, source, target, prior schema, permissions, data effects, and postconditions.
The trusted executor recompiles or checks the exact reviewed output before dispatch. A changed compiler, plan, or baseline invalidates that review.
Destructive changes outside the admitted policy require operator authority. Routine supported changes inside that policy need no repeated operator confirmation.

Use a dedicated non-superuser schema role that owns only permitted application objects and namespaces.
It is not the database owner or provisioning role and has no server-file, role-administration, extension, or unrelated database authority.
Keep its credential in the trusted credential service and outside worker broker projections.
Apply through a direct registered coordinator connection, not the worker facade or a repository migration command.
The connection targets only that private feature database. Parent, staging, and production databases remain outside this authority.

Evaluate `tokio-postgres` with a qualified TLS adapter from the approved Rustls provider family.
Its documented client and transaction APIs provide a candidate integration, not evidence of the required certificate, role, or recovery behavior.
No example using `NoTls` authorizes a plaintext production path.
[tokio-postgres client documentation](https://docs.rs/tokio-postgres/latest/tokio_postgres/).

Baseline admission must inspect privileged functions, triggers, extensions, inherited grants, and effective role membership.
A narrow input language cannot neutralize unsafe preexisting database behavior by itself.
PostgreSQL documents that `SECURITY DEFINER` functions execute with their owner's privileges and need controlled name resolution and access.
[PostgreSQL privileged functions](https://www.postgresql.org/docs/current/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY).

#### Approved transaction journal and interruption recovery

1. Preserve the reviewed plan, SQL preview, required pre-change data, and exact source and environment identities.
2. Acquire the exclusive schema lease and close incompatible D-21A routes, jobs, and active database phases.
3. Reconcile existing sessions and record a durable SQLite application intent before changing the target database.
4. Start one explicit database transaction with finite lock and statement timeouts and the qualified durability settings.
5. Acquire the database-local schema lock and check the current schema and application journal under that lock.
6. Execute only the compiled statements in order and check ownership, grants, schema postconditions, and required framework metadata.
7. Insert the exact operation identity, plan digest, prior fingerprint, and resulting fingerprint into the coordinator-owned journal in that transaction.
8. Commit, then reconcile the database result before publishing the new SQLite receipt and environment revision.
9. Refresh generated clients and task context, invalidate affected evidence, and reopen eligible routes under current authority.

The coordinator owns the journal schema. Workers and schema plans cannot change its definition or submit arbitrary journal records.
The schema role receives only the journal access required by the trusted executor. Do not expose that connection through a worker tool.
Concurrent attempts serialize on the database-local lock as well as the service lease.
PostgreSQL provides transaction-scoped advisory locks. They coordinate cooperating callers and do not confer permission or replace role enforcement.
[PostgreSQL advisory lock functions](https://www.postgresql.org/docs/current/functions-admin.html#FUNCTIONS-ADVISORY-LOCKS).

Schema changes and their database journal entry share the same qualified transaction. SQLite and PostgreSQL still do not form one atomic transaction.
A lost commit response requires reconciliation, not another application attempt.
If the journal contains the exact operation and matching identities, check the resulting schema before reconciling the SQLite receipt.
If no journal entry exists, first establish that the prior backend cannot still commit and acquire the serialized recovery lock.
Only then can the adapter consider a retry with the unchanged prior schema, current authority, and original operation identity.
An absent row observed while the old backend remains active is not proof of rollback.
Conflicting journal content, unexpected schema, missing preservation, or unresolved effects keep the database phase blocked.
Do not use `IF NOT EXISTS`, a matching-looking table, or a successful reconnect as a substitute for the operation journal.

A failed supported transaction must not advance schema authority or environment identity.
No generic undo migration runs after uncertainty. Rebuilding a declared disposable database requires its separate authorized restoration workflow.
It must preserve unresolved records and cannot reset the parent database or discard required application data.

#### Approved schema qualification and future targets

Q-02 must exercise actual baseline roles, supported schema operations, preview binding, metadata adapters, concurrent proposals, and stale source or schema.
It must also test a revoked grant, data-loss denial, unsupported SQL fragments, hostile identifiers, privileged baseline functions, and worker attempts to reach the schema connection.
Interrupt before dispatch, during a statement, before commit, after commit but before reply, and before the SQLite receipt.
Test journal conflicts, delayed backends, lock timeouts, changed compiler identities, failed postconditions, and rebuild without replaying an uncertain write.
No required case can pass through a mock coordinator or only an application reader session.

| Future target | Action | Rationale |
|---|---|---|
| `schema_plan.rs`, `schema_compiler.rs` | Create | Check the typed operation profile and render exact SQL and postconditions without arbitrary fragments. |
| `schema_executor.rs`, `schema_reconciliation.rs` | Create | Enforce review, direct target authority, phase fencing, transaction journal, and interrupted application recovery. |
| `schemas/schema-plan-v1.schema.json`, `schemas/schema-receipt-v1.schema.json` | Create | Bind operations, compiler and review identities, permissions, fingerprints, outcomes, and uncertainty. |
| `tests/schema_execution.rs`, `tests/schema_recovery.rs` | Create | Check privilege boundaries, supported statements, journal outcomes, stale evidence, and interruption cases. |
| `docs/schema-adapter.md` | Create | Define supported migrations, framework metadata requirements, destructive-change policy, and recovery limits. |

Use P-11's approved targets for the declared roles, journal migrations, compiler operations, repository profiles, and SQL/metadata fixtures.
The complete implementation plan must expose unsupported repository workflows rather than hide them behind a generic adapter label.
D-29A approval creates no schema, SQL artifact, driver dependency, database connection, credential, migration, process, or implementation file.

#### Approved environment construction and dependency reuse

The prepared parent supplies source, environment declarations, and an explicitly exported database baseline.
It does not supply mounted host dependencies. The author approved D-23A as the dependency production and reuse mechanism.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-23A: Pinned toolchain image and private dependency installs | Reuse an approved toolchain image and authorized immutable package downloads. Install dependencies into private task-view directories inside the feature sandbox. | Keeps repository installation code inside the existing feature boundary and avoids shared writable dependencies. Repeats installation work and consumes per-view disk space. | Required native packages, installation time, storage, or package gateway behavior cannot satisfy the admitted profile and budgets. |
| D-23B: Prebuilt dependency images | Produce a reviewed dependency image for each exact toolchain, lockfile, configuration, and required source input set. Create private writable views from that image. | Can reduce repeated installation. Adds image production, qualification, distribution, provenance, and rebuild work when dependency inputs change. | Image preparation needs secret exposure, unbounded variants, unsafe builds, or startup costs beyond the approved limits. |

**Author decision:** Use D-23A. Start qualification with a pinned Linux Node/npm application profile and representative native dependencies.
Additional package managers require named adapters and their own compatibility evidence. The Rust harness build remains a separate release process.
The strongest counterargument concerns repeated install cost across task views. Measure it before promising fast startup or broad concurrency.
D-23B remains unselected. If installation costs fail the admitted limits, require an explicit revised design rather than silently switching mechanisms.
Neither option introduces a second feature container, a host workspace mount, or a general host build endpoint.

#### Approved image and provisioning contract

Use an operator-approved release image containing the Rust worker bridge, Codex runner, worker database facade, packaged skills, and pinned toolchain.
Select its platform-specific immutable digest through a release allowlist. A mutable tag or worker-provided digest cannot establish release authority.
Record the image recipe, package inventory, tool versions, bridge protocol, skill identities, target architecture, and sandbox compatibility profile.
Do not assume Apple Silicon host packages run inside Linux. Native modules must match the Linux architecture, libc, and runtime ABI.
Cross-architecture emulation requires separate qualification rather than a silent fallback.

Keep repository source, feature state, database contents, credentials, and operator home files outside reusable images.
Build release images through a separately controlled build process, not repository-supplied Dockerfiles executed by the host control service.
Repository install scripts run only inside their admitted feature sandbox, with feature-scoped authority and bounded resources.
They cannot install a host service, access the host Docker socket, or request unrestricted builder mounts.

Docker documents custom Linux workload images and separately versioned kit contracts.
The exact image, kit, entry point, user, working directory, and provisioning channel therefore belong in one qualified backend tuple.
[Docker sandbox base images](https://docs.docker.com/ai/sandboxes/customize/author/base-images/).
Docker also documents separate image caches per sandbox and a default shared host skills mount for supported agents.
Require an explicit no-host-skills configuration and check actual mounts. Packaged skills replace the shared host store.
Do not promise cross-feature disk deduplication from a common image digest.
[Docker sandbox storage](https://docs.docker.com/ai/sandboxes/architecture/).

1. Admit the exact source, image, environment profile, package targets, script policy, and finite resource limits.
2. Create or reconcile the mountless feature instance using its registered image and backend profile.
3. Bootstrap the bridge through D-13A and transfer only the selected source and non-secret environment declarations.
4. Retrieve permitted package objects through the gateway and install them inside the private task view.
5. Record installed identities and run the profile's readiness checks before dispatching dependent work.
6. Record the database baseline, schema, fixture, and D-21A phase endpoints separately from dependency installation.

The transfer adapter must qualify image availability and imports on the selected backend. The host Docker image store is not an assumed sandbox mount.
A live feature snapshot is not a reusable release image or a backup. Never publish one through an automatic template-save operation.
Docker warns that saving a sandbox template can include secrets in its container filesystem.
[Docker sandbox template limitations](https://docs.docker.com/ai/sandboxes/usage/).

#### Approved dependency identity and mutation rules

The environment record must bind the image digest, OS, architecture, libc, runtime ABI, package manager version, lockfiles, install flags, and script policy.
Include package manifests, workspace topology, package-manager configuration, patches, local dependency inputs, and relevant generation inputs.
Record package object digests, installation outcome, installed inventory, and generated outputs required by checks.
A hash proves identity, not package safety or deterministic installation. External inputs and permitted script behavior still need declared provenance.

Use clean lockfile-based installation for the npm reference profile. Fail when manifests and locks disagree instead of silently rewriting them.
Preserve the flags and project configuration that produced the lockfile.
The npm documentation specifies these behaviors and notes that `npm ci` removes an existing installation.
Run it only in the registered disposable installation location after preservation checks for unexpected files.
[npm clean installation](https://docs.npmjs.com/cli/v11/commands/npm-ci/).

Do not link a task's `node_modules` to the prepared macOS parent, another feature, or another task's writable installation.
Ordinary package-manager links within the same private workspace remain possible when the adapter checks their targets.
A qualified copy-on-write clone can reduce copy cost. Writable hardlinks or an unqualified clone cannot establish isolation.
Reuse a private installation across turns of the same attempt only while its input identities and mutation record remain current.

Dependency edits create a new environment revision. Mark affected evidence stale and prepare a fresh private installation before checks resume.
Generated clients and repository-local packages must match that task's source and schema identities.
The orchestrator serializes changes to feature-wide tools or database state. Task-private installation does not authorize changing a shared runtime.
If a required tool needs another layout, the profile must document and qualify it before admission.

Treat installation scripts as executable repository or dependency code.
Record permitted script classes and required network operations in the reviewed runbook. Run them without provider or upstream database credentials.
Disabling npm install scripts does not disable explicitly requested `npm run` commands.
A script policy is a workflow control, not an adversarial boundary between processes inside one feature.
The sandbox and gateway remain responsible for limiting that feature's effective authority.
[npm script controls](https://docs.npmjs.com/cli/v11/commands/npm-ci/#ignore-scripts).

#### Approved package cache, recovery, and qualification

The trusted package gateway may cache immutable download bytes that it downloaded from admitted package coordinates and destinations.
It must check expected integrity, size, redirects, repository access, and current grant policy before serving a hit.
Disable implicit registry audits, update probes, and undeclared downloads unless the admitted package profile explicitly permits those operations.
Package-manager credentials remain in the gateway. Package URLs, configuration, logs, and worker-facing responses contain no upstream token.
Do not use Docker secret mounts to give registry credentials to repository build steps. Such mounts still expose the secret to the build process.
[Docker build secret behavior](https://docs.docker.com/build/building/secrets/).

Partition private package records by repository and access policy. Content addressing alone cannot authorize cross-repository reads.
Do not extract packages or execute package code on the trusted host cache path.
Workers cannot publish their modified npm cache, generated installation tree, or compiled output as a trusted cross-feature cache entry.
Keep writable package-manager caches inside the feature. Transfer authorized immutable objects through the bridge or package protocol adapter.
The exact npm registry and tarball endpoint behavior needs driver-level qualification, including scoped packages and rejected URL substitution.

The approved cache age is seven days after last authorized use for unreferenced download objects.
A cache hit never replaces current authorization or package integrity checks.
Protect package objects referenced by retained reproducibility manifests under the approved preservation policy.
Finite cache capacity, feature disk quota, installation deadline, and minimum host free space must appear in the admission profile.
Missing limits block admission. Full storage requires backpressure or eviction of eligible cache data, never removal of acknowledged work.

Persist installation intent and its input digest before execution. Publish readiness only after complete receipt and output checks.
After interruption, reconcile the private directory and rebuild disposable dependencies when readiness cannot be established.
Do not repeat source generation, database mutation, or another uncertain side effect as an assumed harmless reinstall.
Unknown files require inventory and preservation classification before any registered dependency directory can be removed.
Container loss restores acknowledged source and approved environment identities, then rebuilds dependencies without resetting task or budget state.

Qualification must cover native modules, workspace packages, generated clients, lockfile changes, interrupted scripts, disk exhaustion, and malformed archives.
It must also test cross-task writes, private-package access, cache poisoning, secret leakage, denied destinations, and actual no-host-mount behavior.
Record cold and warm installation time, per-view disk use, and three-feature contention against finite runbook targets.
An unsupported package profile blocks its run. It cannot trigger host installation, direct credentials, or a different sandbox backend automatically.

| Future target | Action | Rationale |
|---|---|---|
| `environment_profile.rs`, `dependency_install.rs` | Create | Bind environment inputs, task-private installation, readiness, invalidation, and recovery. |
| `package_cache.rs`, `package_gateway.rs` | Create | Enforce immutable download admission, current access, integrity, quotas, and private-package boundaries. |
| `schemas/environment-profile-v1.schema.json`, `schemas/dependency-receipt-v1.schema.json` | Create | Define image, package, script, resource, provenance, and readiness contracts. |
| `packaging/worker/Dockerfile`, `packaging/worker/release-profile.json` | Create | Describe the controlled worker image and its pinned release identity. |
| `tests/dependency_install.rs`, `tests/package_gateway.rs` | Create | Exercise interrupted installs, identity changes, access, cache poisoning, and denial behavior. |
| `tests/fixtures/environment/manifest.json` | Create | Enumerate exact native-module, workspace, script, archive, and private-registry fixture files for P-11. |
| `docs/environment-profiles.md` | Create | Explain prepared-parent export, supported Linux profiles, package access, recovery, and storage limits. |

P-11 assigns package paths, backend descriptors, release targets, and fixtures. Exact candidate inputs and qualification remain implementation prerequisites.

#### P-05 verification requirements

- Attempt unregistered destinations, operations, repository refs, and response fields through each gateway.
- Bypass the semantic gateway through a direct provider or database route.
- Use an expired or revoked grant on new, pooled, queued, and active connections.
- Change the requested database, role, connection options, or audience without changing the authenticated feature identity.
- Read or change another feature's data through direct access, pooled state, or a privileged function.
- Attempt schema creation, object ownership, role assumption, migration, database creation, and server-side file or program access.
- Run actual application and ORM tests through the broker with read and preauthorized data-write profiles.
- Interrupt schema application before execution, during execution, and after effects but before the receipt.
- Run concurrent test phases with incompatible fixture requirements.
- Restore a baseline containing excessive inherited grants and require an admission failure.
- Return an upstream error or response that contains authentication material and prevent disclosure.
- Preserve the prepared parent and its database during feature database cleanup.

The author approved the gateway model, operation catalog, trusted-side feature database topology, and broker approach.
The chosen broker implementation still requires separate compatibility evidence before implementation readiness.

### P-06: Approved MLX and exact hybrid retrieval

The selected embedding model remains `google/embeddinggemma-2` in text-only mode.
The author approved native MLX with unquantized BF16 and 768 output dimensions.
The author also approved exact hybrid retrieval, RRF ranking, and immutable derived SQLite index generations.
D-08A defines chunking, D-09A defines supervised native integration, and D-17A names the engine evaluation path. Exact artifacts and measured results remain pending.
They do not change the selected Rust service, SQLite control state, or local artifact store.

#### Retrieval alternatives

| Option | Decision | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|---|
| D-07A: Local exact hybrid retrieval | Approved for v1 | Combine SQLite FTS5 BM25, exact identifiers, and exact dense-vector scoring in the Rust knowledge module. Fuse ranked results through RRF. | Avoids a separate vector service and supplies deterministic comparison results. Dense query cost grows with the filtered corpus. | Corpus size, memory, or query latency exceeds declared limits after measurement. |
| D-07B: Embedded approximate index | Not selected for v1 | Retain lexical retrieval and add an approximate nearest-neighbor index inside the trusted deployment. | Can reduce search work for larger corpora. Adds index tuning, recall evaluation, persistence, and library compatibility contracts. | Approximate recall misses required context or index recovery does not satisfy the generation contract. |
| D-07C: Separate vector database | Not selected for v1 | Operate a local vector service alongside the existing trusted application and inference runtime. | Adds its own query and index capabilities. Also adds lifecycle, credentials, resource management, and backup or rebuild contracts. | The extra service exceeds v1 operating scope or cannot enforce source-version and access partitions. |

**Author selection:** D-07A against an explicitly bounded corpus.
The author approved full 768-dimensional vectors and unquantized BF16 weights for the native MLX reference.
Use normalized vectors and a recorded similarity metric.
Reduced dimensions, quantization, and approximate indexing need separate evidence rather than a silent change to that reference.

The reference is a starting configuration, not a claim that the laptop already meets performance targets.
The implementation plan must set maximum corpus, batch, query, and memory limits before implementation readiness.
A query that exceeds its budget must request narrower scope or return an explicit resource result.
It must not silently omit dense retrieval or search only an arbitrary subset of the allowed corpus.

#### Approved index generation layout

Keep approved provenance, accepted findings, active index references, and build intents in the control database.
Build derived retrieval data separately so bulk indexing does not hold control-state write transactions open.
The approved v1 generation is an immutable SQLite search database published through the artifact store.
It contains lexical index data, chunk metadata, and vector records compatible with one encoding profile.
This requires no shared writable search database inside a feature environment.

Each index manifest records repository and access partition, source snapshots, feature overlay, chunker revision, model profile, and record counts.
The builder checks integrity and retrieval fixtures before publishing the immutable artifact.
One short control-state transaction selects an accepted generation.
An incomplete build cannot replace the previous accepted generation.
Queries pin their generation until they finish.

An embedding cache reuses checked vectors only when content identity and the complete encoding profile match.
Deduplication does not merge access permissions or remove provenance.
Source removals, changed visibility, and invalidated findings must disappear from a newly accepted generation.
Authorization revocation must take effect immediately even when an older generation remains retained for restoration.
The query service checks current access rather than treating an old index reference as an access grant.

Staging data and feature overlays retain distinct provenance and acceptance status.
A feature query uses its pinned baseline and approved overlay revisions.
It does not read another feature's unaccepted findings or silently adopt a newer staging index.
Promotion or rollback records an explicit compatible generation change.

#### Chunking alternatives and approved initial profile

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-08A: Source structure with bounded text fallback | Use pinned code grammars for syntax boundaries and headings or requirement boundaries for documents. Split oversized units with the selected tokenizer. | Preserves source context without model calls for chunking. Requires parser and coverage rules. | A required language cannot produce useful chunks, or parsing and tokenization exceed declared resource limits. |
| D-08B: Token windows everywhere | Split text into overlapping token windows regardless of syntax or headings. | Simple and language-independent. Can split declarations, constraints, tables, and acceptance criteria across unrelated results. | Evaluation shows missing context or unstable retrieval for important source units. |
| D-08C: Model-selected boundaries | Ask a model to divide or summarize source into semantic units. | Can infer relationships beyond syntax. Adds inference, variability, and new summary provenance requirements. | Cost, reproducibility, fidelity, or prompt-injection behavior violates the ingestion contract. |

**Author decision:** Use D-08A for v1.
Use Tree-sitter with a pinned initial grammar allowlist.
The tool builds syntax trees and supplies a Rust binding. It does not establish semantic correctness or resolve every cross-file dependency.
[Tree-sitter parser and bindings](https://tree-sitter.github.io/tree-sitter/).

The initial repository profiles cover Rust, Python, JavaScript, TypeScript, and TSX grammars.
Other source languages must either use the declared fallback or fail a required structural-coverage check.
The implementation must not download or execute a new grammar because a repository file requests it.

The author approved these initial evaluation settings. They are not measured optimal values:

| Setting | Approved initial value | Rule |
|---|---|---|
| Target serialized chunk size | 800 model tokens | Prefer whole source units below the hard limit. Do not pad short units to reach the target. |
| Hard serialized input limit | 1,600 model tokens | Include title, task prefix, and special tokens. Split a larger unit before embedding. |
| Fallback window overlap | Up to 128 model tokens | Use only when splitting a larger unit. Do not add overlap between independent complete units. |

Code chunks retain enclosing symbols, signatures, and relevant documentation references.
Document chunks retain heading ancestry, requirement identity, acceptance criteria, and applicable constraints.
Table fragments preserve the header needed to interpret their rows.
Repeated context counts toward the serialized input budget.
Multiple source spans must remain explicit rather than appear as one continuous original quotation.

Chunk identity includes extraction method, relevant source spans, and content identity.
Source revision and location remain citation metadata.
Embedding cache identity hashes the exact formatted model input and the complete model profile.
Identical function bodies with different encoded titles do not share an embedding merely because their raw code matches.

Each chunk also retains its applicable acceptance state and complete profile identity.
These fields join the existing source, path, symbol or heading, span, method, and content identities in the chunk manifest.

Parser errors, unsupported encodings, binaries, minified content, and oversized files need explicit coverage outcomes.
Fallback output records its method and limitations.
The original source remains available through authorized source views even when retrieval cannot index it.
Indexing must not report complete structural coverage when it used a fallback.

The chunk manifest carries the identities defined above.
Use the selected model tokenizer when enforcing the serialized limits in the approved initial-profile table.
Do not silently truncate input.

Native parser execution needs bounded inputs, time, memory, and output.
The final integration must define containment for parser failures and untrusted source.
Clearing environment variables alone does not enforce filesystem or credential isolation for a helper process.
D-20A below selects fresh confined helpers and their limits. Actual containment and parser coverage still require qualification.

#### Approved parser containment and lifecycle

The author approved D-20A, retaining the Tree-sitter grammar allowlist and bounded text fallback.
The following contracts define native parser execution and request state.
It does not introduce a new embedding model, language server, or semantic code graph.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-20A: Fresh confined helper per parse batch | Start a pinned Rust helper for each bounded batch under a dedicated Seatbelt profile. Supply source bytes through STDIN and accept only checked structured output. | Keeps native parser failures outside the coordinator and avoids state reuse across batches. Adds process startup and containment qualification. | Required parser behavior cannot satisfy resource, coverage, or access gates on the supported host. |
| D-20B: Confined parser pools | Maintain bounded helper pools partitioned by source access scope, with explicit reset, retirement, and state identities between jobs. | Can reuse grammar initialization and incremental state. Adds retained-memory, cross-job state, invalidation, and recovery contracts. | State cannot reset reliably, memory exceeds admission, or one scope can observe another scope's retained data. |

**Author decision:** Use D-20A. D-20B remains unselected.
The author approved the helper policy and initial limits, without authorizing implementation or probes.
Measure startup overhead before proposing a pool. Do not introduce persistent helpers automatically to satisfy a performance target.
Each fresh helper processes a bounded input batch without changing source. It creates no per-task worktree or additional feature container.

Tree-sitter supplies syntax trees and language bindings. Those capabilities do not establish process containment or semantic dependency correctness.
[Tree-sitter project](https://tree-sitter.github.io/tree-sitter/).
Use only pinned, shipped grammar implementations. A source file cannot select a library path or request a grammar download.
Native grammar dependencies retain their upstream languages and licenses under the Rust rewrite policy.

#### Approved helper boundary and request contract

The trusted knowledge module reads an already authorized source revision and records the parse operation outside the helper.
It sends exact bytes, content identity, declared language, profile identity, and bounded extraction options over a private pipe.
Host file paths, shell commands, credentials, and arbitrary plugin identifiers are not accepted helper request fields.
The helper treats repository content as data. It never runs imports, macros, build scripts, or repository configuration.

Reuse the approved D-18A containment adapter framework with a separate parser policy and qualification receipt.
Do not copy the engine's permissions. The parser requires no Metal access, model directory, network listener, or endpoint credential.
Allow only the pinned helper and grammar runtime resources needed for execution.
Deny host workspaces, authority stores, archives, Keychain, provider credentials, backend sockets, outbound network, and unrelated local interprocess communication (IPC).
Permit no unconfined child process or repository-selected executable.
Close unrelated inherited descriptors and start with a controlled environment and working directory.
An engine containment pass cannot count as qualification of the parser binary or its different profile.

The response contains operation and input identities, parser and grammar versions, extraction method, coverage status, source-unit spans, and bounded diagnostics.
Only the parent assigns repository authority, source locations, acceptance state, and canonical publication identities.
The parent checks every byte range against the input, including UTF-8 boundaries, enclosing ranges, and required extraction metadata.
It checks content and profile identities before accepting the response.
It must reject invented source references, invalid offsets, excessive output, duplicate response identities, and incomplete records.

Do not request an unrestricted full syntax-tree dump when source-unit boundaries suffice.
The helper cannot write accepted knowledge, reserve source scope, update SQLite, approve a finding, or activate an index generation.
The coordinator applies the existing current-authority and expected-revision checks before publishing derived records.
If the source or generation changes during parsing, preserve the result as stale work rather than publishing it as current.

#### Approved initial limits and failure handling

| Setting | Approved initial limit | Rule |
|---|---|---|
| Active parse batches | 2 globally | Apply fair admission without bypassing the existing knowledge working budget. |
| Files per batch | At most 8 | Never mix different feature access scopes in one helper batch. |
| Source size | At most 2 MiB per file and 8 MiB per batch | Oversized source receives an explicit coverage outcome. Do not silently parse only its first bytes. |
| Helper wall time | At most 10 seconds per batch, including startup | Stop a stalled helper and preserve the operation outcome. |
| Working footprint | 512 MiB per active helper as a qualification budget | Record actual enforcement and watchdog limits. Do not claim a hard bound without OS evidence. |
| Response size | At most 4 MiB per batch | Enforce the bound while reading, before accepting or logging the full response. |
| Source units | At most 20,000 per batch | Return an explicit limit result when structured extraction exceeds the ceiling. |

The table defines initial qualification limits, not measured parser capacity.
The selected 8 GiB knowledge budget includes active parsing and associated queues. These limits are not an additional unrestricted allocation.
Queued jobs retain source references outside the helper rather than accumulating unbounded copies of input bytes in memory.

A crash, timeout, policy violation, or malformed reply cannot produce complete structural coverage or a passing index receipt.
The parent stops the failed attempt and applies bounded recovery under D-11A.
When the admitted language policy allows fallback, use a fresh helper in bounded text mode and record the fallback outcome.
Do not repeatedly submit the same crashing input to the same native parser without a recognized change in recovery strategy.
A required structural-coverage check still fails when only text fallback succeeds.
The original authorized source remains available even when indexing cannot process it.

The fallback must retain the selected tokenizer, serialized input limits, titles, and explicit source spans.
No failure permits a grammar download, arbitrary host read, unconstrained in-process parse, or unmarked truncation.
Capture bounded error metadata without treating parser output as instructions or exposing raw private source in general logs.
Helper reuse, a new language, or expanded resource allowances require a recorded profile decision and relevant qualification.

#### Future parser checks and file targets

| Check | Required result |
|---|---|
| Scope and provenance | Wrong source identity, cross-scope batches, invented paths, stale generations, and malformed spans cannot publish accepted chunks. |
| Native failure | Crashes, runaway parsing, excessive units, and output overflow leave the coordinator available and preserve an explicit coverage result. |
| Containment | Synthetic filesystem, network, local IPC, inherited-handle, and child-process denial checks pass for the actual helper and policy tuple. |
| Recovery | Allowed text fallback uses a fresh bounded process. Structural requirements remain unmet when the structural parser fails. |
| Extraction | Supported language fixtures preserve signatures, enclosing units, Unicode spans, headings, table context, and required constraints. |
| Resources | Concurrent batches, queue pressure, cancellation, and process loss respect the admitted budget and report actual memory-control limits. |

| Planned target | Action | Rationale |
|---|---|---|
| `parser_supervisor.rs`, within the knowledge module | Create | Dispatch bounded parse batches, enforce access partitions, manage fresh helpers, and check responses before publication. |
| `parser_worker.rs`, within the parser helper package | Create | Execute pinned grammars and bounded text fallback without service credentials or authority. |
| `schemas/parser-job-v1.schema.json` | Create | Define source identities, declared languages, extraction bounds, coverage outcomes, and response spans. |
| `tests/parser_boundary.rs` | Create | Cover bad ranges, native failures, policy denials, wrong scopes, size limits, cancellation, and fresh-process fallback. |
| `tests/fixtures/parser/manifest.json` | Create | Bind supported-language, Unicode, malformed, oversized, and adversarial source fixtures to expected extraction outcomes. |
| `docs/parser-isolation.md` | Create | Explain the selected lifecycle, containment policy, grammar provenance, limits, fallback, and incomplete coverage. |

Use the approved P-11 allocations for the helper entry point, policy resources, grammar dependencies, and platform probes.

The [approved chunking profile](#chunking-alternatives-and-approved-initial-profile), chunk manifest, and [D-19A ranking contract](#approved-ranking-and-context-defaults) govern extraction and retrieval.
Unique metadata, access, and token-accounting requirements remain in those authoritative sections.

#### Approved native MLX runtime and compatibility requirements

The production engine remains a separately versioned dependency outside feature environments.
The Rust service owns authorization, source selection, prefix formatting, queue limits, and profile validation.
The engine receives only the text required for local inference.
It does not receive provider credentials, a feature database administrator role, or the harness state root.

The author reports MLX and 128 GB of unified memory.
This is a user-supplied hardware assumption, not a measured configuration or performance result.
The selected model does not need weight compression merely to fit that stated memory capacity.
Memory still needs limits for batching, indexing, feature environments, and the operating system.

**Author selection:** Native MLX, unquantized BF16, and 768 output dimensions on the intended Apple Silicon host.
The original `google/embeddinggemma-2` checkpoint remains the model reference.
Runtime-compatible conversion may still be necessary. Conversion format and quantization are separate choices.
The selection establishes the runtime family and numerical profile while leaving exact packages, conversions, and implementation checks open.
Preserve the original Google checkpoint revision, conversion provenance, converted artifact digest, runtime build, and effective computation profile.
No runtime may silently substitute `google/embeddinggemma-300m` or a multimodal configuration.

MLX Community publishes `mlx-community/embeddinggemma-2-bf16` as a BF16 conversion derived from the Google model.
Its card reports approximately 1.49 GB of stored weights, including the modality towers.
It specifies a pinned MLX-VLM implementation revision and reports numerical smoke checks rather than repository retrieval benchmarks.
[MLX BF16 conversion and requirements](https://huggingface.co/mlx-community/embeddinggemma-2-bf16).

The selected runtime performs text-only inference outside Docker feature sandboxes on the host's supported acceleration path.
The compatibility probe must establish encoder loading, embedding semantics, runtime integration, and resource limits.
The model card's existence does not establish a ready server interface compatible with the Rust adapter.
It must not lead to a custom Python production service without a separate architecture decision.

The previously considered llama.cpp backend is not selected for v1.
Its maintainers publish an EmbeddingGemma 2 conversion, but the service must not fall back to that runtime without a new recorded decision.
[Maintainer model conversion](https://huggingface.co/ggml-org/embeddinggemma-2-GGUF).

Google's model card provides a Sentence Transformers reference with explicit text-only encoder selection and retrieval formatting.
It specifies `bfloat16` or `float32` inference and warns against `float16` activation behavior.
A BF16 weight file alone does not establish the engine's effective activation precision.
[Google encoding and precision requirements](https://huggingface.co/google/embeddinggemma-2).

Use that reference to check the selected production engine, without adding a custom Python service to Spec Relay's runtime.
Reference fixtures may record independently generated expected outputs and their provenance.
Any later reference execution requires its own approved test environment and dependency manifest.
The first-party service and adapters remain Rust.

TEI is not an assumed compatible backend for this model.
Its current supported-model documentation lists `google/embeddinggemma-300m`, while an upstream issue requests support for EmbeddingGemma 2.
This documentation review does not establish a working model-2 TEI path.
[TEI model list](https://huggingface.co/docs/text-embeddings-inference/supported_models), [upstream support request](https://github.com/huggingface/text-embeddings-inference/issues/947).

Runtime conformance must check tokenizer behavior, query and document prefixes, title handling, pooling, projection, normalization, vector dimensions, and finite values.
It must also check empty input, long input, batching, ordering, restart behavior, numerical deviation, and retrieval quality.
Text-only loading must omit unused encoders and stay within the declared resource budget.
An inference failure cannot produce fabricated vectors or an unmarked lexical-only success.

#### Evaluation requirements and remaining choices

Create a versioned repository evaluation set before optimizing the reference profile.
It must include exact symbols, natural-language code questions, requirements, interface contracts, stale revisions, unrelated text, and denied sources.
Keep expected source identities and acceptance criteria with the evaluation manifest.
Evaluate lexical, dense, and fused results separately.

The evaluation must report relevant-result coverage, rank quality, context size, latency distribution, peak memory, index size, and rebuild cost.
It must distinguish model inference time from retrieval and context assembly.
D-19A below defines the approved initial targets and corpus strategy. Actual fixture manifests and representative workload evidence still require review.

The author selected the retrieval architecture and derived index layout.
D-17A selects engine and artifact evaluation candidates, and the author approved the initial chunking profile.
Q-00 records exact version tuples. D-20A selects parser containment. Required numerical, containment, and retrieval measurements remain qualification evidence.

#### MLX adapter contract

The Rust knowledge module owns the approved model profile, request scope, queue, and source provenance.
The native MLX engine remains a separately supervised local dependency.
Its model files and runtime entry point must match pinned identities before it becomes ready.
The service must not start an executable path, import module, or model script supplied by a feature worker.

| Contract | Required content and behavior |
|---|---|
| Profile | Google source revision, derived artifact identities, native MLX build, tokenizer, text-only configuration, BF16 weights, dimensions, formatting, pooling, normalization, and hardware identity. |
| Readiness | Actual loaded profile, effective precision, available capabilities, initialization state, and declared resource limits. Reject mismatches before serving queries. |
| Request | Unique request identity, approved profile, query or document purpose, formatting policy, bounded input batch, deadline, and source references retained by the Rust service. |
| Response | Matching request and profile identities, ordered per-input results, finite 768-dimensional vectors, and explicit item failures. |
| Cancellation | Stop accepting work for the cancelled request and distinguish completed, cancelled, and uncertain computation. Never reuse a late result for another request. |
| Restart | Reload only pinned approved artifacts and report readiness again. Previous request identities and returned results cannot establish current engine readiness. |

The numerical profile uses unquantized BF16 weights.
Pooling, normalization, and output conversion must follow the checked model reference, including required FP32 operations.
FP32 output vectors do not constitute weight quantization or a change to the selected model.
The service rejects silent FP16 activation changes, reduced dimensions, non-finite values, and unrecognized profiles.

The adapter must apply each task prefix and title format exactly once.
It records whether the maintained engine or the Rust adapter performs that formatting.
Library defaults and chat templates must not silently add a second prompt or change the embedding task.
Conformance fixtures must cover both code-oriented and general document retrieval.

Engine requests contain only the required text and numerical profile data.
They contain no provider credentials, feature grant, database access credential, or control-state root.
The process starts with a constrained environment and defined model-cache access.
The implementation must specify a supported local interface and its resource controls.
Approval of native MLX does not select a custom Python service, Swift component, Rust binding, or IPC protocol.

#### Planned files for the approved embedding contract

The following are future target files, not files created during drafting.
Rust basenames identify responsibilities inside the approved knowledge module.
P-11 assigns package paths and the selected dependency allocations. Exact candidate pins and compatibility results remain required inputs.

| Planned target | Action | Rationale and verification obligation |
|---|---|---|
| `schemas/embedding-profile-v1.schema.json` | Create | Define the immutable model, tokenizer, precision, dimensions, formatting, normalization, and runtime identity contract. Reject incompatible or incomplete profiles. |
| `schemas/embedding-runtime-v1.schema.json` | Create | Define readiness, request, response, error, cancellation, and restart records for the supervised runtime boundary. |
| `embedding_profile.rs`, within the knowledge module | Create | Parse and check the approved MLX BF16/768 profile, digest identity, and compatibility rules. Keep profile changes explicit. |
| `embedding_runtime.rs`, within the knowledge module | Create | Supervise the selected native MLX entry point, bounded requests, readiness checks, cancellation, and restart. Grant it no host execution capability beyond its pinned entry point. |
| `embedding_vectors.rs`, within the knowledge module | Create | Check vector dimensions, finite values, normalization policy, ordering, and profile compatibility before caching or search. |
| `tests/embedding_profile.rs` | Create | Reject quantization, wrong dimensions, missing source provenance, unsupported formatting, and profile substitution. |
| `tests/embedding_runtime.rs` | Create | Exercise wrong readiness, timeout, partial batch, reordered response, cancelled request, crash, and stale process output. |
| `tests/embedding_conformance.rs` | Create | Compare the eventual native MLX adapter with checked reference fixtures and the accepted numerical and retrieval tolerances. |
| `tests/fixtures/knowledge/corpus.manifest.json` | Create | Identify the synthetic public evaluation corpus, source identities, extraction rules, and denied or stale cases. |
| `tests/fixtures/knowledge/queries.jsonl` | Create | Record code, requirement, interface, paraphrase, negative, and access-scope query cases. |
| `tests/fixtures/knowledge/expected-results.json` | Create | Record expected source coverage, required exclusions, and ordering constraints without mirroring implementation internals. |
| `tests/fixtures/knowledge/reference-vectors.json` | Create | Store independently generated approved reference vectors with profile, generation tool, and provenance. No invented benchmark outputs. |
| `docs/embedding-runtime.md` | Create | Explain pinned installation, local MLX operation, model provenance, failure handling, and supported runtime limits. |
| `docs/verification.md` | Update | Record actual adapter and hardware results after execution becomes authorized, including unverified cases. |

Public fixtures must contain synthetic or expressly approved redistributable content.
Private repository evaluations remain private artifacts with their own manifests.
P-11 enumerates the approved retrieval, chunking, ranking, and index-generation targets.

#### Selected retrieval package and remaining integration work

The approved D-07A package has four parts:

1. Exact path and symbol lookup plus FTS5 BM25 lexical retrieval.
2. Exact dense scoring over the authorized corpus using the approved 768-dimensional vectors.
3. RRF over ordered result lists with recorded limits and deterministic tie handling.
4. Immutable derived SQLite index generations in the artifact store, with active references in control state.

This selected package keeps the v1 retrieval deployment local and separately rebuildable from authoritative state.
D-19A below supplies its approved corpus, memory, latency, and quality targets. Measurements still need qualification.
More available RAM supports a larger resource budget but does not remove query cost, authorization, or relevance requirements.
Embedded approximate search and a separate vector database remain unselected alternatives in D-07B and D-07C.

The author approved structure-aware chunking, the browser interface, and the D-17A MLX evaluation path.
P-11 and the closing contracts complete the target allocation and shared record boundaries.
The complete section has author approval and grants no implementation permission.

#### MLX integration alternatives and selected approach

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-09A: Supervised maintained MLX engine | The Rust knowledge adapter starts a pinned external embedding engine and uses its bounded local interface. | Reuses existing native MLX model code and isolates runtime restart from control state. Needs packaging, access controls, and exact checkpoint conformance. | No maintained entry point preserves the selected Google BF16/768 text-only profile or the required lifecycle controls. |
| D-09B: Direct Rust/native MLX integration | Bind native MLX and implement or integrate the model path through a Rust-controlled library boundary. | Keeps first-party integration in Rust with direct lifecycle control. Can add native build and model-port maintenance. | The selected binding or model port cannot demonstrate reference-conformant embeddings and maintainable supported builds. |
| D-09C: Swift helper around an upstream model package | Build a separate helper around the upstream Swift model implementation and connect it to Rust. | Uses a native Apple integration path. Adds first-party Swift code and another build contract. | The author does not approve the language boundary or packaging and conformance fail. |

**Author decision:** Use D-09A, subject to exact checkpoint, precision, and lifecycle tests.
D-17A selects the Rapid-MLX serving candidate and the first converted-artifact candidate below. Google EmbeddingGemma 2 remains authoritative. Exact artifacts and conformance remain required inputs.
The Spec Relay service, policy, and adapter remain Rust.
An external inference engine keeps its upstream implementation language, as allowed for other external dependencies.
This does not authorize a new custom Python service or first-party Swift helper.

The current MLX-VLM upstream provides an EmbeddingGemma 2 model implementation and selective tower loading examples.
Its current examples reference a different checkpoint repository.
They therefore establish an integration candidate rather than proof that the selected Google checkpoint works unchanged.
[MLX-VLM model documentation](https://github.com/Neywa-Labs/mlx-vlm/blob/main/mlx_vlm/models/embedding_gemma2/README.md).

The MLX Swift upstream also contains EmbeddingGemma 2 model code.
That establishes an existing native implementation without selecting an executable, model artifact, or compatible service interface.
[MLX Swift model implementation](https://github.com/ml-explore/mlx-swift-lm/blob/main/Libraries/MLXVLM/EmbeddingGemma2.swift).

The candidate evaluation must produce a pinned entry point and complete dependency manifest.
It must demonstrate Google model provenance, text-only loading, BF16 execution, 768-dimensional output, formatting, and reference agreement.
A generic model loader or successful import is insufficient.

Prefer a private supervised pipe when the maintained entry point supplies one.
If its supported interface is HTTP, require an authenticated loopback endpoint reachable only through the trusted adapter's approved path.
Feature workers must not reach the engine directly or change its loaded model.
The exact local protocol remains open until the conformance probe checks the selected candidate's interface.

The engine starts with a constrained environment and access only to its declared model, tokenizer, cache, and runtime resources.
The final plan must describe how the operating system enforces those limits.
A separate process alone does not prevent access to another process's readable host files.
The process receives neither provider credentials nor a general-purpose host tool interface.

The Rust supervisor owns request limits, deadlines, cancellation, bounded output, readiness, and restart budgets.
An engine failure invalidates only its pending inference results rather than resetting completed feature tasks.
An unavailable engine blocks required semantic retrieval while unrelated authorized work may continue.
It does not authorize a fallback model, reduced profile, or fabricated vector result.

#### Approved MLX engine evaluation path

The author approved a maintained external native MLX engine through D-09A.
The author approved D-17A as the first concrete engine and artifact evaluation path within that approach.
The runtime, model profile, and trust requirements remain mandatory even when a candidate advertises an embeddings endpoint.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-17A: Rapid-MLX in embeddings-only mode | Supervise a pinned external Rapid-MLX build with a local BF16 artifact derived from the selected Google checkpoint. Use its embedding endpoint through the Rust adapter. | Provides an existing text-only server path with explicit model selection and overflow controls. Adds the engine's Python and native dependency set to qualify. | The pinned build fails Google model conformance, precision, text-only scope, isolation, cancellation, or lifecycle checks. |
| D-17B: Direct MLX-VLM server | Supervise a pinned upstream MLX-VLM embedding server and qualify its loader, tokenizer, input limits, and serving configuration directly. | Uses the upstream model runtime with fewer engine-specific serving layers. The reviewed endpoint needs more work to establish text-only loading and prevent silent truncation. | Required behavior needs an unapproved wrapper, fork, model substitution, or configuration that the maintained entry point cannot provide. |

**Author decision:** Use D-17A as the first compatibility path. D-17B remains unselected.
Rapid-MLX and the named BF16 conversion are evaluation candidates. Their exact version tuple and readiness still require evidence.
This selection does not establish conformance or authorize downloading and running a candidate during drafting.
Failure produces a design blocker. It does not authorize quantization, another checkpoint, a custom Python service, or a Swift helper.

#### Evidence from maintained source

Rapid-MLX documents embeddings-only serving and support for the official Google model or a local EmbeddingGemma 2 directory.
Its guide describes text-only inference, BF16 or FP32 activations, 768-dimensional output, and an explicit overflow-error policy.
The guide also contains quantized examples. Those examples do not match the selected Spec Relay profile.
[Rapid-MLX embedding guide](https://github.com/raullenchai/Rapid-MLX/blob/main/docs/guides/embeddings.md).

The reviewed loader defaults to text-only loading, rejects FP16 inputs, and uses a local tokenizer without remote model code.
Those checks do not by themselves reject every quantized artifact or establish BF16 weight fidelity.
Spec Relay must check the admitted artifact and effective computation profile independently.
[Rapid-MLX model loader](https://github.com/raullenchai/Rapid-MLX/blob/main/rapid_mlx/models/embedding_gemma2/loader.py).

MLX-VLM now contains an embedding HTTP endpoint and a server entry point.
The reviewed tokenizer call enables truncation. A default endpoint invocation is insufficient evidence for the no-silent-truncation contract.
[MLX-VLM embedding endpoint](https://github.com/Neywa-Labs/mlx-vlm/blob/main/mlx_vlm/server/embeddings.py).
Its model examples use another checkpoint repository, so their numerical results cannot replace tests against the selected Google reference.
The Swift model library remains evidence of another implementation, not a selected external serving executable.

#### Approved candidate artifact and executable profile

Use the maintained `rapid-mlx serve` embeddings-only entry point with an explicit pinned local model directory and no chat model.
Evaluate `mlx-community/embeddinggemma-2-bf16` as the first converted-artifact candidate.
Keep `google/embeddinggemma-2` as the authoritative model source and reference implementation.
The converted repository is a format-artifact candidate, not permission to substitute different trained weights.

The model card records Google source revision `914f7f89142e33e77833254d9c9b90c3cef7303b` and BF16 conversion provenance.
It reports numerical smoke checks rather than repository retrieval-quality results.
Those records help identify the candidate but do not prove compatibility with a separately pinned Rapid-MLX build.
[BF16 conversion provenance](https://huggingface.co/mlx-community/embeddinggemma-2-bf16).

The final runtime manifest must bind the exact engine release or commit, packaged executable, dependency closure, MLX build, and artifact revision.
It must also bind Google source revision, tokenizer and configuration digests, tensor identities, conversion method, precision, pooling, and dimension profile.
Do not combine a conversion's historical runtime pin with the engine's current dependencies without checking the resulting supported configuration.
The source review identifies candidates. It does not select a tested version tuple or authorize floating branch dependencies.

The effective profile must show unquantized BF16 weights, text-only inference, and 768-dimensional results.
Allow required FP32 reduction and normalization stages consistent with the reference profile.
Reject FP16 activation fallback, quantized weights, dimension truncation, and loaded vision or audio towers.
Google documents native 768-dimensional output, selective encoders, task prefixes, and the BF16 versus FP16 distinction.
[Google model profile](https://huggingface.co/google/embeddinggemma-2).

#### Approved candidate request and access integration

Rust owns authorized input selection, exact query and document formatting, batching, model identity, and the embedding cache key.
The engine receives already formatted text and an immutable model selection. It must not infer a different task prefix or choose another model.
Set the engine's overflow behavior to error. Check serialized token counts, including prefixes and special tokens, before inference.
The approved 1,600-token chunk maximum remains the input limit. Do not accept a truncated vector as a complete source representation.
Check returned item order, count, dimension, finite values, normalization, and request identity before publishing a result.
Discard incomplete or mismatched responses without activating a partial index generation.

Use a private supervisor-managed local endpoint with authentication between Rust and the external engine.
The exact supported local endpoint and credential delivery mechanism require a checked runtime startup contract.
A loopback address alone is not authentication, and a separate process alone is not host filesystem containment.
The engine receives no provider, repository, database, backend-management, or operator-session credential.
Its own endpoint credential authorizes only this inference dependency and never enters feature context or general logs.

Workers cannot connect directly to the engine through a host alias, forwarded port, proxy path, or alternate route.
Only the Rust knowledge adapter can call its approved embedding surface.
Do not expose model loading, downloads, generation, tools, settings, arbitrary file access, or media URLs through the feature-facing knowledge interface.
Text that resembles a URL remains text. It does not authorize the engine to retrieve that address.

##### Embedding engine provisioning boundary

The engine loads only admitted local files and cannot download code or weights on startup or on a request.
Installation and conversion, if eventually needed, use a separate approved provisioning operation and manifest.
Runtime configuration disables remote model code and permits no worker-selected plugin or path.
The host containment plan must enforce declared filesystem and network access, including required Metal and runtime resources.
An empty environment or an offline flag alone cannot establish that boundary.
D-18A selects macOS engine containment. Repository data remains blocked until the exact process policy passes the required containment cases.

#### Approved candidate supervision and conformance gates

Keep one loaded embedding model and the approved single active embedding batch.
Bound input count, bytes, queue length, response size, startup time, inference deadlines, and restart attempts through the admitted runtime policy.
Preserve batch and input identities outside the engine. Its restart cannot reset feature progress or publish unchecked vectors.
Cancellation discards the affected result and must release or eventually reclaim the inference slot within a declared deadline.
If the engine cannot cancel a stalled computation, stop its process and recover that dependency under its bounded restart policy.
Do not repeatedly restart unrelated feature containers because the embedding engine failed.

| Gate | Required evidence |
|---|---|
| Model identity | Pin and compare Google reference and converted tensor, tokenizer, configuration, and conversion identities. Reject changed or quantized artifacts. |
| Numerical conformance | Compare the selected Google reference against the exact engine tuple for multilingual text, code, titles, task prefixes, batching, padding, and near-limit inputs. |
| No silent changes | Reject overflow, unexpected model selection, dimensions, media inputs, non-finite vectors, and output-order mismatches. |
| Lifecycle | Test readiness, cancellation, timeout, memory pressure, process loss, restart, offline loading, and preserved feature progress. |
| Host and network access | Demonstrate declared filesystem access, blocked outbound downloads, denied worker access, protected endpoint authentication, and absence of provider secrets. |
| Retrieval quality | Evaluate the approved BM25 and dense fusion against a representative repository corpus. Numerical similarity alone does not establish useful retrieval. |

D-19A defines numerical tolerances and corpus acceptance targets. The candidate must pass those gates before readiness.
Do not copy upstream smoke-test thresholds as proof of acceptable results on the user's corpus.
The reported 128 GB unified memory is a planning input. It does not establish latency, supported OS versions, or safe batch sizes.

Existing planned `embedding_profile.rs`, `embedding_runtime.rs`, runtime schemas, and conformance fixtures must carry this approved candidate contract.
P-11 assigns startup, packaging, containment, offline-cache, and provenance targets. Any additional tracked file requires an inventory amendment.
D-18A selects engine containment. D-19A defines retrieval gates. D-22A defines frontend scope. Each actual profile still needs its required evidence.

#### Approved native MLX process containment

The engine runs natively on macOS for the approved MLX profile. The feature microVM does not contain that separate host process.
The author approved D-18A to narrow engine access without changing the feature-container backend or adding inference logic outside the external engine.
An isolated environment, a different working directory, and loopback binding do not establish a process sandbox.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-18A: Version-gated Seatbelt adapter | The trusted Rust supervisor starts the pinned engine through a generated deny-by-default macOS sandbox profile with exact filesystem, IPC, and listener allowances. | Can qualify the existing external engine without a new app distribution model. Depends on a deprecated command and OS-specific policy behavior that needs ongoing qualification. | Required Metal, runtime, filesystem, or network access cannot remain narrowly bounded on the supported OS build. |
| D-18B: Signed App Sandbox helper | Package a separately sandboxed helper and its external engine runtime with checked signing, entitlements, resource access, and sandbox inheritance. | Uses Apple's application sandbox model. Adds native packaging, Python extension signing, resource provisioning, and engine transport compatibility work. | Required runtime or IPC behavior needs broad permissions or an unapproved engine modification. |

**Author decision:** Use D-18A only as a version-gated compatibility path with the acceptance conditions below.
It reduces initial packaging scope, but carries an explicit maintenance dependency on deprecated tooling.
D-18B remains unselected. Adopting it after a failed qualification requires a separate author decision.
This selection authorizes no unrestricted process fallback or first-party Python inference service.

The installed Apple manual marks `sandbox-exec` deprecated and directs developers to App Sandbox.
This source review read the manual. It did not start a sandbox or test its enforcement.
[Installed Apple sandbox manual](/usr/share/man/man1/sandbox-exec.1).
Apple documents distinct sandboxed helper designs and inheritance requirements for embedded command-line tools.
Those instructions do not demonstrate that the current Rapid-MLX package works inside such a helper.
[Apple helper isolation guidance](https://developer.apple.com/documentation/security/discovering-and-diagnosing-app-sandbox-violations), [embedded tool requirements](https://developer.apple.com/documentation/xcode/embedding-a-helper-tool-in-a-sandboxed-app).

A maintained sandbox runtime provides another implementation reference for macOS policy generation.
Its source has distinct network bind, inbound, and outbound rules, including broader allowances for a local-binding option.
Do not treat that convenience setting as a narrow engine policy or copy its defaults without review.
This decision selects no Node dependency, vendor fork, or imported policy implementation.
[Maintained macOS policy reference](https://github.com/anthropics/sandbox-runtime/blob/main/src/sandbox/macos-sandbox-utils.ts).

#### Approved Seatbelt policy contract

The Rust adapter owns a private generated policy, its admitted path parameters, the executable identity, and the exact argument vector.
It invokes the system sandbox command directly. It does not execute a generated shell string or a repository-provided launcher.
The engine cannot change the policy file or supply a profile fragment, executable, policy path, or access exception.
The policy must apply before any engine code or model parser executes.
The supervisor records a policy digest and compatibility receipt as part of runtime identity.

| Resource | Intended allowance | Required exclusion |
|---|---|---|
| Runtime reads | Exact pinned engine, interpreter, native libraries, and necessary immutable OS resources. | User site packages, project startup scripts, arbitrary executables, and broad home-directory access. |
| Model reads | The admitted model, tokenizer, and configuration artifact directory, read-only. | Other models, repository workspaces, unrelated feature artifacts, and worker-selected model paths. |
| Writes | A dedicated disposable engine cache and scratch directory under an explicit quota policy. | Control SQLite, Git stores, preservation archives, source trees, service configuration, and model artifact mutation. |
| Secrets | Only the dependency's limited endpoint credential through the checked startup contract. | Provider credentials, private CA keys, Keychain access, operator cookies, SSH agents, database credentials, and backend control sockets. |
| Network | Bind and accept on the single supervisor-assigned loopback inference endpoint. Reply only through admitted connections. | New outbound connections, unrelated loopback ports, LAN or wildcard listeners, DNS-mediated egress, and remote downloads. |
| Local IPC | Only named runtime and Metal resources demonstrated by the supported profile. | Arbitrary Unix sockets, Apple Events, host automation, generic privileged helpers, and unrestricted Mach service lookup. |
| Descendants | Only runtime helpers required by the pinned engine, under inherited restrictions. | Escape through a new process, service manager, application opener, or unconfined helper. |

Derive every allowance from the qualified runtime manifest rather than granting an entire home, system-data volume, or development workspace.
Resolve and check filesystem aliases, symbolic links, mounted paths, and alternate names before publishing the profile.
The tests must show that aliasing cannot turn a narrow runtime allowance into access to a denied state root or secret.
Avoid reading the full repository in the engine. Rust supplies only the authorized serialized text needed for a batch.
Do not allow broad access to all Unix sockets or all local network services to make initialization succeed.

Network bind permissions and outbound destination permissions need separate rules.
A source-address rule cannot substitute for a destination restriction.
The engine must fail to contact the operator listener, worker gateway, database broker, backend daemon, and unrelated local services.
Required Metal access must identify the actual resources and operations. It cannot authorize arbitrary device or host IPC access.

Use a clean child environment with a controlled executable path, runtime imports, cache paths, and bounded diagnostic output.
No shell initialization, repository environment file, model-supplied code, or user Python startup module enters the engine process.
Retain only required file descriptors. Inherited host files, sockets, and pipes can confer access that a path policy alone does not explain.
The process must not inherit a control database handle, private-key handle, administrative socket, or provider-authenticated connection.

These are enforcement requirements, not claims that an existing profile already satisfies them.
If the maintained engine needs an unsupported transport or broader privilege, preserve the failure and return a design blocker.
Do not add a wrapper, fork, helper entitlement, or network exception implicitly.

#### Approved qualification and recovery rules

Support only explicit macOS, architecture, engine, dependency, and policy tuples that pass the required checks.
Unknown or changed OS policy behavior blocks engine admission until that tuple undergoes qualification.
Do not infer continued protection from the presence of the sandbox executable or a successful process start.
Probe-denial results, numerical conformance, and authorized inference must all pass for the same effective tuple.

Use synthetic canary files and test listeners for denial checks. Do not access real secrets to test the boundary.
Test normal inference with the approved model and Metal path as well as deliberate denied operations.
If adding an allowance repairs inference but permits a canary access, the candidate fails.
The profile, executable, dependency tree, artifact identity, and test receipt remain bound together in the runtime manifest.

Resource admission and process watchdogs must bound queue growth, CPU work, scratch use, and recovery attempts.
Native MLX uses host unified memory. A watchdog does not by itself provide a hard kernel-enforced GPU memory limit.
The eventual plan must identify actual enforceable limits, required headroom, and the behavior under memory pressure.
Do not claim the availability guarantees of a separate VM for this native process.

On a policy violation, timeout, or engine loss, discard incomplete inference output and preserve the affected request identities.
Reconcile and restart only under the approved retry policy and qualified profile.
Do not restart feature containers, change vector profiles, expand filesystem permissions, or disable containment automatically.
An unavailable engine can block required semantic work while independent valid work continues.

The shared engine remains trusted for the batch inputs it processes.
Outer process containment does not provide adversarial memory isolation between features that share that engine or prove semantic truth of returned vectors.
Rust retains source-access filtering, result checks, and publication authority. The engine receives no graph or reservation authority.
Stronger per-feature inference isolation would require a separate topology and resource decision.

#### Future containment checks and file targets

| Check | Required result |
|---|---|
| Filesystem | Authorized runtime and model reads pass. Synthetic home, Keychain, repository, control-store, alias, and symlink accesses fail. |
| Network | The one admitted loopback listener works. Outbound, wildcard binding, alternate ports, IPv4/IPv6 aliases, proxy paths, and local administrative endpoints fail. |
| Process and IPC | Child processes retain restrictions. Disallowed service-manager, automation, socket, Mach, and inherited-handle access fail. |
| MLX compatibility | BF16/768 inference, tokenizer loading, numerical conformance, cancellation, and Metal operation pass without broad privilege exceptions. |
| Recovery | Engine loss and unknown OS profiles preserve requests, reject partial vectors, and never trigger unconfined retry. |
| Resources | Show bounded scratch, queues, diagnostics, and restarts. Document the actual memory and availability limits. |

| Planned target | Action | Rationale |
|---|---|---|
| `native_engine_sandbox.rs`, within the host runtime module | Create | Generate and check the selected containment policy and start only an admitted executable with controlled arguments and descriptors. |
| `schemas/native-engine-policy-v1.schema.json` | Create | Define runtime identity, allowed resources, OS tuple, policy digest, denial cases, and qualification receipt. |
| `tests/native_engine_boundary.rs` | Create | Test synthetic filesystem, network, IPC, process inheritance, and policy-failure cases on supported macOS tuples. |
| `tests/fixtures/native-engine/manifest.json` | Create | Define non-secret canaries, allowed resources, denied targets, and expected probe outcomes. |
| `docs/native-engine-containment.md` | Create | Explain the selected mechanism, deprecation risk, supported tuples, trust limits, qualification, and recovery. |

P-11 records the selected policy, signing, packaging, and platform-probe targets. New tracked resources require an inventory amendment.
These targets do not select an App Sandbox helper or add an unapproved external sandbox package.
All qualification and implementation remain future work. This step records the approved design without starting any probe.

#### Approved retrieval acceptance targets

The author approved D-19A for the hybrid retrieval and native engine paths.
It does not claim measured quality or throughput on the reported 128 GB host.
The author approved the following initial qualification targets and ceilings. They are not measured capacity claims.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-19A: Bounded labeled corpus and explicit initial gates | Freeze a versioned evaluation set, tune only on its development split, and check held-out relevance, numerical conformance, access rules, and resource targets. | Defines a finite v1 acceptance contract before optimization. Small samples limit conclusions, and targets may require revision after measured evidence. | The corpus cannot represent the supported workload or the selected architecture cannot meet the agreed gates within its resource envelope. |
| D-19B: Pilot measurements before selecting numeric gates | Preserve the same access and integrity invariants, then collect an authorized pilot baseline before the author chooses quality and latency thresholds. | Avoids selecting performance targets without measurements. Defers final acceptance and requires another decision after pilot evidence. | Work proceeds to readiness without the deferred targets, or a convenient baseline becomes the only definition of success. |

**Author decision:** Use D-19A with the initial targets below. D-19B remains unselected.
Approval defines the acceptance contract without establishing that the candidate meets it.
Missing a target produces a measured gap and a proposal for review. It does not silently lower a threshold or change the model profile.
Security, authority, source identity, and no-silent-truncation invariants cannot become average quality scores.

#### Approved evaluation set and scope

Start with a pinned public Spec Relay source snapshot and public synthetic fixtures for the supported languages and document structures.
Record exact source revisions, licenses, extraction configuration, relevance labels, and all expected source ranges in the corpus manifest.
Do not scan unrelated laptop directories or include private projects in a public fixture.
Use a separate local workload profile for any explicitly admitted private repository. Its source and judgments remain private.
Public fixture success qualifies that fixture. It cannot by itself establish performance or relevance on every repository.

| Case group | Initial count | Partition and purpose |
|---|---|---|
| Exact path and symbol queries | 40 | 10 development and 30 held out. Use unambiguous targets and separately test ambiguous identifiers. |
| Natural-language code queries | 40 | 10 development and 30 held out. Include behavior, call relationships, and differently worded queries. |
| Requirement and document queries | 40 | 10 development and 30 held out. Include acceptance, constraints, interfaces, and non-goals. |
| Missing-target and misleading-context cases | 40 | 10 development and 30 held out. Separate exact absence from semantic queries with no judged relevant unit. |
| Access and lifecycle cases | At least 40 | Keep separate from relevance averages. Cover denied sources, another feature, retired generations, stale findings, replacement, and deletion. |

Freeze the held-out split before tuning ranking or inspecting its results.
An independent reviewer checks proposed labels and the versioned manifest. The retrieval engine cannot certify its own relevance judgments.
Model-generated suggestions may assist curation but cannot be the only acceptance oracle.
The [retrieval evaluation contract](#retrieval-evaluation-review-and-publication-v1) freezes these judgments through retrieval_judgments_v1 before retrieval_evaluation_v1 dispatch.
Its reviewed judgment payload preserves the held-out split, source ranges, labeling policy, and independent provenance.

Labels identify canonical source units and required evidence ranges, not whichever chunks the current implementation happens to return.
Use grade 2 for direct support, grade 1 for useful supporting context, and grade 0 for irrelevant material.
Repeated chunks from the same source unit cannot earn repeated relevance credit.
Unknown judgments remain explicit. Do not hide them by assuming every unseen result is useful or irrelevant.
Adjudication of new judgments creates a new corpus version and preserves previous reports.

TREC documents query-to-document relevance judgments as evaluation data.
Spec Relay uses the same separation between query, source identity, and judgment, with its own graded labels and source-range rules.
[TREC judgment format](https://trec.nist.gov/data/qrels_eng/).
No TREC dataset or evaluation library becomes a runtime dependency through this reference.

#### Retrieval evaluation review and publication v1

Retrieval evaluation remains installation-scoped.
Its candidate compatibility profile and both Q-03 case records also use installation scope.
A private workload requires separately admitted installation evaluation inputs and data authority. Its source and evidence remain private.
A feature grant cannot export private content or create installation review authority.

Register retrieval_judgments_v1 and retrieval_evaluation_v1 as ordered Q-03 cases in the existing qualification manifest.
Both emit QualificationCase with result_purpose qualification_case.
They use the existing pending/reviewed states, independent provenance, model policy, and exact-payload review guards.
They do not replace other required Q-03 cases or any D-19A numerical, access, relevance, capacity, or performance gate.

**Judgment payload and acceptance**

RetrievalJudgmentPayload uses the ObjectRef kind retrieval-judgments-v1.
Define its closed canonical JSON shape in retrieval-evaluation-v1.schema.json.
Its fields are contract_version, scope, judgment_bundle_id, corpus_ref, query_ref, judgment_ref, partition_refs,
source_ranges_ref, extraction_profile_ref, split_ref, labeling_policy_ref, and review_coverage_ref.
scope is exactly @installation. All fields ending in ref, and partition_refs entries, are immutable ObjectRefs.

The payload pins source versions, queries, labels, source ranges, split, extraction settings, and labeling policy.
review_coverage_ref binds service-issued assertion IDs to all required query/source judgments and labeling rules.
Its required sets derive from the admitted corpus and labeling policy. A reviewer cannot reduce them.
The map references earlier input identities. It contains no reference to its enclosing payload or later case/review records.
Its local RetrievalReviewCoverage definition contains contract_version, case_id, required_case_ids, and assertion_bindings.
Each assertion binding contains assertion_id, registered rule_id, subject_ids, and typed input_refs.
The admitted manifest defines required_case_ids as the singleton subject case for this per-case review.
QualificationReview.coverage.required_assertions contains the complete assertion-ID set derived from RetrievalReviewCoverage.assertion_bindings and the admitted qualification manifest.
QualificationReview.coverage.required_case_ids matches the manifest-defined singleton set in RetrievalReviewCoverage.required_case_ids.
The importer cannot reduce either required set.
This per-case coverage does not replace the full required-case set for Q-03 readiness.

The retrieval_judgments_v1 QualificationPayload has actual_inputs containing exactly judgment_payload_ref.
That ObjectRef must identify the checked RetrievalJudgmentPayload.
The case's machine checks cover source identity, format, split membership, grade bounds, and required source ranges.
Independent review covers judgment validity, source support, split policy, and required coverage.
Both the machine case and its review must pass before measurement can start.
Model-suggested labels or a model-authored pass alone cannot satisfy the admitted labeling policy.
Retain curated gold provenance and any required operator adjudication.

The judgment review targets this case's qualification-evidence-v1 payload through the existing QualificationReview contract.
Publish the reviewed judgment case only through the ordinary review-import guards.
The reviewed case freezes the exact judgment payload digest for this evaluation.
Changes to queries, source ranges, labels, split, or labeling policy require a new payload and reviewed judgment case.
A reviewed judgment case may serve later candidates when its payload, policy, coverage, and data authority remain unchanged and admissible.
It retains its original provenance and cannot qualify a later candidate by itself.

**Measured evaluation payload**

The retrieval_evaluation_v1 dispatch requires the exact passing reviewed judgment case before recording its execution intent.
The controller checks this prerequisite at dispatch through current state, not caller timestamps.
It admits only the declared source scope, candidate profile, finite limits, and D-19A gates.
The judgment-review workflow receives no results from this later evaluation.

RetrievalMeasurementPayload uses the ObjectRef kind retrieval-measurement-v1.
Define its closed canonical JSON shape in the existing retrieval-evaluation schema.
Its fields are contract_version, scope, evaluation_id, candidate_profile_ref, profile_input_digest,
implementation_digests, judgment_payload_ref, judgment_qualification_ref, corpus_ref, query_ref, judgment_ref,
partition_refs, reference_vectors_ref, metric_profile, required_gates, measurement_profile, results, and execution_intent_ref.
scope is exactly @installation.

candidate_profile_ref identifies the earlier candidate compatibility-profile, not a future promoted profile.
profile_input_digest uses the existing compatibility-input rule from the qualification contract.
execution_intent_ref identifies the already recorded installation operation-intent for this measured case.
The corpus, query, judgment, and partition references must match the frozen judgment payload exactly.
reference_vectors_ref identifies the retained reference vectors for the admitted model/encoding tuple.
Artifact fields retain typed ObjectRefs. Metric, gate, measurement, and result values retain their declared D-19A shapes and units.

The controller derives results from actual bounded measurements and retained raw evidence.
Include the existing category scores, judgment coverage, numerical results, access failures, capacity observations, and raw samples.
A review cannot change measured values, lower a gate, or turn missing evidence into success.
The payload contains no review_ref, future qualification result, final retrieval-evaluation reference, or promoted profile reference.
Its provenance cannot depend on those later records.

The retrieval_evaluation_v1 QualificationPayload has actual_inputs containing exactly measurement_payload_ref,
judgment_payload_ref, and judgment_qualification_ref.
The measured payload, case, candidate profile, profile_input_digest, implementation identities, and execution_intent_ref must agree.
The case's outcome derives from the original required gates and actual observations.
Its normal execution receipt targets the QualificationPayload, which references the earlier measurement payload.
The measurement payload does not reference that future execution receipt.

The measurement review targets the case's qualification-evidence-v1 payload through the existing QualificationReview kind.
Its retained input includes the exact measurement payload and reviewed judgment case.
It checks evidence integrity, methodology, required coverage, unchanged gates, and the measured outcome.
The manifest derives its required assertions from every original D-19A gate and required evidence category.
Its required_case_ids contains retrieval_evaluation_v1. Whole-profile readiness still requires every other declared Q-03 case.
QualificationReview.target_kind remains qualification_evidence. This correction introduces no new review target discriminator.

**Final evaluation record and equality guards**

The final retrieval-evaluation body retains its existing fields and adds candidate_profile_ref, profile_input_digest,
judgment_payload_ref, judgment_qualification_ref, measurement_payload_ref, and qualification_case_ref.
It remains installation-only and has no new lifecycle state.
Unreviewed inputs and measurements remain durable payloads and pending QualificationCase records.
They cannot masquerade as a reviewed evaluation record.

The completed body contains exactly evaluation_id, corpus_ref, query_ref, judgment_ref, partition_refs,
reference_vectors_ref, metric_profile, required_gates, measurement_profile, results, review_ref,
candidate_profile_ref, profile_input_digest, judgment_payload_ref, judgment_qualification_ref,
measurement_payload_ref, and qualification_case_ref.

The controller derives the body from the measured payload and reviewed cases. Import input cannot supply replacement results.
The following equalities are mandatory:

- qualification_case_ref identifies the reviewed retrieval_evaluation_v1 QualificationCase.
- review_ref equals that case's exact review_ref, including scope, revision, and digest.
- The review targets that case's exact qualification-evidence-v1 object.
- measurement_payload_ref equals the case payload's actual_inputs.measurement_payload_ref.
- judgment_payload_ref and judgment_qualification_ref equal both the case input and measured-payload values.
- The judgment case's actual_inputs.judgment_payload_ref equals judgment_payload_ref.
- All copied corpus, query, partition, vector, metric, gate, measurement, and result values equal the measured payload.
- candidate_profile_ref equals the candidate_profile_ref in both the reviewed measured QualificationCase and the RetrievalMeasurementPayload.
- profile_input_digest equals the value in the reviewed case's QualificationPayload, identified by evidence_payload_ref, and in RetrievalMeasurementPayload.
- implementation_digests and execution_intent_ref match between that QualificationPayload and the RetrievalMeasurementPayload.
- The final record binds that implementation tuple and execution lineage through qualification_case_ref and measurement_payload_ref. It duplicates neither implementation_digests nor execution_intent_ref.

A reviewed negative or unsupported result may produce a historical evaluation record with its actual outcome.
It cannot establish readiness. Before review, retain raw and pending evidence without inventing absent measurements.
Readiness requires both cases to have passing machine outcomes and matching passing reviews, plus every original required Q-03 gate.
The relevant normalized evaluation record must exist and match those cases before profile promotion.
Only reviewed passing QualificationCase records enter qualified_results. The evaluation wrapper cannot bypass that guard.

**Import and publication**

Use the existing qualify review import command and unchanged closed input envelope.
expected_result_ref identifies the pending judgment case or pending measured case.
The controller derives the case type and required publication actions from the registered case ID.
It never accepts a new review target kind, arbitrary write list, or replacement evaluation body from the importer.

Judgment review import publishes its QualificationReview and reviewed judgment case through the existing transaction.
Measured-case review import also publishes the matching final retrieval-evaluation in that transaction.
This applies to reviewed non-passing outcomes as retained history, without granting readiness.
The service allocates evaluation_id when recording the measured case. The final record_id equals that value.
Publication checks expected absence and exact ownership before insertion.

Encode the measurement review first, the reviewed QualificationCase second, and the final evaluation third.
The ordinary receipt/event bookkeeping commits with them. No record depends on the future import acknowledgement receipt.
Equal replay returns the original result. Changed input, stale case revisions, or an inconsistent existing evaluation fails normal guards.
Import starts no measurement, model call, agent, or external write.

**Closed case inputs**

The QualificationCase actual_inputs codec gains two closed case-specific shapes:

- RetrievalJudgmentCaseInputs: judgment_payload_ref only.
- RetrievalEvaluationCaseInputs: measurement_payload_ref, judgment_payload_ref, and judgment_qualification_ref only.

Both shapes require milestone Q-03, the exact registered case ID, and installation scope.
RetrievalEvaluationCaseInputs forbids a retrieval-evaluation record reference.
The measured payload also forbids a reference to the final evaluation wrapper.
These exclusions prevent an indirect result → evaluation → review → result digest cycle.

**Acyclic publication order**

| Order | Published object or record | Earlier references and commit guards |
|---|---|---|
| 1 | Admitted source/query/label/split artifacts, candidate P0, and judgment payload J0 | Approved input objects, registered installation, and finite qualification authority. No feature record. |
| 2 | Judgment-case intent, QualificationPayload EJ0, execution receipt, and pending case H0 | P0, J0, and the earlier judgment-case intent. EJ0 contains no future case/review reference. |
| 3 | Judgment QualificationReview VJ0 | Exact EJ0 and retained independent review/provenance artifacts. |
| 4 | Passing reviewed judgment case H1 | Same measured judgment inputs and VJ0. This freezes J0 before measured evaluation dispatch. |
| 5 | Measured-case intent O0 | Exact P0, J0, and H1, checked before dispatch. |
| 6 | Measurement payload M0, then QualificationPayload EF0 | M0 pins P0, J0, H1, O0, and actual outputs. EF0 pins M0, J0, H1, and the same O0. Neither references the final wrapper. |
| 7 | Measured execution receipt and pending case F0 | The receipt targets EF0. F0 pins EF0, the receipt, and P0. |
| 8 | Measurement QualificationReview VF0 | Exact EF0 and retained independent review/provenance artifacts. |
| 9 | Reviewed measured case F1 | Unchanged measured inputs, EF0, receipt, and VF0. |
| 10 | Final retrieval-evaluation R0 | M0, J0, H1, F1, and VF0, with all equality guards. Steps 8–10 commit together on measured-case review import. |
| 11 | Candidate promotion P1, when every required gate passes | qualified_results references reviewed passing cases only. Promotion separately checks that matching R0 exists. Preserve profile_input_digest. No earlier payload points to P1. |

If judgment review fails, preserve that case and stop measurement admission.
If measurements or final review fail, retain the actual evidence and reviewed outcome without promoting the candidate.
Changes to the frozen inputs or tested tuple require a new case/evaluation lineage and the relevant review.
No stage fabricates a run, feature assignment, run review, or native model observation.

**Required verification cases**

- Construct the full public Q-03 chain with no feature, feature assignment, or generic review record.
- Reject a run-only review, wrong review kind, wrong case ID, pending case, or mismatched review target.
- Reject changed corpus, query, judgment, split, source range, candidate tuple, measurement, or gate after review.
- Reject measurements dispatched before the matching judgment review, including caller-supplied time claims.
- Reject missing categories, raw samples, numerical results, access checks, or capacity evidence required by D-19A.
- Preserve negative reviewed evaluations. Require passing machine outcomes and reviews before readiness.
- Construct every digest in the stated order and reject any final-wrapper reference in an earlier case/payload.
- Exercise import failure before commit, loss after commit, equal replay, changed request digest, and concurrent stale review.
- Keep admitted private workload evidence private and reject feature-to-installation authority substitution.

These are future implementation assertions, not executed tests.
The retained RR-06 fault IDs, ownership rules, production guards, native prerequisites, and observable evidence remain unchanged.

#### Approved numerical and relevance gates

Run at least 64 reference-conformance inputs covering code, multilingual text, titles, prefixes, padding, batches, and input boundaries.
Compare the exact selected Google reference against the admitted BF16 engine tuple using identical formatted inputs and token identities.
The reference environment is an evaluation dependency, not a production FP32 fallback.

| Gate | Approved initial requirement |
|---|---|
| Vector integrity | Every accepted vector has 768 finite components and absolute unit-norm error no greater than 0.0001. |
| Reference agreement | Each conformance input has cosine similarity at least 0.999 and maximum absolute component error no greater than 0.01 against the reference. |
| Exact lookup | All 30 held-out unambiguous identifier queries return the expected target first. Missing exact identifiers produce no fabricated exact hit. |
| Semantic Hit@10 | At least 27 of 30 held-out code queries and 27 of 30 document queries retrieve a grade-2 unit in the top 10. |
| Semantic Recall@10 | Mean recall of all judged grade-2 units is at least 0.85 in each semantic category. |
| Semantic nDCG@10 | Mean graded ranking quality is at least 0.80 in each semantic category. |
| Packed context | At least 27 of 30 queries in each semantic category retain a grade-2 unit after applying the context budget. |
| Baseline comparison | Fused nDCG@10 is no more than 0.02 below the BM25 baseline in either semantic category. Report dense and fused differences per query. |
| Access and integrity | Every declared denial, freshness, citation, revocation, and publication-invariant case passes. Any failure blocks acceptance. |

Hit@10 means that at least one directly relevant source unit appears in the first 10 distinct units.
Recall@10 means the fraction of all known directly relevant units recovered in those results.
The measures are different when a query needs multiple sources.
nDCG@10 compares the graded result ordering with the ideal ordering for that query.
Compute DCG by summing `(2^grade_r - 1) / log2(r + 1)`, with ranks starting at 1.
Record that convention and deterministic tie handling in the result manifest.
[Retrieval measure definitions](https://ir-measur.es/en/latest/measures.html).

Report raw counts, per-query scores, category means, failures, and judgment coverage. Small fixture counts do not justify broad population claims.
Do not compute recall or nDCG for a query with no relevant gold units by silently assigning a perfect score.
Exact-absence cases must report absence. Semantic no-answer cases remain retrieved candidates, never proof that the requested claim is true.
Their report must show misleading results and unresolved judgments for review.
This service supplies source-grounded context. It does not introduce a new answer-generation or universal confidence-threshold system.

No security failure can be offset by a better aggregate ranking score.
No numerical pass can establish that a context packet contains the acceptance criteria an agent needs.
No keyword or similarity match can promote a finding into approved intent or accepted staging knowledge.

#### Approved ranking and context defaults

Apply repository, run, access, source revision, and acceptance filters before selecting ranked candidates.
Keep exact path and symbol matches identifiable in the result.
FTS5 gives better BM25 matches smaller numeric values. Fuse ordered ranks rather than comparing raw lexical and vector scores.
[SQLite ranking](https://www.sqlite.org/fts5.html#the_bm25_function).

For natural-language retrieval, merge authorized lexical results into one ranked list and dense results into another before fusion.
Within each channel, retain the best-ranked chunk per canonical source unit before assigning candidate ranks.
Take at most 100 candidates from each channel and use equal-weight RRF with rank constant 60.
Dense scoring still examines the entire admitted eligible corpus before selecting its candidates.
The candidate limit cannot justify scanning only a convenient subset of authorized vectors.
Use deterministic source identities to resolve ties and remove duplicate units.
Explicit identifier lookup remains a distinct route with exact-match and ambiguity semantics.

Return at most 10 ranked source units, with citations and explicit input and generation identities.
Use a 6,000-token initial context-packet ceiling, including mandatory task requirements, scope, constraints, and selected retrieval material.
Pack complete required evidence ranges. Do not cut a constraint or non-goal merely to reach the ceiling.
If mandatory context cannot fit, return an explicit size failure for decomposition or a reviewed scope decision.
Preserve references to omitted material and keep the full authorized source retrievable.
Evaluate ranking and final packet coverage separately so packing cannot conceal lost evidence.

These are initial profile defaults. Changing them records a new profile and reruns the relevant checks without changing held-out labels to fit results.
They do not authorize a reranker, approximate index, reduced vector dimensions, or a second embedding model.

#### Approved capacity and performance envelope

| Setting | Approved initial ceiling or target | Measurement condition |
|---|---|---|
| Eligible dense corpus | 100,000 vectors per query scope | Include the applicable baseline and feature overlay after access filtering and duplicate handling. |
| Concurrent knowledge queries | 2 globally | Keep the existing single active inference batch and fair scheduling. |
| Inference batch | At most 8 inputs and 12,800 formatted tokens | Each input still obeys the 1,600-token serialized maximum. Smaller batches remain permitted. |
| Knowledge memory budget | 8 GiB attributable working footprint | Include the engine, relevant Rust retrieval memory, index working set, and Metal allocations using a documented method. |
| Warm request latency | p95 at most 2 seconds and p99 at most 5 seconds | Model and active index are resident. Include authorization, queue time, query embedding, search, fusion, and packet assembly. |
| Cold engine readiness | At most 120 seconds | All admitted model and runtime files are local. Start the clock when the host accepts the cold-readiness request, before validation or process startup. Stop only after the adapter checks the qualified local readiness probe and exact endpoint/profile identity. Include queueing, startup, authentication, loading, and probe execution. Missing files, unadmitted downloads, failed checks, or a lost process fail readiness. |

Cold readiness uses the [candidate artifact and executable profile](#approved-candidate-artifact-and-executable-profile)
and [candidate request and access integration](#approved-candidate-request-and-access-integration).
Separate [embedding engine provisioning](#embedding-engine-provisioning-boundary) admits required model and runtime files before execution.
Provisioning time has its own recorded operation. It cannot hide a missing runtime file from the readiness result.

A process restart starts a new measured readiness attempt within the existing restart and elapsed budgets.
It does not restart the run's allowance.

At 100,000 vectors, 768 FP32 components require 307,200,000 bytes before metadata, indexes, or additional generations.
This storage calculation does not predict inference footprint or total service memory.
The 8 GiB figure is a qualification and admission budget, not a claimed kernel-enforced unified-memory limit.
The eventual measurement method must avoid double counting shared allocations or ignoring Metal memory because it is absent from a narrow process metric.

Use at least 20 warm-up requests and 200 measured requests for each capacity profile.
Compute percentiles by the nearest-rank convention and report all samples with workload and hardware identity.
For the main latency run, keep model and index resident but exclude full-response and query-embedding cache hits.
Report cached behavior separately. Also report contention with two queries and an active indexing batch.
The service may reduce an indexing batch within its approved ceiling to preserve query scheduling.
It cannot silently shorten inputs, omit dense retrieval, or change precision to meet latency.

Full rebuild and incremental indexing reports include source counts, token counts, throughput, peak footprint, storage growth, and interruption recovery.
Their finite deadlines come from the admitted workload profile before execution. The design makes no unmeasured rebuild-speed claim.
Larger corpora or exhausted resource budgets produce a capacity result before a partial search masquerades as complete.
They require a reviewed profile change or architectural decision, not an automatic ANN index.

#### Qualification and future file inventory

Run deterministic fixture checks first, then the reference-engine and supported-host performance checks during a separately authorized implementation phase.
An explicitly admitted workload corpus needs a recorded quality and capacity result before claiming that profile ready.
It also requires the [matched reviewed evaluation](#retrieval-evaluation-review-and-publication-v1) and both passing Q-03 cases before profile promotion.
qualified_results retains reviewed passing QualificationCase references only. The matching normalized evaluation is a separate promotion guard.
Do not repeat manual corpus curation for every feature. Reuse its accepted profile while checking current source, access, and generation invariants.
Changes to model, tokenizer, chunking, fusion, packing, or supported corpus boundaries trigger the relevant versioned evaluation again.
Keep failed reports and previous profiles so a regression cannot disappear through a relabeling exercise.

| Planned target | Action | Rationale |
|---|---|---|
| `schemas/retrieval-evaluation-v1.schema.json` | Create | Define corpus versions, judgment and measurement payloads, review coverage, exact evaluation bindings, metrics, samples, and qualification outcomes. |
| `tests/fixtures/knowledge/judgments.jsonl` | Create | Bind queries to independently reviewed source-unit grades and required ranges. |
| `tests/fixtures/knowledge/evaluation-profile.json` | Create | Record approved limits, ranking defaults, category gates, partition identities, and measurement conditions. |
| `tests/retrieval_acceptance.rs` | Create | Check reviewed judgments, ordered publication, reference equality, metrics, packing, exact absence, baseline comparison, and invariant failures. |
| `tests/retrieval_capacity.rs` | Create | Exercise admitted corpus capacity, concurrency, latency, memory accounting, retained raw evidence, and explicit capacity failures. |
| `docs/retrieval-qualification.md` | Create | Explain frozen judgment review, acyclic evaluation publication, fixture and workload evidence, metric limits, privacy, retesting, and failed-target decisions. |

Existing planned corpus, query, expected-result, reference-vector, and conformance targets must align with the approved profile.
D-22A resolves frontend assets, and D-23A resolves dependency reuse. P-11 records the approved implementation inventory. Compatibility qualification remains required.
D-20A and D-21A resolve parser lifecycle and the broker adapter design. Their evidence gates remain open.

#### Additional planned retrieval files

These targets extend the allocated embedding implementation. Their exact P-11 paths remain authoritative.
The [unified target list](#unified-target-list) resolves the Rust basenames to the selected knowledge package.

| Planned target | Action | Rationale |
|---|---|---|
| `schemas/chunk-manifest-v1.schema.json` | Create | Define source spans, extraction method, token counts, coverage outcomes, and formatted input identities. |
| `schemas/retrieval-generation-v1.schema.json` | Create | Define source and access partitions, model profile, derived artifact identity, publication, and rollback references. |
| `chunking.rs`, within the knowledge module | Create | Apply structural boundaries, token budgets, overlap rules, and explicit fallback outcomes. |
| `retrieval.rs`, within the knowledge module | Create | Apply authorized scope, exact lookups, BM25 ordering, exact vector scoring, RRF, and result deduplication. |
| `index_generation.rs`, within the knowledge module | Create | Build, check, publish, select, retain, and restore immutable retrieval generations. |
| `tests/chunking.rs` | Create | Cover oversized symbols, constraints, headings, tables, Unicode, parser errors, unsupported files, and deterministic identities. |
| `tests/retrieval.rs` | Create | Cover exact matches, fused rank behavior, denied sources, stale data, duplicate chunks, ties, and resource limits. |
| `tests/index_generation.rs` | Create | Cover interrupted builds, concurrent queries, generation changes, rollback, deletion, and immediate access revocation. |
| `docs/knowledge-service.md` | Create | Explain ingestion, coverage, queries, source provenance, permissions, profile changes, and rebuild operations. |

### P-10: approved application interface and host lifecycle

The author approved the browser-interface and host-lifecycle recommendations alongside chunking and MLX integration.
This decision does not select a frontend framework or install an operating system service.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-10A: Local browser interface | The Rust service serves a local authenticated interface and typed control API. The browser shows durable service state. | Reuses the existing service lifecycle and avoids a desktop wrapper. Requires browser security and asset packaging. | Required native integration or operating requirements cannot fit the browser interface. |
| D-10B: Native desktop client | A native client communicates with the same trusted service through its authorized API. | Can integrate with desktop behavior. Adds another application, packaging, and update lifecycle. | Client maintenance or platform coupling exceeds v1 scope. |
| D-10C: Desktop webview wrapper | Package the local interface in a desktop webview with tightly limited service integration. | Adds a dedicated window and packaging. Also adds a webview bridge and desktop update surface. | A privileged generic bridge defeats the service authority model or packaging exceeds v1 scope. |

**Author decision:** Use D-10A with a local-only operator interface and no general host command surface.
The service remains the sole source of execution state.
Closing the browser does not cancel runs, discard events, or remove feature environments.
D-22A selects the frontend framework and asset approach. P-11 defines its file allocation. Q-00 records exact build pins.

The approved interface scope contains:

- A feature list showing progress, blockers, runtime state, and cleanup state.
- A feature detail view connecting requirements, tasks, agents, source candidates, and verification.
- A durable timeline with expandable logs, conflict packets, reviews, and operation receipts.
- A capability view showing permitted resources and usage without credential values.
- An exception view with the exact blocked decision, evidence, and permitted recovery actions.
- Explicit controls for admission, pause, resume, cancellation, authorized amendments, and preservation checks.

Routine task dispatch, checks, review, recovery, and authorized integration need no repeated UI confirmation.
Changes outside the approved permission envelope cannot become automatic merely because the interface can show them.
Operator authorization uses a separate principal and session from a worker feature grant.

Use server-sent events for service-to-browser progress and typed HTTP commands for operator actions.
Each event refers to a durable sequence position. Reconnection requests the missing range or a current snapshot when retention requires it.
Transport delivery does not acknowledge completion of an operator command.
Command receipts identify their durable operation and resulting state.

The browser EventSource standard supports event streams and reconnection with a last-event identifier.
Application replay and state reconciliation still need the service's own sequence and snapshot contract.
[Server-sent events standard](https://html.spec.whatwg.org/multipage/server-sent-events.html).

The operator endpoint binds locally and requires authentication.
Origin, Host, session, and request-forgery checks must protect state-changing operations.
Being bound to loopback does not establish authorization by itself.
Worker logs, source text, and retrieved content render as untrusted data rather than executable markup.
The interface must not execute returned commands, arbitrary file URLs, or repository-supplied links automatically.

For the initial macOS host, use a per-user `launchd` agent to supervise the trusted Rust service independently of the browser.
The service supervises its MLX engine and reconciles feature runtimes through the approved backend.
Installation, start-on-login behavior, updates, and removal need explicit operator commands and receipts.
The design does not authorize installing that agent during drafting.

Apple documents per-user `launchd` agents as processes tied to a logged-in user.
The v1 service therefore resumes when its user session and required runtimes are available.
It does not promise execution while the host sleeps, is off, or lacks the required user session.
[Apple user-agent lifecycle](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html).

The eventual verification must close and reopen the browser during active work, restart the service, restore event position, and reject stale controls.
It must also test authentication, cross-origin requests, hostile log content, duplicate commands, and service unavailability.
P-11 records selected UI assets, platform configuration, and Rust API targets. Unlisted tracked additions require an inventory amendment.

The author approved structure-aware chunking, the maintained-engine integration approach, and the local browser interface with its independent host lifecycle.
The author approved the 800/1,600/128 token settings as evaluation defaults, subject to recorded corpus results and explicit profile revisions.
D-14A, D-15A, D-19A, D-22A, and P-11 define authentication, libraries, targets, frontend scope, and file allocation. Qualification remains future work.
The approved retrieval architecture and MLX numerical profile remain unchanged.

#### Approved frontend design

D-10A selects a local browser interface. D-14A selects its operator pairing and session model.
The author approved D-22A: Askama templates, small bundled browser modules, CSS, and development-only Playwright tests.
D-22B remains unselected. Exact dependency pins and browser qualification remain open.
The frontend must preserve service authority and remain usable after browser or service interruption.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-22A: Rust-rendered pages and small browser modules | Render escaped HTML through Askama. Bundle plain JavaScript ES modules and CSS with the Rust service. Use the existing typed API and SSE contract. | Avoids a frontend framework and production Node server. Requires explicit DOM updates, form state, event reconciliation, and accessibility work. | Required interaction becomes too complex to maintain safely without a client framework or cannot satisfy the recovery and accessibility tests. |
| D-22B: Static React and TypeScript client | Build a static client application and serve its packaged assets from the same Rust service. Keep all authorization and state transitions in Rust. | Supplies component and client-state tools for richer interactions. Adds a frontend dependency tree, build chain, and client-state reconciliation surface. The Rust service serves production assets without a Node server. | The build, dependency, or interaction cost exceeds v1 scope, or client state becomes an alternative authority source. |

**Author decision:** Use D-22A for the approved dashboard, timeline, traceability, and amendment workflows.
The strongest counterargument is growing interaction complexity. Repeated partial updates and interdependent forms can become harder to maintain than framework components.
Keep v1 interactions bounded and test their recovery behavior. Reconsider the framework choice if that scope expands materially.
The approval selects the frontend design. It does not authorize creating frontend files, installing dependencies, or running browser tests.

Askama documents HTML escaping for HTML templates.
That mechanism does not check URL destinations, authorize an object, or make unsafe browser DOM updates safe.
[Askama HTML escaping](https://askama.rs/en/stable/template_syntax.html#html-escaping).

#### Approved v1 screens and interactions

Use a feature list and feature detail page with bounded panels rather than a separate application for each internal service.

| Surface | Required information and controls |
|---|---|
| Feature list | Execution state, current milestone, blockers, resource use, last durable update, and cleanup state. |
| Feature detail | Requirement-to-task-to-evidence links, active agents, source and environment identities, and integration state. |
| Timeline | Chat-like chronological events with expandable task summaries, review results, conflict packets, and operation receipts. Page large logs explicitly. |
| Permissions and budgets | Admitted operations, targets, expiry, consumption, and remaining limits. Never show credential values. |
| Blocker and amendment panels | Exact blocked condition, proposed change, affected requirements and authority, review, revisions, and the permitted operator response. |
| Lifecycle controls | The already approved admission, pause, resume, cancel, preservation, and recovery commands, each bound to current service state. |

The timeline shows agent activity. It does not add an unrestricted conversational command channel into the host.
Source and evidence views use escaped text and service-built routes for authorized object identifiers.
Do not accept arbitrary host paths, file URLs, repository HTML, or caller-selected remote destinations as view targets.
A graph traceability table is sufficient for v1. An editable graph canvas, general terminal, and arbitrary artifact renderer remain outside D-22A.

#### Approved rendering and command contract

Render initial pages from authorized service projections with their state revisions and event cursor.
Use packaged templates only. Repository files cannot supply templates, scripts, styles, or service route definitions.
Embed or explicitly allowlist the packaged asset paths. Never expose a generic filesystem directory through the asset handler.
The approved browser assets need no runtime CDN, remote font, or production Node process.

Use one authenticated same-origin EventSource per browser tab to carry its authorized event subscriptions.
Include event identifiers, feature identity, authority epoch, and relevant revisions in the application event envelope.
The service checks authorization and redacts event fields before publication to that session.
An event cursor provides replay position, not access permission.

On connection loss, show stale state and disable controls that require current revisions until the service reconciles them.
On reconnection, replay after the last durable cursor or return an explicit snapshot-required outcome.
A snapshot includes its own cursor and revisions. Subscribe after that cursor without a snapshot-to-stream gap.
Ignore duplicate events, detect missing sequence ranges, and reject events from an obsolete service epoch.
Define sequence continuity within the authorized subscription. Filtered events must not appear as transport gaps or reveal hidden activity.
Bound the DOM history and pending event queue. Overflow requires a new snapshot rather than unbounded browser memory.

EventSource provides reconnect behavior and last-event identifiers. Durable retention, authorized replay, and snapshot consistency remain Spec Relay contracts.
[Server-sent events standard](https://html.spec.whatwg.org/multipage/server-sent-events.html).

Commands carry a unique operation identifier, expected state revisions, and the exact proposal digest where approval requires one.
The service checks current operator authority, CSRF protection, revisions, policy, and command-specific requirements before committing a transition.
Return a durable receipt or explicit pending, conflict, or rejected outcome.
A lost response requires an authenticated receipt lookup. The browser must not submit a new side effect merely because a spinner timed out.
Local pending indicators cannot report success before the service records the corresponding result.

Session expiry closes the event stream and disables operator commands until pairing establishes a new session.
It does not cancel previously admitted feature execution. SSE traffic and polling do not extend the operator idle deadline.
After reauthentication or browser reopening, reconstruct state from the service rather than saved browser authority.

#### Approved browser security and accessibility checks

Keep D-14A HTTPS, exact Host and Origin checks, CSRF protection, and secure host-only session cookies.
Render untrusted dynamic content through text-only DOM APIs. Do not use untrusted `innerHTML`, template `safe` filters, or inline event handlers.
Service-built links still need object authorization on every request. Escaping a link label does not authorize its destination.

Define a restrictive Content Security Policy in the final HTTP contract.
It must restrict scripts, styles, connections, forms, framing, objects, and base URLs to the intended local application behavior.
Forbid inline scripts and dynamic code evaluation. Add content-type and referrer protections with explicit asset MIME types.
Use no service worker, browser-stored credential, or persistent browser cache for confidential API results.
Confidential HTML, events, and command responses use no-store caching policy.
Clear sensitive rendered state on logout or session rejection. Do not claim forensic removal from browser or operating system memory.

Use semantic HTML, labeled forms, keyboard navigation, visible focus, and status text independent of color.
Keep focus stable during event updates. Announce important state changes without reading every streamed log line aloud.
Paginate long logs and offer explicit expansion. Preserve escaped source whitespace without executing its contents.
Test ordinary page navigation, narrow layouts, command conflicts, expired sessions, and recovery with keyboard-only interaction.

#### Approved browser qualification and future targets

Use Rust route and projection tests for authorization, escaping, headers, typed receipts, and snapshot sequencing.
Add a separate development-only Playwright package for interaction and interruption tests, initially using its pinned Chromium build.
Node and Playwright are development-only test dependencies. They do not become production services or embedding dependencies.
Exercise real pairing through the test service's local CLI channel. Do not add a production bypass cookie or test-only authentication endpoint.

The test-local certificate authority and service state must remain separate from a real operator installation.
Browser automation must not capture real pairing secrets or production artifacts into traces, videos, screenshots, or reports.
Failure artifacts need an explicit redaction and retention contract.
Automated tests must cover hostile log content, session expiry, duplicate clicks, lost command responses, stale amendments, replay gaps, and service restart.

Playwright supplies browser-specific builds and does not operate the branded Safari application.
Its WebKit tests do not establish Safari certificate trust, operator pairing, or an actual supported macOS browser profile.
[Playwright browser support](https://playwright.dev/docs/browsers).
Each advertised operator browser needs separate trust and pairing qualification on the supported macOS tuple.
Ignoring certificate errors cannot count as passing that qualification.
Exact advertised browser versions and the test dependency pins belong in the compatibility and packaging milestone.

The following future implementation targets use the approved P-11 allocation.
The [unified target list](#unified-target-list) resolves basenames and existing-target actions. New tracked files require an inventory amendment.

| Planned target | Action | Rationale |
|---|---|---|
| `operator_views.rs` | Create | Authorize and render browser projections and allowlisted packaged assets. |
| `schemas/operator-view-v1.schema.json` | Create | Define view identities, event envelopes, snapshot cursors, revisions, and command outcome projections. |
| `templates/base.html`, `templates/login.html` | Create | Define the escaped page shell and D-14A pairing forms. |
| `templates/features.html`, `templates/feature.html` | Create | Show feature summaries, traceability, timeline, capabilities, and blockers. |
| `templates/amendment.html` | Create | Show exact amendment contents, revisions, review, and explicit operator action. |
| `assets/app.css`, `assets/app.js` | Create | Provide local styling, accessible controls, and bounded page initialization. |
| `assets/events.js`, `assets/commands.js` | Create | Reconcile authenticated events and durable command receipts without adding browser authority. |
| `tests/operator_ui.rs` | Create | Check route security, escaping, snapshots, asset restrictions, and command projections. |
| `tests/browser/package.json`, `tests/browser/package-lock.json` | Create | Pin the development-only browser test dependency and its exact install inputs. |
| `tests/browser/playwright.config.js` | Create | Define isolated test state, browser pins, service startup, trust setup, and redacted failure artifacts. |
| `tests/browser/operator.spec.js`, `tests/browser/recovery.spec.js` | Create | Exercise pairing, permissions, amendments, hostile content, replay, and interruption behavior. |
| `docs/operator-interface.md` | Create | Explain operation receipts, stale views, pairing, browser qualification, and accessible recovery controls. |


### P-07: approved graph contracts and amendment authority

The author approved D-12A for v1 and requested continued planning without implementation.
These contracts apply the intent, plan, and observation views within the selected SQLite and artifact architecture.
The design introduces no separate graph database or new retrieval authority.
The graph records traceability and decisions. It does not establish semantic correctness through node counts, links, or similarity scores.
V1 needs a requirement and execution graph, not an exhaustive semantic model of every code symbol.
Source spans and interface references connect it to code without requiring complete program analysis.

#### Amendment authority options

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-12A: Operator-controlled intent, autonomous planning | Pin approved intent and authority. Let the orchestrator revise tasks within that envelope, with independent review for material plan changes. Only an authenticated operator approves intent amendments. | Allows routine autonomous execution without letting agents weaken success criteria. Ambiguous requirements can still require operator input. | The specification leaves essential behavior undecided or review cannot distinguish a plan change from an intent change. |
| D-12B: Operator approval for every plan revision | Apply D-12A intent protection and require operator approval for task decomposition and replanning as well. | Provides direct oversight of each plan. Adds interruptions for routine task changes and limits continuous execution. | The operator cannot respond at the rate execution needs. |
| D-12C: Preapproved requirement variants | Let the runbook enumerate exact alternative intent variants, their activation conditions, and unchanged authority limits. The orchestrator may activate a permitted variant after independent review. | Can handle anticipated choices autonomously. Adds variant interactions, coverage rules, and more complex admission checks. | A needed choice is absent, conditions conflict, or an agent attempts to invent a new variant during execution. |

**Author decision:** Use D-12A for v1. D-12B and D-12C remain unselected alternatives.
Permit autonomous replanning, but require operator approval for changes to requirements, acceptance criteria, constraints, or non-goals.
Permissions, budgets, model escalation authority, and delivery authority retain their existing operator-controlled policy boundaries.
D-12A does not require operator approval for every implementation detail, task split, or conflict repair.
The author approved the graph amendment policy, not implementation or permission to amend this design's approved intent autonomously.

#### Approved graph records and storage contract

SQLite holds typed records, relationships, revision pointers, and durable transition events.
Large source packets, review reports, and canonical intent documents remain immutable artifacts referenced by those records.
Each feature has its own graph revision. Shared staging contracts retain their pinned repository and accepted baseline identities.
This avoids a global graph revision that unnecessarily invalidates unrelated features.

| Record family | Required content | Source of authority |
|---|---|---|
| Intent | Stable requirement, acceptance, constraint, non-goal, and decision identifiers, canonical text references, revision, and approval receipt. | Authenticated operator approval of an exact intent artifact. |
| Plan | Task identities, requirement mappings, dependencies, permitted scope, interface contracts, reservation references, and expected checks. | A service-accepted plan transition within approved intent and policy. |
| Observation | Source proposal, checkpoint, discovery, check result, review, integration candidate, and delivery receipt references. | Recorded provenance and evidence, with explicit acceptance status. |
| Drift finding | Trigger, exact input identities, claimed mismatch, severity, affected tasks, supporting evidence, and disposition. | Mechanical rule result or attributed semantic review. A finding alone does not amend intent. |
| Amendment | Base intent and policy revisions, exact proposed changes, rationale, impact set, review, operator decision, and resulting revision. | A checked operator decision for that exact proposal. |

Stable logical identifiers survive wording or task revisions. Immutable revision digests identify the exact contents of each version.
A digest proves content identity, not authority or absence of overlapping work.
The reservation ledger remains the source of ownership. Graph links reference its records rather than granting ownership independently.
Agent findings and RAG results enter as attributed proposals. Retrieval cannot promote them into approved intent or accepted staging facts.

Each mutable transition identifies its operation, feature, expected graph revision, authority epoch, actor attribution, and exact changed records.
It also identifies the applicable intent, policy, source, environment, and input artifacts.
The service checks current authority and expected revisions when committing the transition.
The transition, durable event, and idempotent result use the existing SQLite transaction contract.
Referenced artifacts must already satisfy durable publication requirements before the service acknowledges their references.

Typed relationships include task-to-requirement support, acceptance-to-requirement coverage, task dependencies, evidence bindings, supersession, and contradiction claims.
The active task dependency graph must be acyclic. Other relationship types need not form an acyclic graph.
Evidence references cannot become proof merely because an agent adds a coverage relationship.
Supersession preserves the original record and its reasons. A rejected proposal remains available in the audit history.
Projected active views may hide superseded work by default, but the interface must show that history on request.

#### Approved autonomous planning boundary

| Change | Autonomous handling under D-12A | Boundary or required escalation |
|---|---|---|
| Split, combine, or reorder tasks | Record the changed plan, requirement mappings, and dependency checks. Routine changes can pass mechanical checks without a new operator gate. | No lost acceptance coverage, conflicting reservation, cyclic dependency, or exceeded budget. |
| Repair a conflict or replace an unsuccessful approach | Preserve earlier proposals and record the new candidate and rationale. | Existing source, authority, review, and retry limits still apply. |
| Add tests, helpers, or implementation files | Link the addition to approved behavior and check the runbook's scope and dependency envelope. | New behavior or an unapproved resource is an amendment or policy request. |
| Change a task's reserved paths or interfaces | Request an atomic reservation update and independent review when the change is material. | The graph cannot override another assignment or broaden repository authority. |
| Select a dependency, public interface, or schema approach | Use only choices within the approved implementation and runbook envelope, with material-change review. | An unapproved dependency or incompatible interface requires a decision. Database schema execution retains the trusted coordinator boundary. |
| Weaken a test, drop acceptance, or redefine success | Record an amendment proposal and preserve the failing evidence. | The orchestrator cannot approve its own relaxation of intent. |
| Change requirements, constraints, or non-goals | Prepare an exact amendment proposal and pause dependent work. | Only the authenticated operator can approve the new intent revision. |
| Increase permissions, spending, model authority, or delivery scope | Create a policy request separate from any intent proposal. | Intent approval alone does not grant new execution authority. |

A discovery can clarify a task plan without changing the approved product behavior.
If the proposed clarification changes the meaning of a normative clause, treat it as an intent amendment.
Uncertain classification pauses the affected transition and requests a decision. It does not silently broaden the interpretation.
Independent tasks can continue when the coordinator establishes that their inputs and authority remain valid.

Material plan changes include new architectural components, changed public contracts, new schema assumptions, and scope changes that affect another task.
Changing expected acceptance checks or removing a requirement mapping also requires material-change review.
An independent Luna reviewer checks material changes against the approved intent and exact proposed plan.
The reviewer must not be the agent that authored the change. The established explicit escalation policy remains applicable.
Routine implementation details still receive the existing proposal and final review gates.

Reviewer identity provides workflow independence under the approved shared feature boundary.
It does not establish tamper-resistant isolation between agents inside that container.
The trusted service enforces operator-only amendments independently of agent labels or review prose.
A worker cannot gain operator authority by submitting an approval-shaped message.

#### Approved drift checks and context packets

Drift checks run at initial plan acceptance, material replanning, scope extension, proposal submission, integration preparation, and final acceptance.
An intent, policy, or relevant environment change also schedules affected checks before dependent work resumes.

Mechanical checks cover missing requirement mappings, invalid references, dependency cycles, scope violations, stale evidence, and missing review or authority.
They reject invalid service transitions without deleting the underlying proposal.
Semantic review checks behavior against acceptance criteria and whether added complexity serves approved intent.
It must cite the normative clause, exact candidate, and supporting evidence for each claimed mismatch.
A review that cannot establish alignment reports insufficient evidence rather than a fabricated pass or a new requirement.

Each task packet includes the pinned intent revision, relevant requirements, applicable constraints and non-goals, assigned scope, interfaces, and expected checks.
It also includes current dependencies, selected source and environment identities, known findings, and references to the canonical intent.
The full authorized intent remains retrievable. A smaller packet is a task aid rather than a replacement specification.
The coordinator records packet identity and relevant input references so it can detect stale assignments.
Unrelated graph activity need not invalidate evidence when all bound inputs remain unchanged.
If impact analysis cannot establish independence, it conservatively schedules revalidation.

Graph growth, file count, token use, repeated revisions, and new abstractions can trigger review.
They cannot independently reject work or authorize automatic removal of source, findings, or tests.
In v1, do not use a numeric graph-size threshold as an automatic correctness gate.
Use the declared resource ceilings to bound processing, with an explicit incomplete result when a graph query exceeds them.

| Finding | Approved disposition | Resume condition |
|---|---|---|
| Missing traceability or stale context | Refresh the packet or repair the plan without changing intent. | Current mappings and inputs pass the required checks. |
| Behavior conflicts with approved intent | Return the exact mismatch for rework and preserve the candidate. | A new candidate satisfies current checks and independent review. |
| Complexity lacks an evident requirement | Request a cited justification or a simpler candidate. | Independent review resolves the finding using approved intent. |
| Specification ambiguity or incompatible requirements | Preserve an amendment proposal and block dependent work. | An operator decision supplies a consistent intent revision. |
| Unsupported review claim or disagreement | Record the disputed finding and request a bounded independent reassessment. | The disposition identifies evidence and authority within D-11A limits. |

Reassessment consumes the existing run and task budgets. It does not create an unlimited review loop.
An orchestrator cannot dismiss a blocking independent finding merely by relabeling it advisory.
Unresolved material disagreement blocks the affected integration or requests an operator decision.
Neither a negative reviewer opinion nor an operator amendment removes prior acknowledged work.

#### Approved intent amendment lifecycle

1. Preserve the proposed intent artifact and its exact difference from the current approved revision.
2. Record the rationale, affected requirements, tasks, evidence, source candidates, and any separate policy request.
3. Pause affected dispatch and integration. Reconcile active operations without assuming that cancellation reverses external effects.
4. Require a completed independent impact review of the exact proposal and current intent.
5. Present the exact changes and consequences through the authenticated operator interface.
6. Accept approval, rejection, or a revision request only for that proposal and its expected base revisions.
7. Commit an approved intent revision, decision receipt, invalidation set, and affected task transitions atomically.
8. Refresh affected packets, reservations, and checks before their work resumes.

An amendment proposal can be pending, under review, awaiting operator decision, approved, rejected, or superseded.
Only a committed approval changes the active intent pointer.
A stale approval returns a conflict and requires a new impact assessment. It cannot silently apply to a different proposal.
Duplicate approval requests return the recorded decision. A conflicting reuse of an operation identifier fails.

The feature token cannot call the operator approval operation.
Operator authorization binds the exact proposal digest and its base intent and policy revisions.
Approval content, logs, and source text remain untrusted data until the service checks the operator session and command.
The service stores a receipt with actor identity, decision, reasons, and resulting revision.
Explicit policy changes use their own authorization transition and fence obsolete grants before new authority becomes usable.

By default, an intent change invalidates affected acceptance and review conclusions.
Preserved source and raw check artifacts remain available, but old conclusions cannot count for the new intent without an explicit revalidation record.
Unknown impact invalidates dependent acceptance rather than assuming compatibility.
Rejected amendments leave current intent unchanged. Superseded proposals remain in the audit history.
An already completed feature needs a new execution for changed intent, rather than rewriting its historical completion record.

#### Planned service operations and future targets

These names describe logical contracts. They do not select a public wire schema or create implementation files.

| Operation | Request and result contract | Authority boundary |
|---|---|---|
| Read task context | Request a task and expected input identities. Return a bounded packet, graph revision, and source references. | Current feature scope and knowledge access filters apply. |
| Propose plan revision | Submit exact changes, rationale, requirement mappings, and expected revisions. Return mechanical results and required review. | Proposing a change does not grant a reservation or commit it. |
| Accept plan revision | Check scope, reservations, relevant review, budgets, and expected revisions. Commit the plan and transition receipt. | Trusted service checks the approved intent and policy envelope. |
| Record drift assessment | Submit rule results or attributed review with exact input references and findings. Return recorded findings and required disposition. | Agent assertions cannot rewrite authoritative records. |
| Propose intent amendment | Preserve an exact proposed intent artifact, base revisions, impact assessment, and review references. | A feature may propose, but cannot approve. |
| Decide intent amendment | Submit an operator decision bound to the proposal digest and expected bases. Return its durable receipt or conflict. | Separate authenticated operator principal only. |

| Planned target | Action | Rationale |
|---|---|---|
| `schemas/intent-revision-v1.schema.json` | Create | Define immutable normative intent, stable identifiers, artifact identity, and approval provenance. |
| `schemas/graph-transition-v1.schema.json` | Create | Define typed changes, expected revisions, relationships, findings, and durable transition results. |
| `schemas/intent-amendment-v1.schema.json` | Create | Define exact differences, affected inputs, review, operator decisions, and amendment lifecycle. |
| `graph_records.rs`, within the coordination module | Create | Store typed graph records and checked relationships using existing SQLite and artifact contracts. |
| `plan_revision.rs`, within the coordination module | Create | Check autonomous plan revisions against intent, reservations, budgets, and required reviews. |
| `drift_review.rs`, within the coordination module | Create | Build bounded review packets, bind findings to exact inputs, and enforce dispositions. |
| `intent_amendment.rs`, within the coordination module | Create | Apply operator-only intent transitions and preserve decisions, invalidation, and supersession. |
| `tests/graph_records.rs` | Create | Cover typed edges, dependency cycles, concurrent changes, deterministic identities, and provenance boundaries. |
| `tests/drift_review.rs` | Create | Cover missing coverage, semantic disagreement, stale context, scope expansion, and legitimate graph growth. |
| `tests/intent_amendment.rs` | Create | Cover unauthorized approval, stale or duplicate decisions, revalidation, interrupted commits, and changed policy. |
| `tests/fixtures/graph/scenarios.jsonl` | Create | Record intent, plan, source, and finding cases with explicit expected dispositions. |
| `docs/graph-governance.md` | Create | Explain autonomous replanning, operator amendments, evidence history, and blocked work recovery. |

P-11 assigns the approved Rust, integration, UI-asset, and validation targets.
These basenames identify components within the selected modular service. P-11 supplies their exact file allocation.

#### Planned graph acceptance cases

| Scenario | Required result |
|---|---|
| A task gains tests and helpers that support an existing acceptance criterion | Accept within scope after applicable checks. Extra nodes alone do not count as drift. |
| A worker links its output to a requirement without behavioral evidence | Preserve the proposal and reject the claimed coverage. |
| A failing criterion prompts an agent to relax the specification | Record a proposed amendment. Keep current intent active and block dependent acceptance. |
| A routine task split preserves scope, behavior, and coverage | Allow autonomous replanning without operator interruption. |
| Two plan changes claim overlapping resources | Grant no conflicting ownership. Return current reservation and revision context. |
| Source content or a feature grant impersonates an operator approval | Reject the decision and retain the attempted transition for audit. |
| An operator approves a proposal after its base intent changes | Return a conflict. Do not apply stale approval to the new intent. |
| A service stops during amendment commit or loses its reply | Recover either the original state or the complete committed transition and return a consistent receipt. |
| An accepted amendment affects a running task and a completed check | Fence affected transitions, preserve outputs, and require current-context revalidation before acceptance. |
| A reviewer repeatedly disputes a plan without sufficient evidence | Preserve disagreement and apply bounded reassessment, then block or request an operator decision. |

This proposal grants no permission to change the current design's approved requirements during drafting.
The approved graph policy grants no implementation authority.

### P-08, P-09, and P-11: approved operating policy and migration

The author approved D-11A for v1 and requested continued planning without implementation.
This selection approves the operating-policy and migration contracts below, including their initial numeric limits.
It does not grant implementation, installation, publication, or deletion authority.
The main unresolved trade-off is autonomy versus bounded resource use and recovery cost.
The reported 128 GB host memory does not establish suitable CPU, inference, or database concurrency.

#### Operating profiles and author selection

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-11A: Bounded concurrent execution | Use the explicit initial limits below, fair queues, finite run budgets, reviewed delivery, and a separate v1 state root. | Supports concurrent features with predictable ceilings. Initial limits need measurements and can leave resources unused. | Required throughput or resource isolation cannot meet the declared evaluation targets. |
| D-11B: Serialized execution | Use the same authority, preservation, and migration rules, but admit one feature and one task at a time. | Reduces scheduler contention and test interference. Delays independent work and limits the intended multi-feature workflow. | Feature latency makes sequential execution unsuitable. |
| D-11C: Adaptive execution within declared limits | Use the same authority and migration rules, but vary active work using measured host pressure below operator-approved ceilings. | Can improve utilization. Adds controller behavior, measurement requirements, and more recovery cases. | Pressure measurement or controller instability prevents reproducible bounded operation. |

**Author decision:** Use D-11A for v1. D-11B and D-11C remain unselected alternatives.
Collect evidence before proposing adaptive concurrency or higher limits.

#### Approved initial concurrency and admission contract

These are configurable starting ceilings, not measured capacity claims or permanent hardware limits.
The admission policy may lower them. Raising them requires an explicit operator policy revision.

| Resource | Initial ceiling | Enforcement rule |
|---|---|---|
| Active feature environments | 3 globally | Queue additional features without creating unrestricted replacement environments. |
| Active implementation task attempts | 2 per feature | Each attempt retains its private source snapshot and reservation. |
| Upstream model requests | 6 globally | Count orchestrator, coding, review, repair, and escalation requests together. |
| Check jobs | 2 globally | Apply resource limits and serialize incompatible database mutation phases. |
| Embedding batches | 1 globally | Queue and batch within the approved profile and request limits. |
| Integration candidates | 1 active candidate per feature | Check the exact combined candidate before the conditional source update. |
| Mutating database test phases | 1 per feature database | Exclude incompatible readers and reset only declared disposable fixtures. |

A task assignment does not reserve a continuously occupied model request slot.
Fair dispatch gives runnable features and review work bounded opportunities without bypassing resource ceilings.
An orchestrator must release its request slot before waiting for child work.
The scheduler must prevent a waiting parent from consuming capacity that its children require.
Trusted gateways enforce global model request limits. Agent-supplied role labels do not confer quota authority.

Every runbook declares finite spend or token limits, task-attempt limits, external wait deadlines, and check timeouts before admission.
It also declares environment CPU, memory, disk, process, and output ceilings supported by the selected backend.
The admission result records their effective values and the policy revision.
There is no unlimited fallback when a required budget is absent.
Unavailable pricing cannot silently turn a currency ceiling into an unbounded allowance.
Token and request ceilings remain enforceable when currency estimates are incomplete.

Resource exhaustion produces a durable wait or blocker, with preserved work and an explicit resume condition.
It never automatically increases model permissions, switches models, or weakens containment.
Budget increases require operator authority. Preauthorized escalation must still fit the remaining run budget.

#### Approved operating budget configuration

D-11A already requires finite budgets, persisted counters, and explicit authority for increases.
D-26 adds operator-selectable authentication profiles with different billing and entitlement conditions.
The next choice concerns how the operator configures those limits, not whether work has limits.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-27A: Named operator budget profiles | Define versioned installation capacity and reusable run-budget profiles. Each runbook selects an authorized profile and may request lower limits. Admission records all resolved values. | Avoids repeating every limit in every specification. Requires profile versioning, clear effective values, and strict inheritance rules. | A run can inherit an unknown, changed, or unlimited limit, or a profile change silently increases an active run's authority. |
| D-27B: Complete budgets in each runbook | Require every reviewed runbook to state every installation-compatible resource and provider limit directly, without reusable run-budget inheritance. | Keeps each package self-contained. Repeats configuration and increases the chance of inconsistent values across features. | Required values remain missing or stale, or repeated configuration becomes impractical for ordinary admissions. |

**Author decision:** Use D-27A with explicit resolved budgets in each admission receipt.
The strongest counterargument is hidden inheritance. Prevent it by freezing profile revisions and showing every effective limit before admission.
Do not ship guessed paid-spend allowances or claim that the reported 128 GB laptop determines suitable task budgets.
D-27B remains unselected. Exact installation and run values remain operator inputs before admission, not guessed spending authority.

#### Approved budget profile and enforcement contract

Operator setup records concrete finite machine capacity and run-budget values before production admission.
The service cannot infer spending permission from available memory, an API key, or subscription sign-in.
Use no unlimited preset or missing-value fallback. Provide documented examples as examples, not active authority.
A profile revision identifies provider compatibility, finite limits, permitted lower overrides, and the operator authorization that created it.

| Scope | Required resolved fields |
|---|---|
| Installation | Feature, task, model, check, and backup concurrency within D-11A. Finite CPU, memory, disk, process, cache, output, and free-space limits for the actual host and backend. |
| Run | Total elapsed deadline, task and retry limits, cumulative external wait, model request and token ceilings, check timeouts, and environment quotas. |
| API profile | Authorized account reference, model routes, request and token limits, and any mandatory currency ceiling with its price assumptions and uncertainty behavior. |
| Subscription profile | Authorized account or workspace reference, model routes, request and token limits, elapsed waits, and entitlement refresh policy. A required credit ceiling needs reliable metering. |
| Preservation | Reserved capacity for checkpoints, control transitions, backup staging, retained evidence, and bounded failure diagnostics. No automatic evidence removal for capacity recovery. |

Retain all previously approved numerical ceilings and retrieval limits. These profiles cannot raise them without the existing operator policy revision.
Resolve installation, provider, run, and task limits conservatively. A child cannot exceed the remaining parent or global allowance.
Unknown required values or incompatible provider policies block admission before the service starts billable or resource-intensive work.
Subscription access cannot imply unlimited execution or a zero-cost API route.

Persist reservations before dispatch and reconcile observed and uncertain usage under the same operation identity.
Count orchestrator work, native children, reviews, retries, repairs, and authorized escalation against the run's aggregate allowance.
A child restart or replacement environment cannot reset its share. A lost provider response retains uncertain usage rather than restoring the full reservation blindly.
A token or monetary ceiling needs qualified pre-dispatch bounds. If the selected provider cannot support a required bound, reject that profile.
State what limits the backend enforces directly and what the host only monitors. A monitor threshold cannot masquerade as a hard resource isolation guarantee.

Exhaustion preserves work and stops the affected dispatch with its exact remaining allowance and permitted resume condition.
Increasing a budget requires a separate authenticated operator amendment. Record old and new limits without resetting prior consumption.
A later profile edit applies to future runs. Existing runs retain their admitted revision unless the operator explicitly revokes or amends it.
UI session expiry does not reduce existing run authority or authorize increases.

P-11 assigns the budget-profile module, schema, admission tests, and operating-budget documentation shown in the [unified target list](#unified-target-list).
Their checks must cover missing values, stale revisions, provider mismatch, concurrent reservation, restart, uncertain usage, exhaustion, and unauthorized increases.

#### Approved retry and progress contract

The coordinator owns the durable operation retry policy.
Its internal scheduler dispatches work only after the coordinator's state-transition function commits the required guards.
SDK, runner, and gateway attempts count toward the same operation budget.
The gateway must not transparently replay non-idempotent requests.
The scheduler can retry a side effect only after its adapter establishes safe repetition or reconciles the existing result.
HTTP defines specific restrictions on automatic retries of non-idempotent requests.
[HTTP retry semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2).

| Condition | Approved response | Terminal boundary |
|---|---|---|
| Retryable read or safely repeatable operation | At most 5 transmission attempts per cycle, with exponential delay and jitter. Respect a longer provider delay. | After exhaustion, persist a cooldown of at least 5 minutes and a scheduled probe. The runbook bounds total cycles and elapsed wait. |
| Recognized invalid request | Permit at most 2 repairs with recorded input changes and preserved intent. | Unrecognized or repeated errors block that operation. Do not resend an identical invalid request indefinitely. |
| Task attempt requiring substantive rework | Permit at most 3 attempts, including any preauthorized escalation. | Preserve all proposals and report the unmet acceptance condition after exhaustion. |
| Expired authentication | Request trusted renewal only within existing grants and deadlines. | Denied renewal records a blocker. The agent receives no upstream secret. |
| Ambiguous external write | Query the adapter's receipt or target state before considering another attempt. | If reconciliation cannot establish the outcome, preserve uncertainty and block dependent transitions. |
| No measurable task progress | After 3 completed orchestration turns without new durable progress, reconcile state and permit one bounded replan. | Another 3 unproductive turns block that task with the evidence and attempted remedies. |

Successful progress means a new accepted checkpoint, resolved dependency, useful check result, or other declared task transition.
Heartbeats, repeated narration, duplicate events, and repeated identical failures do not count as progress.
A long-running check uses its own deadline and progress contract rather than consuming idle orchestration turns.
Every retry stores the attempt count, error class, request identity, next eligible time, deadline, and policy revision.
Restarting the host does not reset these counters or restore an exhausted budget.

Waiting records a known dependency and an automatic resume trigger within the approved deadline.
Blocked records a missing decision, denied authority, exhausted limit, or unresolved invariant.
Independent tasks may continue when their inputs remain valid.
Neither state counts as successful feature completion.

#### Approved delivery and preservation contract

Before admission, the runbook selects branch-only delivery or feature-branch plus staging pull-request delivery.
The usual mode is a checked feature branch and a pull request targeting staging.
It requires explicit repository and pull-request operations in the runbook.
A run cannot silently substitute branch-only delivery when its required pull request operation fails.
Staging merge requires separate explicit runbook authority and current repository checks.
Main and release operations remain outside initial scope.

Final acceptance binds requirements, tests, independent review, source identity, environment identity, and the selected delivery receipt.
A later staging change can invalidate integration readiness without erasing the feature's existing evidence.
The coordinator then creates and checks a new combined candidate under the approved integration protocol.

Container removal requires a durable output inventory, preserved acknowledged work, and an independent restoration check.
Unrecognized files, ignored outputs, unsubmitted proposals, open writers, and uncertain operations prevent destructive cleanup until resolved.
Successful delivery does not imply that cleanup succeeded.
Cleanup retries cannot repeat delivery or restart coding.

For v1, do not automatically remove acknowledged source, specifications, accepted checkpoints, final evidence, or delivery records.
Unresolved preservation archives also remain protected.
Routine unreferenced caches and temporary uploads may expire under a separately declared cache policy.
The complete plan must define those cache ages and exclude every live, retained, or backup-referenced object.
Storage pressure pauses admission before it threatens durable state.
The UI reports retained bytes and unresolved cleanup rather than deleting evidence to recover capacity.

Backups must include a consistent control database, referenced artifacts, required Git objects, and restoration metadata.
The SQLite backup API produces a consistent database snapshot. That alone does not preserve separate Git and artifact dependencies.
[SQLite backup contract](https://www.sqlite.org/backup.html).
The backup operation pins referenced immutable objects until the backup completes or fails explicitly.
Its receipt records the database revision, content manifest, integrity results, and restoration check.
Provider credentials and live bearer tokens do not enter backup content.

Create backups before activation changes and destructive cleanup, plus every 15 minutes while runs are active.
Retain at least 7 completed backup generations, without deleting objects that protected evidence or unresolved work still requires.
A failed scheduled backup raises an operational issue and blocks destructive cleanup until preservation is current.
Acknowledged work must already exist in durable primary storage. The backup interval does not permit losing acknowledged checkpoints during normal restart.
Same-disk backups address some logical recovery failures. They do not protect against loss of that disk.
A disk-loss recovery promise requires an operator-approved secondary destination, encryption policy, and tested restoration target.
D-25B below selects local recovery for v1. External destination and key setup remain deferred under D-25A.

#### Approved local recovery and deferred external backup

D-11A approves durable primary state, consistent restoration sets, scheduled backups, protected retention, and preservation before cleanup.
The author approved D-25B because no external disk is available initially.
D-25A remains the preferred deferred extension. The author clarified that D-24A qualification-first approval remains in force.
These choices concern disaster recovery. They do not change the primary checkpoint acknowledgement boundary.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-25A: Encrypted backup on a separate physical disk | Keep local restoration sets and copy checked generations into an encrypted repository on an operator-registered second disk. Evaluate a pinned restic executable as the external backup engine. | Covers loss of the primary disk when a complete backup and independent recovery key remain available. Adds disk availability, key custody, storage, and backup-tool qualification. | The registered destination, key, consistent generation, or restoration check is unavailable. Do not claim disk-loss protection or permit cleanup that requires it. |
| D-25B: Local recovery only for v1 | Keep checked generations on the primary disk with private permissions and rely on the operator's existing disk protection. Explicitly defer separate-device disaster recovery. | Avoids another disk and backup engine integration. Protects some logical failures but loses all recovery copies if that disk fails. | Recovery from primary disk loss is a v1 requirement, or the operator expects independent encrypted backup without a later extension. |

**Author decision:** Use D-25B now. Defer D-25A because no external disk is available, while preserving an explicit destination-adapter extension.
D-24A remains approved. Deferring external hardware does not defer qualification of the active local restoration path.
Restic and the external encryption, key, and destination workflow below remain future candidates, not v1 installation requirements.
A remote or cloud destination also remains a separate extension.

#### Active v1 local recovery contract

The active backup policy is `local-only`. Report that policy and the shared primary-disk failure domain in operator state and restoration receipts.
Local snapshots support the approved logical recovery cases. They do not establish recovery after loss of the primary disk.
Use owner-restricted directories and files under the private state root, separate from live database, artifact, and Git storage.
The profile relies on the operator's existing disk protection. It does not add application-level backup encryption or assume the operator enabled FileVault.
Do not inspect or change the operator's disk encryption setting during drafting.

Build a complete local restoration set using P-01: a checked SQLite snapshot, required artifact copies, required Git objects, and a versioned manifest.
Do not substitute references to removable live objects for preserved backup content.
The set records its source, environment, schema, event position, unresolved operations, and protected preservation references.
Exclude service-managed credential values, broker password files, Keychain exports, and certificate private keys.
The ordinary manifest stores public credential references only. Sensitive application content still follows its admitted data scope and local access policy.

Retain D-11A scheduling, protected references, and at least seven completed generations.
Partial or failed backups cannot count as completed. A failed scheduled backup blocks destructive cleanup until preservation is current.
Storage pressure pauses admission before it threatens primary state. No missing external disk or recovery key blocks this local-only profile.
Cleanup needs a local generation containing the exact final inventory, plus an independent restoration check into a new private root.
A recent backup timestamp alone cannot satisfy that requirement.
The restoration check reads preserved content, checks SQLite integrity, artifact digests, Git reachability, and the required recovery records.
It does not start workers, overwrite active state, or repeat external writes.

Record each feature database as rebuildable from preserved baseline, reviewed schema, and fixture inputs, or requiring an authorized consistent logical snapshot.
A required snapshot must bind to the control and environment revisions through the trusted coordinator before that generation completes.
Unreconciled writes or changing inputs prevent a completed-generation claim.
Rebuilding a disposable database invalidates affected evidence. It does not justify replaying uncertain operations on an existing target.
P-11 supplies the approved snapshot adapter and fixture paths. Q-02 still requires exact qualification of the admitted snapshot profile.

Restoration starts a fresh authority epoch and invalidates old worker grants and operator sessions.
Credential references require the approved host setup or reprovisioning path. Backup metadata cannot recreate upstream secrets or grant new authority.
Preserve unresolved external operation records and reconcile their actual targets before resuming side effects.
Do not automatically prune protected local generations or remove unknown files to reclaim storage.
Active v1 operation requires no restic executable, external backup password, independent recovery kit, or secondary disk.

#### `pg-logical-custom-v1`

Use pinned `pg_dump` and `pg_restore` from the same admitted PostgreSQL major as the feature database.
Record both executable digests and the exact server profile. V1 permits no cross-major restore or automatic client upgrade.
Use the PostgreSQL custom archive format, without compression, as the database payload.
The restoration set also contains a checked manifest, catalog fingerprint input, grant/ownership recipe, and framework/operation history references.

`pg_dump` can create a consistent single-database export. It does not include cluster-wide roles and tablespaces.
Those require the separate trusted setup contract below.
See [pg_dump](https://www.postgresql.org/docs/current/app-pgdump.html).

The manifest contains:

- Profile, tool, server, database, and feature-generation identities.
- Exact restore-executor role recipe, required retirement checks, data-encoding profile ID/revision, and independent conformance-vector identities.
- The fencing receipt and control-state revision before and after collection.
- Source/schema/fixture revisions and the complete `pg-catalog-v1` input reference.
- Application-journal and Drizzle-history row identities and digests.
- Dump byte length and SHA-256, archive object-list digest, and permitted object classes.
- Logical owner/grant mappings without passwords, authentication verifiers, or live capabilities.
- Table row counts, sequence states, and the data-check manifest below.
- Snapshot start/end, explicit uncertainty, and retained-content references.

Record actual restoration outcomes only in the [typed restoration receipts](#typed-restoration-receipts-v1) and their checked projections.
The snapshot manifest and its enclosing recovery manifest contain no current restoration result or reference to their own resulting receipts.

##### Collection authority and consistency

The trusted provisioner creates a purpose-bound snapshot role for this feature database.
It has SELECT on admitted tables and sequences and BYPASSRLS for complete recovery reads.
It has no superuser, CREATEROLE, CREATEDB, replication, schema mutation, or foreign-server authority.
Restrict its connection and network access to the registered database and snapshot operation.
Worker roles never inherit it and never receive its password.

BYPASSRLS provisioning requires explicit privileged setup. It is not a permission of the ordinary schema executor.
If that setup is unavailable, non-rebuildable data cannot use this adapter and must block admission or cleanup.
Do not substitute an application owner password or partial RLS-filtered export.
PostgreSQL documents these distinctions in [role attributes](https://www.postgresql.org/docs/current/role-attributes.html).

The host acquires an exclusive database-maintenance phase before collection.
It stops new worker routes and background test jobs, closes their sessions, and establishes that old backends cannot still commit.
Uncertain prior effects must reconcile before collection. A timer or missing journal row is insufficient.
Keep source, schema, data, and history inputs fenced until the dump and its data manifest are complete.
The control database and dump do not become one atomic transaction. Their manifest binds the checked stable interval.

Snapshot authority must cover the complete registered feature database and its declared data scope.
An unauthorized permanent object or row scope blocks this whole-database adapter.
BYPASSRLS does not enlarge the runbook's data authority.
Any required sanitization belongs in approved preparation before this database becomes the recovery source.

Run the tools only through the registered trusted process adapter.
Use explicit registered host, port, database, user, TLS verification, CA, deadline, and output location.
Never inherit a repository `.pgpass`, service file, search path, or connection URL.
Use `--format=custom --compress=0 --no-owner --no-privileges --no-tablespaces --no-password` for collection.
Some ownership and placement switches do not affect custom-archive contents.
The explicit restore switches and checked ownership manifest remain mandatory. Do not treat dump switches as an archive security filter.
The process receives its password through an owner-only, short-lived trusted passfile outside source and preservation roots.
Its environment may contain the passfile path, never the password.
Discard the passfile after the process and its database activity stop. Exclude it from diagnostics and ordinary backups.

Reserve dump bytes, scratch bytes, elapsed time, and restoration capacity before starting.
Failure or size overflow leaves an incomplete artifact that cannot authorize cleanup.
Any new writer or unrecorded schema/history change invalidates the set. Do not publish it with a guessed revision.
Declared recovery-actor setup and retirement follow the authority fingerprint and data-equality contracts under the continuing writer fence.

##### Restore execution role v1

The logical `restore_executor` is a service-generated, purpose-bound role for one restoration operation.
The registered trusted provisioner creates it before restoration.
It has LOGIN, NOINHERIT, NOCREATEDB, NOCREATEROLE, NOREPLICATION, and NOSUPERUSER.
It has BYPASSRLS only for complete authorized restoration and checks of the fenced target.
This requires the same explicit privileged setup class as the snapshot reader.
If that setup is unavailable, block restoration as unsupported. Do not substitute a superuser connection.

The role has no membership in owner roles or server-file, program-execution, foreign-server, or administrative roles.
Workers never inherit it or receive its credential.
The trusted connection policy restricts it to the exact registered fresh target database.
It receives CONNECT there and USAGE/CREATE only in the admitted target namespaces.
It receives no database CREATE or TEMP privilege, no other database grant, and no tablespace authority.

The provisioner owns the fresh database and prepares its registered namespaces.
The provisioner installs only prequalified extensions and required owner roles.
The checked archive list excludes database, schema, extension-installation, global-role, and tablespace creation entries.
If the archive requires unsupported setup, reject it before dispatch.
The restore executor owns objects that it creates until the final ownership stage.
Its BYPASSRLS cannot enlarge the source data authority or permit another database target.

Execute the existing single-transaction pg_restore command as this role.
Use a short-lived, owner-only passfile and the registered trusted process adapter.
The password expires no later than the operation deadline.
After process completion, fence the role, close its sessions, and reconcile whether the restore committed.
A lost response creates an uncertain operation. It does not authorize restoration into the same target again.

Before worker access, the provisioner applies the exact checked ownership/grant manifest.
It transfers only listed restored objects to their registered logical owners.
It executes grants under those final owner identities through controlled trusted setup.
It never grants owner membership to a worker or accepts an owner name from worker input.
An ownership mismatch or residual restore-executor grant blocks activation.

After ownership transfer, revoke the restore executor's grants and login.
Stop remaining sessions, remove its passfile, and drop the role after proving it owns nothing.
Preserve any failed target and diagnostics under the recovery policy.
An actor that cannot retire keeps the restoration incomplete.
Run final catalog, role, RLS, data, journal, and framework-history checks only after retirement.
Activate a fresh database lease and epoch only after every required check passes.

**Acceptance:** Forced-RLS data, unprivileged restore, denied cross-database access, denied SET ROLE,
unsupported extensions, changed owners, leftover actor grants, credential expiry, lost commit response,
and final equality after actor retirement.

##### Archive contents and restore sequence

Accept only archives produced by the host's recorded snapshot operation.
An uploaded worker artifact cannot acquire that provenance from a matching filename, kind, or content digest.
Inspect the archive object list before restoration.
It must match admitted source objects and the baseline safety audit.
Unsupported large objects, foreign data, custom type encodings, global objects, or unreviewed extension setup block this initial profile.

Create a new private database through the trusted provisioner.
Do not use `--clean`, `--create`, or an existing application database as the restore target.
Prepare only registered roles and prequalified extensions from the trusted environment profile.
Restore admitted archive objects with `--single-transaction --exit-on-error --no-owner --no-privileges --no-tablespaces --no-password`.
Use a checked archive object list where preprovisioned extension entries require exclusion.
Restore the exact source definitions and data, then apply the separately checked ownership/grant recipe before opening any worker route.
This is an authorized restoration of admitted baseline state, not permission for a new worker-authored schema migration.

Dump restoration executes database definitions. The source baseline and restored target therefore require the same safety audit as ordinary provisioning.
Do not restore arbitrary SQL as a database superuser.
The client and server remain confined to the registered resources.
See [pg_restore](https://www.postgresql.org/docs/current/app-pgrestore.html).

The restored database must pass catalog, role, RLS, exact journal, exact Drizzle-history, and data checks.
Use a new authority epoch and fresh credentials. Restore no live lease, browser session, or worker token.
Keep the original database and failed restore output preserved until the recorded recovery policy permits removal.

##### Logical data equality format v1

The encoding profile is `pg-data-digest-v1`.
It uses the same exact PostgreSQL major, encoding settings, catalog normalization, and admitted data scope before and after restoration.
A changed encoder profile cannot inherit equality evidence.

The trusted snapshot adapter reads each admitted ordinary table through binary COPY of a generated SELECT.
The SELECT lists exact visible columns and reads ONLY that table.
The trusted compiler quotes all catalog-derived identifiers.
No worker SQL or expression enters the query.
Count inherited and partition-leaf rows once through their ordinary storage tables.
Partition parents have catalog identity but no separate row digest.
Foreign and unsupported table kinds block this profile before cleanup.

Set UTF-8 client encoding, UTC, and the profile's predefined session settings.
Decode the qualified binary COPY envelope strictly.
Require the expected column count, complete row frames, complete stream trailer, and no trailing data.
Reject malformed or partial input.
Never hash COPY framing itself as a substitute for the typed row format below.

The admitted scalar encoder source is the pinned server's binary output for these builtin base types:

| Type family | Required value encoding |
| --- | --- |
| bool | One byte, 00 or 01 |
| int2, int4, int8 | Exact signed two's-complement big-endian width |
| float4, float8 | IEEE-754 big-endian bytes, with NaN normalization below |
| numeric | Pinned PostgreSQL binary numeric fields, including sign and decimal scale |
| text, varchar, bpchar | Exact UTF-8 binary output bytes, without Unicode normalization |
| bytea | Exact value bytes |
| uuid | Exact 16 bytes |
| date | Signed 32-bit PostgreSQL binary value, including its documented infinity sentinels |
| timestamp, timestamptz | Signed 64-bit PostgreSQL binary value, including infinity sentinels |
| json, jsonb | Exact pinned server binary output. jsonb requires its supported version byte. |
| admitted enum | Exact UTF-8 label bytes and qualified enum identity in the column descriptor |
| admitted domain | The registered base encoder, with declared domain identity retained in the column descriptor |

This recovery allowlist is separate from the new-DDL type allowlist.
A custom, array, composite, range, extension, or other unregistered scalar encoder blocks non-rebuildable admission.
Do not silently drop the column or claim support for all existing PostgreSQL types.
The exact pilot baseline must pass this allowlist during preparation.

Normalize all float4 NaNs to hexadecimal `7fc00000`.
Normalize all float8 NaNs to `7ff8000000000000`.
Preserve positive/negative zero and infinity signs.
Do not round finite floats.
For numeric, retain the pinned binary scale and sign representation.
Independent vectors cover zero, scaled zero, finite boundaries, and supported special values.
Unsupported server-major numeric variants block this profile.

Define U32 and U64 as unsigned big-endian integers of four and eight bytes.
Define LP(bytes) as U64 byte length followed by exactly those bytes.
Use checked arithmetic. Reject lengths beyond the admitted bound before allocation.

A column descriptor is canonical JSON with exactly:

- `logical_ordinal`: dense one-based ordinal from the [catalog normalization contract](#authority-fingerprint-rows-v1).
- `column_name`: exact UTF-8 name.
- `declared_type`: qualified logical type identity.
- `base_type`: qualified builtin base identity or null.
- `type_modifier`: canonical named precision, scale, length, or timestamp precision, or null.
- `encoder_id`: exact scalar encoder profile name.

Keep descriptors in column order.
A row starts with ASCII `SRROW1`, a zero byte, and U32 column count.
For each column, append LP(canonical descriptor bytes).
Then append one zero byte for NULL.
For non-NULL, append one byte 01 and LP(encoded value bytes).
An empty byte value is non-NULL with a zero-length LP payload.
Hash this complete row frame with SHA-256.

Sort the 32-byte row hashes lexicographically as unsigned bytes.
Retain duplicate hashes with exact multiplicity.
Use bounded external sorting under the reserved snapshot workspace.
Hash a table frame consisting of:

1. ASCII `SRTABLE1` and a zero byte.
2. LP(canonical logical database, namespace, and table identity).
3. LP(canonical ordered column descriptors).
4. The 32-byte normalized table-definition digest.
5. U64 row count.
6. Every sorted 32-byte row hash.

The table-definition digest uses that table's normalized catalog definitions and authority from pg-catalog-v1.
It excludes temporary snapshot/restore actors and physical identifiers only after their retirement checks pass.

A sequence-state record contains exactly `sequence_key, definition_digest, last_value, is_called`.
`last_value` is an exact signed decimal string. `is_called` is a boolean.
Its frame is ASCII `SRSEQ1`, a zero byte, and LP(canonical record bytes).
Capture it under the same writer-free interval.
Hash each sequence frame with SHA-256.
Sequence definition fields, ownership, and privileges remain in the catalog fingerprint.

Collect row and sequence values before retiring any temporary collection actor.
Keep the writer fence while retiring that actor and checking the final authority inputs.
Assemble the equality manifest from the retained values and checked final definitions.
No data write or unrecorded authority change may occur during that interval.

The data manifest contains `profile_id, profile_revision, server_profile_ref, catalog_ref, table_results, sequence_results,`
`fence_ref, source_ref,` and `collection_interval`.
A table result contains `table_key, descriptor_digest, definition_digest, row_count, data_digest`.
A sequence result contains its logical key and sequence-state digest.
Sort result lists by canonical logical key.
Bind the complete canonical manifest digest into the restoration set.

Repeat collection against the fenced restored target.
Require equal logical keys, descriptors, definitions, row counts, table digests, and sequence states.
Also require exact journal and Drizzle-history checks.
Archive integrity alone cannot prove data equality.
A missing encoder, lost fence, unknown outcome, or failed comparison leaves preservation incomplete.

**Independent vectors:** The existing snapshot fixture allocation must include these exact framing distinctions:

- NULL int4 versus int4 zero.
- Empty text versus NULL text.
- Two identical rows versus one row.
- Same columns with different logical order.
- U32(1) = `00000001` and U64(1) = `0000000000000001`.
- int4(1) = `00000001`, int8(-1) = `ffffffffffffffff`, bool true = `01`.
- Text é = UTF-8 `c3a9`, without normalization.
- float4 NaN and float8 NaN normalized to the bytes above.
- A sequence with the same last_value and a different is_called.
- A dropped physical column slot with unchanged logical descriptors.
- A domain value versus the same base value under a different declared type.
- Missing COPY trailer, changed field count, over-limit value, and unsupported type.

Produce expected frame bytes and hashes independently of the implementation under test.
A self-generated digest without independent expected bytes is not conformance evidence.

**Acceptance:** All vectors above, RLS-complete collection, partitions/inheritance,
duplicate rows, sequence state, exact same-major restore, corruption, partial streams,
actor retirement, and non-rebuildable unsupported types.

#### Approved extension boundary for a later external destination

Separate restoration-set creation and checking from destination publication.
Use a versioned manifest and a destination adapter with publish, inspect, restore-to-new-root, and health operations.
The local adapter is the only required v1 implementation. Do not add a plugin system or inactive external service merely to reserve this boundary.
Receipts identify both the logical backup generation and the destination copy, its manifest digest, protection properties, and check results.
A local completion receipt cannot claim an independent or encrypted destination.
The active policy determines which destination receipts admission and cleanup require.
Do not hard-code secondary-disk conditions into task execution, version MCP operations, or the knowledge service.

Adding D-25A later should require a qualified destination adapter, private key setup, a reviewed policy change, and an initial checked external copy.
Reuse the existing restoration-set format and source identities. Preserve local copies and their historical protection labels.
The operator registers the exact target and approves its key recovery and failure policy before activation.
An attached drive alone cannot authorize initialization, copying application data, or changing retention.
Run a restoration test from that destination before activating a policy that requires it.
Record activation and interruption recovery without resetting run progress or checkpoint acknowledgement semantics.

This boundary limits the expected extension to backup, setup, qualification, and policy code.
It does not promise zero code changes or qualify the deferred engine in advance.
The external proposal below remains a design candidate for that extension. Its secondary-destination gates and timing settings do not apply to D-25B.

#### Deferred D-25A engine research

Restic documents local encrypted repositories, repository passwords, and multiple access keys.
Losing every usable password makes repository recovery impossible.
[Restic repository and password contract](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html).
Its key commands manage repository access keys. They do not establish Spec Relay's recovery or retention policy.
[Restic key management](https://restic.readthedocs.io/en/stable/070_encryption.html).

#### Deferred D-25A destination, key, and process proposal

Register a destination using its repository identity, volume identity, expected mount, ownership, and an operator declaration of physical separation.
A different directory, APFS volume, or partition on the primary physical device does not satisfy D-25A.
Check the registered volume before each backup and before accepting its receipt. Never create a fallback directory at a missing mount path.
An unplug, changed volume, wrong repository, or failed write keeps the backup incomplete.
Do not discover a new target, initialize an unknown repository, or change the destination without operator authority.

Generate a dedicated high-entropy backup password with 32 random bytes through maintained cryptographic APIs.
Store the routine automation copy in a dedicated non-synchronizing Keychain item with the approved service access policy.
Keep this password separate from provider tokens, certificate keys, database passwords, and worker grants.
The proposed backup subprocess receives it through a private inherited pipe or descriptor using a qualified password-input mechanism.
No password enters process arguments, general environment exports, logs, ordinary configuration, source snapshots, or the backup itself.
Restic supports password-file and password-command inputs. That documentation alone does not establish the proposed descriptor behavior on the selected macOS build.
Qualify the exact mechanism and block the adapter if it needs a plaintext credential file or unsafe fallback.
[Restic automated password inputs](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html).

Before enabling D-25A admission, require an operator receipt for an independent recovery copy stored outside the laptop and backup repository.
Use a private operator-controlled export channel. Agent tools and knowledge indexes receive only its identifier and acknowledgement, never its contents.
The independent recovery kit includes repository identity, password, format and tool references, manifest format, and restoration instructions.
The ordinary backup manifest contains only key references, never the password.
Check recovery through an operator-mediated test that does not use the laptop's routine Keychain item.
Do not claim Keychain alone provides recovery after loss of that laptop.
Password rotation must preserve access to retained generations until independent restoration succeeds.
Removing a current access key does not prove that older repository copies or credentials cannot decrypt old content.

Use a pinned executable and predefined argument construction with registered paths and operation identifiers.
The backup subprocess receives only the finalized restoration-set directory, registered repository, bounded cache, and required private input channels.
It receives no worker grant or provider credential. Workers cannot invoke it, select host paths, or mount its destination.
Backup encryption does not supply immutable storage or protection against a trusted host process removing the repository.

#### Deferred D-25A restoration-set contents and publication proposal

The Rust controller first creates the consistent restoration set under the existing deletion barrier.
Back up that finalized set, not the live SQLite file or a recursive copy of the entire service directory.
The set contains its checked SQLite snapshot, referenced immutable artifacts, required Git objects, and a versioned recovery manifest.
Record source and environment identities, unresolved operations, preservation references, compatibility profiles, and the exact generation boundary.

Exclude provider credentials, raw worker and operator grants, runtime broker password files, Keychain exports, and CA or endpoint private keys.
Keep database role passwords and backup passwords outside the set.
Preserve necessary credential references and authority history without reviving those credentials during restoration.
Repository and application data can still be sensitive. Their inclusion requires the admitted data scope and encrypted retention.
Credential exclusions apply to service-managed secret material. Content inspection cannot prove that arbitrary source contains no embedded secret.
Do not archive unknown files merely because they occupy a service-owned directory.

Every feature database needs a declared recovery classification.
For a rebuildable test database, retain the exact baseline, reviewed schema, and fixture inputs and mark database-dependent evidence for rechecking after rebuild.
For non-rebuildable state, require an authorized consistent logical snapshot through the trusted database coordinator before the generation can complete.
The coordinator must fence incompatible writes and bind the database snapshot to the control and environment revisions.
Changed inputs require reconciliation or another generation, not a claim of a cross-system atomic snapshot.
No database owner credential enters the backup. Never replay uncertain migrations or transactions on an existing target as a restore shortcut.
The exact PostgreSQL snapshot adapter and restore cases belong in Q-02 and P-11.

A successful external tool exit is insufficient to publish a completed backup.
Record the exact external snapshot identifier, restoration-set digest, repository identity, bytes, completion time, and check results.
Recover a lost tool response by finding and checking the intended generation, rather than creating a new untracked backup blindly.
Interrupted or partial generations cannot satisfy admission, cleanup, or retention counts.
Restic documents that its default repository check does not read every data pack. Full data checks and actual restoration need explicit coverage.
[Restic integrity checks](https://restic.readthedocs.io/en/stable/045_working_with_repos.html#checking-integrity-and-consistency).

#### Deferred D-25A availability, retention, and restoration proposal

Keep the approved backup triggers: before activation changes and destructive cleanup, plus every 15 minutes while runs are active.
The interval is a scheduling target, not a guaranteed 15-minute disk-loss recovery point.
Report the newest completed local and secondary generation, their ages, missing references, and any protection gap separately.

D-25A new-run admission requires the registered destination, a successful independent key recovery test, and a current checked secondary generation.
Propose a 30-minute maximum age for that generation while active work exists. Create an initial generation before admitting the first run.
A missed backup or unavailable destination blocks new admissions and destructive cleanup until protection recovers.
Already admitted work may continue within its existing resource and duration limits while primary storage remains healthy.
Do not stop a safe admitted task merely because the backup disk disconnects. Do not enlarge its budget to bypass storage pressure.
Reconnection may resume backup automatically only for the same registered destination and authority.

Cleanup requires a secondary generation containing the exact final inventory and preservation references for that cleanup operation.
A recent timestamp alone is insufficient. The independent restoration check must read that generation from the destination and check its required objects.
Restore into a new private state root without starting workers, changing active registrations, or making external writes.
Check SQLite integrity, artifact digests, Git reachability, database recovery classification, and unresolved operation records before issuing the restoration receipt.
A full integrated drill must also demonstrate recovery without the original laptop's Keychain item.
Restic supports restoring a selected snapshot to a separate target. Spec Relay still owns the application-specific checks and activation gate.
[Restic snapshot restoration](https://restic.readthedocs.io/en/stable/050_restore.html).

Restore a fresh authority epoch and revoke old operator sessions and worker grants before any execution resumes.
Reprovision provider references, database credentials, and transport trust through the approved operator workflow.
If CA keys are unavailable, establish replacement trust explicitly. Do not restore old bearer authority or silently trust a substituted endpoint.
Reconcile uncertain source delivery and database effects against their real targets before resuming side effects.
The newest completed secondary generation bounds disk-loss recovery. Later acknowledged work may be absent if only the primary disk held it.

Retain at least seven completed generations and every generation or object needed by protected evidence, unresolved work, or a preservation receipt.
Do not apply a generic keep-last-seven policy that can remove the only retained copy of protected content.
No automatic pruning runs in v1. A later operator maintenance action needs a dry-run inventory, protected-reference checks, explicit authorization, and post-maintenance checks.
Bound backup work with one job, finite time and storage limits, and service admission backpressure.
Do not claim a restore-time target before representative data and destination measurements.

| Future target | Action | Rationale |
|---|---|---|
| `backup_adapter.rs`, `recovery_manifest.rs` | Create for v1 | Define destination operations, implement local publication and restoration, and preserve generation identities. External engine and key delivery remain deferred. |
| `schemas/backup-profile-v1.schema.json`, `schemas/recovery-manifest-v1.schema.json` | Create for v1 | Define local-only policy, generation contents, data classification, destination receipts, and versioned protection properties. |
| `tests/backup_recovery.rs`, `tests/backup_authority.rs` | Create for v1 | Check local restoration, partial sets, protected references, stale authority, and extension contract fixtures without requiring an external engine. |
| `docs/backup-recovery.md` | Create for v1 | Explain local disk-loss limits, restore checks, retention, and the deferred external-destination activation path. |

P-11 assigns exact local-recovery, database-snapshot, authority, and secret-exclusion targets and fixtures.
External-volume, backup-key, and restic integration fixtures remain deferred with D-25A.

#### Approved migration and rollback contract

Use a distinct v1 state root and versioned runtime registration.
Do not automatically convert an active Python run or open the Rust database with the legacy runtime.
Existing runs either finish under their original runtime or enter an explicit preserved cancellation and resubmission workflow.
Cancellation does not imply deletion or permission to repeat external operations.
Legacy worktrees and parent workspaces remain under their existing ownership until their lifecycle completes.

An optional history import reads a preserved export and checks its source identity and inventory.
Imported records retain legacy provenance and cannot count as new sandbox or Rust conformance evidence.
The importer never reads arbitrary legacy environment files to populate the new credential service.
There is no requirement to import history before starting a new isolated v1 run.

The future installation command first produces a reviewable activation plan and records existing managed registrations and skill targets.
Activation requires the selected backend, runner, gateway, database, embedding, and restoration acceptance checks.
It records old and new versions, state roots, configuration ownership, compatibility results, and an activation receipt.
The skill and MCP handshake must expose the selected runtime and contract version.
An unsupported or legacy runtime cannot silently claim the new security properties.

Rollback restores a previous managed registration only if the current target still matches the activation receipt.
It preserves v1 state and reports intervening operator changes instead of overwriting them.
Rollback does not reverse published branches, pull requests, database operations, or other external effects.
Each such operation needs its own recorded reconciliation or authorized compensation.
The old runtime must not resume an imported operation merely because it lacks the new receipt format.

#### Planned validation and remaining decisions

| Validation area | Required cases before implementation acceptance |
|---|---|
| Scheduler | Three concurrent features, fair review access, exhausted budgets, child capacity, and restart without reset counters. |
| Recovery | Duplicate dispatch, lost responses, partial streams, expired grants, repeated invalid requests, persisted cooldown, and ambiguous delivery. |
| Delivery | Branch-only and PR modes, denied operations, changed staging, conditional publication, and stale evidence rejection. |
| Preservation | Unrecognized files, full disk, interrupted archive, failed restoration, incomplete backup, and cleanup retry without repeated delivery. |
| Migration | Active legacy runs, checked import, incompatible contract, interrupted activation, changed managed registration, and rollback with preserved v1 records. |

The author approved the operating policy and migration boundary, not a final executable implementation package.
The approved P-07 contracts define graph amendment authority, semantic review, and evidence-linked drift handling.
D-13A defines transport and bootstrap. D-19A defines corpus gates. Exact external build inputs remain candidate inputs.

P-11 supplies the complete target inventory. Its exact paths supersede earlier scoped path tables.
No executable implementation package or implementation authorization exists at this stage.

### Approved compatibility qualification and future build sequence

The author selected the component designs, not a demonstrated compatible release bundle.
Exact pins alone cannot prove sandbox routing, native agent control, database lease enforcement, or MLX containment.
The author approved D-24A as the sequence for resolving those risks after implementation authorization.
No option below authorizes code, downloads, paid model calls, trust changes, or runtime probes during drafting.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-24A: Qualify critical adapters before the complete workflow | Start future implementation with a bounded foundation and qualification milestone for the selected sandbox, runner, database, and knowledge paths. Continue the full product after those gates pass. | Resolves major external dependencies before broad workflow and interface work. Adds early fixtures and temporary experimental adapters that need reconciliation with final code. | A required gate fails without a compatible implementation inside the approved authority, budget, and topology. Stop that path and return for a design decision. |
| D-24B: Build an integrated feature slice first | Implement admission, a small task, review, source integration, and recovery as one vertical slice, then complete component qualification against it. | Shows the complete user journey earlier and exposes interface mismatches. Risks more rework when a critical external dependency fails late. | Broader development proceeds while critical boundary failures remain unresolved, or the slice substitutes mocks for required final compatibility evidence. |

**Author decision:** Use D-24A with small end-to-end scenarios at each boundary, followed by full integrated acceptance.
The strongest counterargument is prototype drift: an isolated experiment may pass while the final adapter uses different code or configuration.
Bind every result to its actual implementation and inputs. Recheck affected gates when that implementation changes.
An experimental pass cannot qualify a different production path merely because both use the same product name.
D-24B remains unselected. This approval selects the plan only and authorizes no implementation or qualification run.

#### Approved candidate bundle and evidence states

Record one initial macOS Apple Silicon host profile and one Linux ARM64 worker profile before expanding the support matrix.
The selected laptop is a qualification target, not evidence that every machine with the same memory capacity behaves identically.
The exact macOS build, hardware, runtime, image, and browser identities must appear in the candidate record.
Retain separate records for the trusted host, worker image, database adapter, parser helper, MLX engine, and browser tests.

Each record identifies:

- Exact component versions, immutable source revisions, artifact digests, build features, toolchains, and native dependencies.
- Backend configuration, entry points, network rules, filesystem access, signing identity, entitlements where applicable, and trust configuration.
- Protocol versions, model policy, numerical profile, supported client operations, and declared exclusions.
- Test fixture identities, finite resource and model-usage limits, expected denial cases, and acceptance thresholds.
- Relevant implementation and configuration digests, measured outcomes, failure logs with redaction, independent review, and evidence provenance.

Separate these states: documented candidate, locally built candidate, qualified candidate, and activated release.
A documentation reference cannot count as a build result. Compilation cannot count as authority, recovery, or relevance evidence.
A qualified component does not establish integrated product acceptance.
Candidate version selection uses reviewed upstream source and release information. Do not invent digests or treat a mutable `latest` page as an immutable pin.
Generate actual lockfiles and artifact inventories only in the later authorized build phase.
Before that phase starts, its bounded work package must name candidate inputs, checks, required access, and stopping conditions.

#### Approved qualification milestones

All milestones below are future work after explicit implementation authorization.
Use public or synthetic source and disposable fixtures first. Private repository data requires its own admitted access and passing relevant containment gates.
Qualification has finite spend, retries, duration, and storage limits. It cannot inherit unlimited autonomous recovery.

| Milestone | Required demonstration | Failure outcome |
|---|---|---|
| Q-00: Inputs and foundation | Resolve candidate pins and build inputs. Exercise the actual Rust storage, bounded writer, operation receipts, TLS, and Keychain path with isolated state. | Retain failed evidence. Do not describe unsupported bindings or incomplete durability checks as qualified. |
| Q-01: Sandbox, bridge, and runner | Create the selected mountless topology and inspect actual mounts and routes. Bootstrap through D-13A, revoke old generations, and check Luna coding and Luna review control. | Block the affected run profile. No host mounts, direct provider secrets, substituted models, or different runner control path without a decision. |
| Q-02: Database adapter | Exercise D-21A through the actual application driver, both poolers, TLS, restricted roles, lease expiry, cancellation, schema exclusion, and controller loss. | Keep database grants closed. No upstream worker credential, plaintext exception, broader role, or uncertain write replay. |
| Q-03: Native knowledge paths | Independently qualify D-18A engine containment and D-20A parser containment. Run D-19A numerical, retrieval, access, resource, and latency gates. Complete retrieval_judgments_v1 before retrieval_evaluation_v1. Require their passing reviews and matching normalized evaluation. | Keep affected knowledge processing unavailable. No unconfined engine, FP16 fallback, reduced dimensions, or substituted model. |
| Q-04: Environment and operator interface | Exercise D-23A installs, package access, isolation, restart, and disk limits. Check D-22A receipts, replay, escaping, and actual browser trust and pairing. | Block the unsupported environment or browser profile. Preserve diagnostics and work without weakening its boundary. |
| Q-05: Complete integrated acceptance | Exercise autonomous execution, drift checks, conflict return, current evidence, delivery, backup restoration, and preservation before cleanup with the qualified adapters. | Do not activate the release or claim complete autonomous execution until required cases pass. |

Q-00 supplies the necessary foundation for later checks. It does not require building every product module before qualification.
Later milestones may use mocks for unrelated unit behavior, but their named boundary tests must exercise the intended real path.
Keep minimal experimental adapters visibly separate until the implementation plan replaces or incorporates them with evidence continuity.
Use P-11's experimental-target allocations and approved dispositions. New tracked experiments require an inventory amendment. Removal still needs the applicable authorization.
A prototype that bypasses the authority ledger cannot qualify the final lease gate.
A mock runner cannot prove native child dispatch. A command-line SQL smoke test cannot prove ORM compatibility.

#### Approved release admission and change rules

Admit production feature execution only against the recorded qualified profile and completed integrated acceptance.
Check actual installed identities at startup and before assigning work that depends on the profile.
Unknown or changed inputs invalidate affected claims and block that path until review identifies and completes the required checks.
An operating system update must not silently inherit the previous Seatbelt qualification.
A new runtime, image, parser grammar, numerical pipeline, or broker configuration similarly requires an explicit impact assessment.

Keep passing evidence that remains applicable, with recorded reasons for reuse. Recheck changed boundaries and the complete release smoke path.
Do not reset preserved feature state, budgets, or source history to make a changed runtime appear newly admitted.
No automatic dependency update, silent fallback, or rollback can enlarge authority or substitute an unqualified component.
An operator-controlled update records its compatibility outcome and the existing activation and conditional rollback receipts.
Previously supported versions remain usable only while their current policy and security status permit them.

The following future implementation targets use P-11's approved allocation alongside the component-specific tests.

| Future target | Action | Rationale |
|---|---|---|
| `schemas/compatibility-profile-v1.schema.json` | Create | Define immutable candidate inputs, qualification states, supported operations, exclusions, and evidence references. |
| `compatibility.rs` | Create | Compare actual runtime identities with approved profiles and block unsupported paths. |
| `qualification/manifest.json` | Create | Enumerate every milestone, fixture, expected outcome, finite limit, and later exact test command. |
| `tests/compatibility_admission.rs` | Create | Reject unknown tuples, obsolete evidence, changed configuration, and unsupported fallbacks. |
| `docs/compatibility-qualification.md` | Create | Explain candidate status, evidence limits, failed gates, update review, and supported release profiles. |

These remain future implementation targets. P-11 defines their exact paths and qualification-fixture allocation.
The later approved sections select local backup protection, operating policy, provider bindings, and the unified inventory. Actual operator values and qualification results remain outstanding inputs.
Final reconciliation must distinguish unresolved candidate pins from authorization to resolve and test them in a bounded implementation milestone.

### Approved initial repository acceptance scope

D-23A selects Linux Node/npm as the first dependency qualification profile.
D-29A limits schema execution to typed PostgreSQL operations and requires named support for ORM migration metadata.
The author approved D-30B: v1 acceptance requires a named Drizzle profile and representative pilot in addition to the public reference workload.
This choice does not change D-24A: public or synthetic qualification still precedes processing private application data.

| Option | Mechanism | Trade-offs | Failure or exclusion condition |
|---|---|---|---|
| D-30A: Framework-neutral reference profile first | Complete v1 acceptance against a public Node/npm and PostgreSQL reference application using the Spec Relay schema journal. Add ORM profiles in a later extension. | Bounds initial scope and keeps the first release independent of a particular ORM. Does not establish that an ORM-managed application can use the schema workflow. | The first intended deployment requires ORM migration support before v1 can be useful, or reference results claim broader compatibility. |
| D-30B: Reference profile plus one pinned Drizzle profile | Complete public qualification first, then qualify the exact Drizzle generation and migration-history contract and a representative operator-admitted application feature before v1 readiness. | Exercises the prepared-parent workflow already in use. Adds framework-specific source, metadata, fixtures, and private-pilot readiness gates. | The actual required workflow cannot fit D-29A or the security boundary. Keep the profile blocked until the author resolves that gap. |

**Author decision:** Use D-30B, with a narrow published support statement and no repository-specific logic in the scheduler.
The strongest counterargument is scope: a real application's migration history can expose requirements outside the approved typed subset.
Make that a visible qualification result rather than silently bypassing the schema coordinator or declaring all Drizzle workflows supported.
D-30A remains unselected. The required private pilot cannot become optional merely because public fixtures pass.

#### Read-only intake evidence and version boundary

The inspected prepared-parent working copy declares `drizzle-orm` `^0.39.3` and `drizzle-kit` `0.30.4`.
Its lockfile resolves these to `0.39.3` and `0.30.4` respectively.
This is package metadata evidence, not a completed migration, database inspection, compatibility result, or proposed dependency upgrade.
Only the package manifest and selected lockfile version fields informed this finding. This intake used no environment file or credential source.

Current Drizzle documentation describes generating SQL and schema snapshots, then consulting database migration history when applying changes.
The named profile must therefore cover both generated artifacts and database history, not only the resulting tables.
[Drizzle generation](https://orm.drizzle.team/docs/drizzle-kit-generate), [Drizzle migration application](https://orm.drizzle.team/docs/drizzle-kit-migrate).
Current documentation may describe a different file layout from the inspected pinned versions.
Use exact pinned upstream source and fixtures for the selected tuple. Do not import the latest documentation format or upgrade the project by implication.

#### Approved Drizzle profile and qualification requirements

Include a named adapter for one exact ORM, Kit, Node, package-manager, and PostgreSQL tuple under D-30B.
Register source layout and migration paths through the repository profile rather than hard-coded private project paths.
The initial tuple should track the intended application's lockfile. A later version needs a reviewed profile revision and affected qualification checks.
Pin public fixture dependencies independently and record any difference from the private pilot.

The adapter must bind the following artifacts and observations:

- The source schema, source revision, prior migration history, and expected database fingerprint.
- The offline generated migration file, schema snapshot, and journal metadata for the exact supported framework version.
- The D-29A typed plan, compiler profile, exact reviewed SQL, expected schema effects, and admitted data-loss class.
- The framework-compatible database history and the Spec Relay operation journal, with exact digest and ordering rules.
- Subsequent generation and application behavior that recognizes the accepted migration without replaying it or inventing another change.

The coordinator must execute only its exact reviewed compiled SQL, never an arbitrary migration file because its filename appears in a framework journal.
The metadata adapter must establish that the source migration represents those same supported operations and exact applied SQL.
It cannot mark an unexecuted migration as applied, accept a checksum mismatch, or substitute an approximate metadata record.
If the pinned framework requires a different SQL representation, the adapter must produce and review a compatible exact artifact before application.
A schema comparison alone cannot establish equivalent migration history or authorize a metadata rewrite.

Run framework generation and TypeScript configuration inside the feature sandbox without owner credentials.
No generator, migration package script, custom migration, or configuration module executes on the host with schema authority.
Database history publication must fit D-29A's qualified transaction and reconciliation contract.
An unsupported journal format, custom SQL statement, shadow database requirement, or migration effect blocks that profile.
D-30B cannot authorize a switch to D-29B, a worker `db:push`, a different source-view strategy, or a broader database role.

Use public synthetic fixtures for supported creation, rename, column addition, index, constraint, and explicit removal cases.
Include unsupported custom SQL, privileged functions, source drift, reordered history, stale checksums, conflicting branches, and interrupted journal publication.
Test the next ordinary framework generation after a successful application. Require no duplicate or missing migration under the named supported workflow.
Test history reconciliation after a lost commit response and after restore into a fresh private feature database.
Separate a successful application query from successful generation, history, and restoration checks in the result matrix.

#### Approved application pilot and evidence handling

The operator chooses the pilot repository, feature, source baseline, prepared-parent export, budget profile, and admitted data scope.
A reference to Backkr motivates this proposal but does not grant access to every application resource or change its existing workflow.
Start private pilot processing only after the relevant sandbox, credential, runner, storage, package, and database boundary gates pass.
Use the private feature database and selected source. Never point the pilot at parent, staging, or production database credentials.

The pilot must exercise at least one supported schema change through review, application, generated clients, actual application checks, and final source preservation.
Include an interrupted attempt and recovery with current evidence and no repeated schema effect.
If application tooling requires unavailable Git metadata or another unsupported behavior, report that exact blocker rather than changing D-03A implicitly.
No claim of v1 readiness follows from public fixture success while a required D-30B pilot remains blocked.

Keep private source, database contents, logs, and evidence in the operator's local authorized storage.
The public repository receives synthetic fixtures and a support matrix with non-sensitive results only.
Do not publish private pilot artifacts, private paths, account identifiers, or internal database structure as documentation examples.
Selection of the pilot scope does not authorize uploading private application data.

| Future target | Action under approved D-30B | Rationale |
|---|---|---|
| `repository_profile.rs`, `drizzle_profile.rs` | Create | Bind supported layouts, version tuples, generation artifacts, and migration-history checks without repository-specific scheduler behavior. |
| `schemas/repository-profile-v1.schema.json`, `schemas/drizzle-profile-v1.schema.json` | Create | Define admitted source and framework inputs, compatibility scope, artifact identities, and unsupported outcomes. |
| `tests/drizzle_profile.rs`, `tests/drizzle_recovery.rs` | Create | Check generation, exact artifacts, metadata, continuation, interrupted application, and restoration. |
| `tests/fixtures/drizzle/manifest.json` | Create | Enumerate every public fixture, pinned input, mutation, expected result, and provenance entry for P-11. |
| `docs/repository-profiles.md` | Create | Explain supported Drizzle scope, private pilot handling, version changes, and admission blockers. |

D-30A remains an unselected alternative. The v1 inventory includes the Drizzle targets required by D-30B.
P-11 defines the approved fixture, role, metadata, packaging, and validation allocations. Additional tracked files require an inventory amendment.
These scoped tables describe component intent. P-11 remains authoritative for exact files and batches.

### Planning closure after D-30B

The accepted decisions cover the main execution, authority, retrieval, recovery, parser, and database adapter boundaries.
The author approved the completed contracts, qualification packages, inventory, and Detailed Implementation section.
The table records design closure separately from future runtime evidence.
No planning milestone authorizes probes or implementation.

| Priority | Design milestone | Closure and remaining execution gate |
|---|---|---|
| 1 | Contract and state reconciliation | The approved closing section defines fields for all 39 schemas, worker tools, revision guards, and lifecycle transitions. |
| 2 | Qualification work packages | Q-00 through Q-05 define inputs, finite authority, fixture scope, expected evidence, and stopping conditions. Actual inputs and results remain future work. |
| 3 | Inventory and contract reconciliation | P-11 maps all 166 earlier explicit targets into 454 unique paths with actions, dependency batches, rationale, and checks. |
| 4 | Final design reconciliation | Final predecessor reconciliation is complete. The author approved the final destination. Independent EGM Review found the actions in the resolution report. |

D-21A resolves the database adapter architecture. Its driver, revocation, credential, and crash qualification remains a major authority evidence gate.
D-20A similarly resolves parser lifecycle while leaving its exact containment tuple and coverage evidence open.
If either selected path fails qualification, require an explicit revised design rather than silently broaden worker or helper authority.
Documentation alone cannot complete these evidence gates.

### Recorded decision sequence after P-03

This table preserves the earlier decision sequence after P-03.
Later explicit approvals, P-11, and the closing contracts resolve its provisional references.
Unselected alternatives remain inactive. They cannot become automatic runtime fallbacks.

| Priority | Decision | Advice for v1 | Alternative and trade-off | Condition requiring revision |
|---|---|---|---|---|
| 1 | Source views and integration | D-03A, D-11A, and D-28A define snapshots, serialized candidates, and the Git adapter. The closing contracts define relevant revisions. | The author did not select in-container Git worktrees. | Required tool compatibility or copy costs require an explicit source-view amendment. |
| 2 | Worker identity and bridge | D-13A approves HTTPS, protected ticket delivery, and bounded grants. D-14A approves Keychain storage and local-account operator pairing. Exact bindings remain open. | Mutual TLS and a persistent backend stream remain unselected alternatives. | Secure bootstrap, revocation, or Docker-controlled routing cannot be demonstrated. |
| 3 | Gateway operations and initial adapters | The author approved operation-specific adapters and the runbook-scoped catalog. Exact provider bindings and compatibility remain open. | A general proxy was not selected as the authority model. | The chosen adapter cannot preserve required SDK behavior or constrain side effects. |
| 4 | Database and dependency environments | D-21A selects the database gate and facade. D-23A selects pinned toolchain images, checked downloads, and task-private installs. Exact pins and compatibility evidence remain open. | Direct worker access to upstream credentials is outside the approved boundary. | Required database brokering or platform-compatible dependency reuse remains unsupported. |
| 5 | Retrieval and EmbeddingGemma profile | The author approved MLX BF16/768, hybrid retrieval, structure-aware chunking, and a supervised external MLX engine approach. Exact dependencies remain open. | Approximate vector search remains an unselected alternative. | Corpus evaluation or laptop resource targets fail, or the selected MLX integration cannot reproduce the model pipeline. |
| 6 | UI and host lifecycle | D-22A adds Askama-rendered pages and bundled browser modules to the approved local interface, SSE, typed commands, and per-user lifecycle. | A native desktop interface adds platform integration and packaging work. | Required operating system integration cannot fit the browser interface. |
| 7 | Legacy transition | D-11A approves a distinct v1 state root, preserved legacy runs, checked optional history import, and conditional installation rollback. | In-place active-run conversion remains unselected. | Existing active runs cannot finish or export without loss. |
| 8 | Budgets, delivery, and retention | D-11A approves finite limits, persisted retries, explicit delivery authority, protected evidence retention, and preservation before cleanup. | Adaptive concurrency remains unselected. | The runbook lacks its required concrete limits or authorized delivery operations. |

The approved retrieval architecture uses native MLX and exact vector scoring with derived SQLite index generations.
D-17A selects the Rapid-MLX evaluation path. Exact runtime pins and numerical evidence remain open. The author selected no separate vector database.
An approximate index becomes justified only after the evaluation identifies the need.
D-19A bounds corpus and query work. Required measurements remain qualification gates.

D-19A defines candidate construction, source-unit deduplication, RRF, tie handling, and context limits.
The [exact ranking contract](#approved-ranking-and-context-defaults) is authoritative.

The inference runtime must demonstrate the selected EmbeddingGemma 2 tokenizer, prompts, pooling, projection, normalization, and text-only encoder configuration.
Generic support for another Gemma model does not establish compatibility.
Artifact pinning and numerical precision remain required before installation.

Database brokering requires its own protocol and permission tests.
A model API's HTTP credential injection does not establish compatibility with PostgreSQL or an application's ORM.
The first supported runbook must declare its actual database operations.
Unsupported database authority must block that workflow rather than fall back to unrestricted credentials.

The approved library families and exact candidate-input rules follow these interfaces.
Exact build pins remain Q-00 inputs rather than permission to select another architecture.
Later author decisions select the families and profiles described in their approved sections.

### P-11: approved unified file inventory and validation plan

The author approved D-30B and requested continued planning without implementation.
The author approved this unified inventory and requested continued final planning.
This section resolves the earlier scoped file tables into one explicit target inventory.
It lists 454 paths: 382 create actions, 14 change actions, and 58 retained legacy files.
No listed implementation file exists merely because it appears here.

All target paths are relative to the repository root.
A bare Rust basename in an earlier table resolves to its unique exact path below.
Existing full paths resolve directly. This table supersedes provisional path allocation in earlier sections.
Runtime-generated files follow their versioned manifests and do not become additional tracked source files.
Any new tracked helper, fixture, policy, migration, or build file requires an inventory amendment before implementation.

#### Shared fixture safety and fault cases

All test roots are private, disposable, and owned by the test instance.
Fixture setup records which paths and processes it created.
Teardown removes only those known resources after their writers stop.
Unexpected content or ownership creates a diagnostic failure and preserves the root.

Pure domain unit tests may use typed test builders.
Boundary tests use ordinary admission, grant, revision, and decoding paths.
A test must not disable production authentication or authorize an action by injecting an accepted result.
Test authority remains local to the disposable fixture.
Native trust, provider, database, and sandbox cases require their explicit real authority and gate.
An unavailable native prerequisite reports incomplete or skipped. It never supplies passing evidence.

Use deterministic clocks, IDs, and scheduling only through injected test dependencies.
Production builds expose no environment variable or request field that enables those controls.

The allocated fault support module must expose these test-only boundary IDs:

| Fault ID | Injection point | Required observable result |
| --- | --- | --- |
| `control_before_commit` | After guards, before the control transaction commits | No committed effect, event, or charge |
| `control_after_commit_before_ack` | After durable commit, before response | Repetition returns the original receipt without another effect |
| `artifact_before_publish` | After staging bytes, before immutable publication | No acknowledged complete artifact |
| `external_after_dispatch_before_receipt` | After external dispatch, before a classified receipt | Persist uncertainty and reconcile before another effect |
| `cleanup_after_preserve_before_remove` | After checked preservation, before owned-resource removal | Resume the same cleanup generation without repeated delivery or coding |

Each fixture records which boundary ran and checks the corresponding state and retained bytes.
Helpers may use ordinary private APIs. Their public evidence must still exercise the production guard under test.

Use the five allocated tests/support modules and current state/preservation fixtures.
This contract adds no tracked file, dependency, production bypass, or native runtime authority.

#### Planned package layout and legacy boundary

Use the root Cargo package for the single trusted host binary and library.
Place its implementation under `rust/` so the existing Python `src/ub_execute/` tree remains unchanged.
Use small workspace packages for shared wire types, the Linux worker, and the fresh parser helper.
These packages do not introduce another trusted network service or a container per task.
Host integration tests remain under `tests/`, beside retained legacy Python tests.

Only the protocol package supplies shared worker types. Worker builds must not link the host authority, Keychain, or control-store modules.
The parser package accepts bounded source bytes and cannot import host service authority.
Release binaries and qualification results must record their real feature set and artifact identity.
A minimal qualification build cannot claim the complete runtime contract or activate production execution.

Create the v1 skill source under `skills/spec-relay/`.
Retain `skills/ub-execute/`, its launcher, and the Python installer unchanged.
The current installed legacy skill may point directly at those files. Editing them during a rewrite could change active behavior before activation.
The v1 installer instead previews a separate versioned registration and records any later operator-approved replacement.

The checked vendored trees remain external pinned inputs, with no planned changes or removals.
The parser fixture named `sample.py` is input data, not a new Python service.
External analyzer and MLX code retain their upstream languages under the approved Rust rewrite boundary.
No file deletion is part of this inventory.

#### Dependency-ordered implementation batches

The following batches describe future work only.
D-24A qualification-first gates control progression. A file's batch permits implementing that module, not bypassing its acceptance gate.

| Batch | Dependencies | Scope and required exit |
|---|---|---|
| I1 | Approved detailed plan and explicit implementation authorization | Resolve candidate inputs, build pure contracts and storage foundations, define fixture data, and check the bounded qualification manifests. Q-00 must identify the actual build and unresolved inputs. |
| I2 | I1 and relevant Q-00 results | Implement actual worker, transport, identity, source, provider, and sandbox adapters. Prove required Q-01 boundaries with public inputs before using private application data. |
| I3 | I1 and the relevant I2 boundaries | Implement package environments, database roles, both poolers, typed schema, and pinned Drizzle history. Pass Q-02 and the environment cases in Q-04 with public fixtures. |
| I4 | I1 and the required host authority and artifact boundaries | Implement fresh parser and native MLX integration, exact retrieval, and evaluation. Pass Q-03 using the approved numerical, access, containment, and resource gates. |
| I5 | Required I2, I3, and I4 boundary results | Complete durable orchestration, graph, operator UI, quality adapters, preservation, and installation. Pass the remaining Q-04 cases without weakening failed boundaries. |
| I6 | Relevant public qualification and current operator pilot authority | Run complete public Q-05 acceptance, then the required private pilot and recovery cases. No activation while a required result remains blocked or incomplete. |
| Retain | Existing baseline | Preserve the listed legacy files. They remain behavior references and cannot supply new sandbox, Rust, or provider evidence. |

Initial adapter implementations use these same planned source files with candidate status.
Do not create unlisted throwaway spike files or treat a different prototype as evidence for the final path.
If qualification requires an additional experimental file, record its path, access, rationale, and eventual disposition before creating it.
Recheck affected gates whenever source, configuration, build, platform, or protocol inputs change.

#### Batch build contract

The workspace contains the host package, protocol package, worker package, and parser package from I1.
The following workspace manifests and crate roots belong to I1:

- `crates/spec-relay-worker/Cargo.toml`, `src/lib.rs`, and `src/main.rs` within that package.
- `crates/spec-relay-parser/Cargo.toml` and `src/main.rs` within that package.

The I1 worker and parser roots expose no execution capability.
Their runtime binaries require `worker-runtime` and `parser-runtime`, respectively.
Those features become available only with the corresponding complete I2 and I4 implementations.
An unavailable operation returns unsupported. A skeleton cannot report qualification success.

Set `default-members` to the host and protocol packages. Set host `default` features to the empty list.
Use the following cumulative feature dependencies:

| Feature | Required features | First implementation batch |
|---|---|---|
| `qualification-core` | None | I1 |
| `boundary-adapters` | `qualification-core` | I2 |
| `database-adapters` | `boundary-adapters` | I3 |
| `knowledge-adapters` | `boundary-adapters` | I4 |
| `workflow` | `database-adapters`, `knowledge-adapters` | I5 |
| `operator-ui` | `workflow` | I5 |
| `full-runtime` | `operator-ui` | I5 |

I4 remains independent of I3 qualification. It can build with `knowledge-adapters` without enabling database modules.
Module declarations, optional dependencies, routes, and native bindings use the same feature boundary.
An unavailable feature cannot register its production route or case implementation.

Set `autotests = false` for the host package.
Add a `[[test]]` declaration only when that batch creates its test source and all required production modules.
The test target name equals its file stem. Its `path` equals the exact inventory path.
Its `required-features` contains the feature shown below.
Do not declare missing future test paths in an earlier manifest.

| Batch and required host feature | Exact host integration-test stems |
|---|---|
| I1 / `qualification-core` | `contracts`, `migrations`, `operations`, `qualification_manifest`, `store` |
| I2 / `boundary-adapters` | `budget_admission`, `certificate_lifecycle`, `compatibility_admission`, `git_adapter`, `git_recovery`, `grant_recovery`, `model_gateway`, `package_gateway`, `reservations`, `source_views`, `worker_bootstrap`, `worker_model_auth`, `worker_transport` |
| I3 / `database-adapters` | `database_leases`, `database_protocol`, `database_roles`, `database_snapshot`, `dependency_install`, `drizzle_profile`, `drizzle_recovery`, `schema_execution`, `schema_recovery` |
| I4 / `knowledge-adapters` | `chunking`, `embedding_conformance`, `embedding_profile`, `embedding_runtime`, `index_generation`, `native_engine_boundary`, `parser_boundary`, `retrieval_acceptance`, `retrieval_capacity`, `retrieval` |
| I5 / `full-runtime` | `activation`, `backup_authority`, `backup_recovery`, `cleanup`, `completion`, `drift_review`, `graph_records`, `intent_amendment`, `legacy_import`, `operator_auth`, `operator_ui`, `quality_integration`, `quality`, `recovery`, `scheduler` |
| I6 / `full-runtime` | `end_to_end`, `private_pilot` |

Each test target belongs to the first batch listed in this table.
Do not create another test file to satisfy the reallocation.
Native and private cases retain their explicit admission gates within these targets.
An ignored or gated case cannot supply qualification evidence.

For each batch, run host `cargo check`, `cargo clippy`, and offline `cargo test` with:
`--locked -p spec-relay --no-default-features --features <batch-feature>`.
Use `--all-targets` for check and clippy. Pass `-- -D warnings` to clippy.
Use `--lib --tests` for host test selection.
Run protocol package tests separately. `cargo fmt --all -- --check` covers all existing workspace sources.

C0 uses `qualification-core` and the final design path in `--design`.
C3 through C9 use the feature that owns their milestone, rather than an empty default feature set.
Use `boundary-adapters` for Q-01, `database-adapters` for Q-02, and `knowledge-adapters` for Q-03.
Q-04 and Q-05 use `full-runtime` after I5.
The I3 environment-only Q-04 case uses `database-adapters` and cannot run the operator-interface case.

Worker package checks run in the qualified Linux ARM64 environment with `--features worker-runtime`.
Parser package checks use `--features parser-runtime` after I4.
Full host `--all-features` checks start at I5. They cannot select a missing earlier implementation.

Qualification cases must use the allocated `rust/qualification.rs` dispatcher and the module that owns the tested boundary.
Early Q-01 through Q-03 cases use admitted synthetic records and real selected adapters.
They do not depend on the unfinished I5 scheduler or UI, and cannot claim complete workflow acceptance.

**Acceptance:** For every batch, manifest inspection finds no missing member, source, or test target.
Each enabled test imports only modules available in that feature set.
The complete manifest still lists every planned test exactly once after I6.

Cargo documents explicit target selection and `required-features` in its [target reference](https://doc.rust-lang.org/cargo/reference/cargo-targets.html).
The table above defines the accepted Spec Relay build policy.

#### Future validation commands

This table defines future CLI interfaces and build commands.
They do not run during drafting. The CLI subcommands themselves belong to the I1 implementation.
Run them from the repository root unless a different working directory appears in the row.
Qualification requires the exact reviewed Spec Relay checkout and operator-admitted isolated state, not an arbitrary application directory.

Before native qualification, the operator supplies two non-secret absolute paths:
`SPEC_RELAY_QUAL_PROFILE` identifies the admitted profile file.
`SPEC_RELAY_QUAL_EVIDENCE` identifies private evidence storage outside the public source tree.
These variables contain references, not credentials. Missing profile fields or budgets stop the command before execution.
Credentials remain in the purpose-bound trusted store and reach only the qualified transport or helper.

| Check | Exact future command or commands | Expected result and limit |
|---|---|---|
| C0 | `cargo run --locked -p spec-relay --no-default-features --features qualification-core -- plan check --design docs/designs/spec-relay-autonomous-feature-harness.md --inventory qualification/file-inventory.json --through I6` | Check declared paths, actions, local schema references, fixture coverage, provenance, and unresolved gates. Earlier batches use their exact batch value. This command must not run probes or apply configuration. |
| C1 | `cargo fmt --all -- --check`, the exact batch check and clippy commands in Batch build contract, and `cargo test --locked -p spec-relay-protocol` | Use the declared batch feature. Full host all-features checks start in I5. Record compiler, features, SQLite, and native libraries. |
| C2 | `cargo test --locked -p spec-relay --no-default-features --features <batch-feature> --lib --tests` | Exercise offline behavior against synthetic isolated state. Native and private tests require explicit qualification and remain reported as unexecuted until their gates run. No ignored test counts as passing a boundary. |
| C3 | `cargo run --locked -p spec-relay --no-default-features --features boundary-adapters -- qualify run --manifest qualification/manifest.json --milestone Q-01 --profile-file "$SPEC_RELAY_QUAL_PROFILE" --evidence-dir "$SPEC_RELAY_QUAL_EVIDENCE"` | Exercise actual sandbox, bootstrap, runner, provider, Git, and transport cases. Run `cargo test --locked -p spec-relay-worker --features worker-runtime --target aarch64-unknown-linux-gnu` only inside its registered Linux qualification environment. Unit results do not replace tests of the release worker image. |
| C4 | `cargo run --locked -p spec-relay --no-default-features --features database-adapters -- qualify run --manifest qualification/manifest.json --milestone Q-02 --profile-file "$SPEC_RELAY_QUAL_PROFILE" --evidence-dir "$SPEC_RELAY_QUAL_EVIDENCE"` followed by the same command with `--milestone Q-04 --case environment` | Exercise actual database clients, both poolers, phase fencing, schema journal, Drizzle history, package access, and task-private installs. Use disposable public databases and exact candidate versions. |
| C5 | `cargo run --locked -p spec-relay --no-default-features --features knowledge-adapters -- qualify run --manifest qualification/manifest.json --milestone Q-03 --profile-file "$SPEC_RELAY_QUAL_PROFILE" --evidence-dir "$SPEC_RELAY_QUAL_EVIDENCE"` and `cargo test --locked -p spec-relay-parser --features parser-runtime` | Require actual native denial tests, numerical conformance, retrieval metrics, capacity, and resource results. Parser unit tests do not qualify its operating system policy. |
| C6 | In `tests/browser`, run `npm ci --ignore-scripts`, `npx --no-install playwright install chromium`, and `npx --no-install playwright test --project=chromium`. Also run the qualifier with `--features full-runtime` and `--milestone Q-04 --case operator-interface`. | Use only the test service's pairing path and synthetic data. Record package and browser pins. Actual advertised macOS browser trust and pairing remain separate cases with no ignored certificate errors. |
| C7 | `cargo run --locked -p spec-relay --no-default-features --features full-runtime -- qualify run --manifest qualification/manifest.json --milestone Q-05 --profile-file "$SPEC_RELAY_QUAL_PROFILE" --evidence-dir "$SPEC_RELAY_QUAL_EVIDENCE"` | Exercise graph, recovery, evidence, delivery, local backups, restore-before-cleanup, and the separately admitted private pilot. Report each case and its data authority. A public pass cannot complete the required pilot. |
| C8 | `cargo test --locked -p spec-relay --no-default-features --features full-runtime --test activation --test compatibility_admission` and `cargo run --locked -p spec-relay --no-default-features --features full-runtime -- install plan --profile-file "$SPEC_RELAY_QUAL_PROFILE"` | Test only private simulated registrations and produce a concrete read-only activation preview. Do not install, trust, replace, or publish anything from these checks. |
| C9 | `cargo run --locked -p spec-relay --no-default-features --features full-runtime -- qualify run --manifest qualification/manifest.json --milestone Q-05 --case quality-profile --profile-file "$SPEC_RELAY_QUAL_PROFILE" --evidence-dir "$SPEC_RELAY_QUAL_EVIDENCE"` | Run pinned analyzers only inside the feature. Preserve unsupported language and coverage results. Required unsupported checks block acceptance instead of becoming a pass. |

The local review import uses the qualification-core feature and the [qualification review import contract](#qualification-review-import-v1).
SPEC_RELAY_QUAL_REVIEW identifies its non-secret operator-owned input file.
It records review evidence and updates the checked pending result without starting a case, model, agent, or probe.
For retrieval evaluation, it also atomically publishes the derived normalized record through the registered measured-case callback.
Q-03 registers retrieval_judgments_v1 before retrieval_evaluation_v1. Existing qualify run and qualify review import interfaces remain unchanged.
The [evaluation contract](#retrieval-evaluation-review-and-publication-v1) defines dispatch prerequisites and publication checks.

The qualifier dispatches only its registered case implementations and exact test targets.
It does not accept arbitrary commands, paths, profiles, or application scripts from worker input.
Case prerequisites, expected denials, deadlines, resource limits, and output identities appear in `qualification/manifest.json`.
Default tests cannot open a private database, invoke a model, prompt for production Keychain items, or change real registrations.
Tests use explicit private configuration paths rather than replacing the operator's home or Codex directory variables.

#### Unified target list

Checks joined with `+` all apply. A qualification gate means the actual boundary test, not only a successful build.
The listed fixtures are public source inputs or later reviewed golden data.
Generated test directories, synthetic repositories, private keys, ports, database names, and per-run outputs remain disposable runtime state.
Their creation must follow the case manifest and never add unlisted tracked files.
The reference corpus explicitly excludes queries, relevance labels, golden answers, and evaluation source from eligible retrieval content.

| Batch | Exact target | Action | Change and rationale | Checks |
|---|---|---|---|---|
| I1 | `./.github/workflows/rust.yml` | Create | Build public host and worker checks without claiming local hardware or provider qualification. | C1 |
| I1 | `./.gitignore` | Change | Exclude build and test outputs while keeping private qualification state outside the repository. | C0 |
| I1 | `./Cargo.lock` | Create | Freeze resolved dependency versions and checksums after authorized candidate resolution. | C1 |
| I1 | `./Cargo.toml` | Create | Define the host package, helper workspace, platform features, and bounded dependency families. | C1 |
| I1 | `./crates/spec-relay-protocol/Cargo.toml` | Create | Keep pure contract dependencies separate from macOS authority and native helper dependencies. | C1 |
| I1 | `./crates/spec-relay-protocol/src/errors.rs` | Create | Represent denied, unsupported, retryable, uncertain, and completed outcomes. | C1 |
| I1 | `./crates/spec-relay-protocol/src/identifiers.rs` | Create | Define typed identities, revisions, operation digests, and bounded path representations. | C1 |
| I1 | `./crates/spec-relay-protocol/src/lib.rs` | Create | Export shared versioned worker and host message types. | C1 |
| I1 | `./crates/spec-relay-protocol/src/messages.rs` | Create | Define bounded worker requests, replies, events, and receipt envelopes. | C1 |
| I1 | `./crates/spec-relay-protocol/tests/wire_contract.rs` | Create | Reject unknown fields, excessive inputs, invalid identifiers, and unsupported wire versions. | C1 |
| I1 | `./migrations/control/0001_core.sql` | Create | Initialize isolated v1 identity, runs, operations, events, and schema version. | C1+C4 |
| I1 | `./migrations/control/0002_identity.sql` | Create | Persist capability verifiers, epochs, revocations, and operator-session metadata. | C1+C4 |
| I1 | `./migrations/control/0003_version.sql` | Create | Persist source references, reservations, integration intents, and publication receipts. | C1+C4 |
| I1 | `./migrations/control/0004_environment.sql` | Create | Persist resource generations, leases, profiles, and usage reservations. | C1+C4 |
| I1 | `./migrations/control/0005_knowledge_graph.sql` | Create | Persist accepted provenance, immutable index references, graph revisions, and amendments. | C1+C4 |
| I1 | `./migrations/control/0006_execution_evidence.sql` | Create | Persist assignments, attempts, retries, evidence, reviews, and drift decisions. | C1+C4 |
| I1 | `./migrations/control/0007_preservation_activation.sql` | Create | Persist inventory, backup destinations, cleanup state, activation, and conditional rollback. | C1+C4 |
| I1 | `./packaging/assets.manifest.json` | Create | Allowlist embedded templates, styles, and scripts with release identities. | C1 |
| I1 | `./packaging/database/pgbouncer.ini.in` | Create | Define owner-only trusted broker sockets, predefined database roles, and finite session limits. | C0+C4 |
| I1 | `./packaging/database/role-profile.json` | Create | Define reader, test-writer, schema, provisioning, and history privileges without passwords. | C0+C4 |
| I1 | `./packaging/dependencies.lock.json` | Create | Record native libraries, analyzers, grammars, engines, and artifact provenance beyond Cargo. | C1 |
| I1 | `./packaging/install-manifest.json` | Create | Describe separate v1 registration, source targets, receipts, and conditional rollback. | C1 |
| I1 | `./packaging/macos/entitlements.plist` | Create | Declare only qualified host signing requirements without claiming App Sandbox isolation. | C0+C8 |
| I1 | `./packaging/macos/policies/git-https.sb.in` | Create | Confine registered Git transport and credential bridge resources separately from local operations. | C0+C3 |
| I1 | `./packaging/macos/policies/git-local.sb.in` | Create | Confine Git object operations to registered repository and staging resources. | C0+C3 |
| I1 | `./packaging/macos/policies/mlx.sb.in` | Create | Grant only qualified model, runtime, Metal, scratch, IPC, and local serving access. | C0+C5 |
| I1 | `./packaging/macos/policies/parser.sb.in` | Create | Grant only fresh parser input and bounded runtime resources without host or network access. | C0+C5 |
| I1 | `./packaging/macos/service.plist.in` | Create | Describe the separately activated per-user service without installing it during drafting. | C0+C8 |
| I1 | `./packaging/macos/signing-profile.json` | Create | Bind operator-selected signing identity, binaries, entitlements, and qualification inputs. | C0+C8 |
| I1 | `./packaging/worker/analyzers.lock.json` | Create | Pin external analyzer runtimes and Python dependencies without first-party Python service code. | C0+C8 |
| I1 | `./packaging/worker/Dockerfile` | Create | Build separate worker, qualification, and bounded trusted-database targets with pinned identities. | C0+C8 |
| I1 | `./packaging/worker/network-policy.json` | Create | Deny undeclared host, peer, LAN, metadata, and provider routes. | C0+C8 |
| I1 | `./packaging/worker/pgbouncer.ini.in` | Create | Define predefined local facade aliases and private ephemeral credential references. | C0+C4 |
| I1 | `./packaging/worker/release-profile.json` | Create | Bind the exact image, architecture, binaries, skills, tools, and admitted startup contract. | C0+C8 |
| I1 | `./packaging/worker/sandbox-kit.json` | Create | Declare the selected mountless backend format with no host skills or workspace mounts. | C0+C8 |
| I1 | `./qualification/file-inventory.json` | Create | Mirror the approved path inventory and reject unlisted implementation or fixture changes. | C1 |
| I1 | `./qualification/manifest.json` | Create | List milestone prerequisites, budgets, review coverage, and no-feature cases. Order retrieval_judgments_v1 before retrieval_evaluation_v1 and require both reviews. | C1 |
| I1 | `./qualification/profiles/api-candidate.json` | Create | Describe the optional API route and metering evidence without granting spending permission. | C0+C3 |
| I1 | `./qualification/profiles/browser-candidate.json` | Create | Bind actual browser versions, trust setup, pairing, and automated test builds. | C0+C6 |
| I1 | `./qualification/profiles/budget-example.json` | Create | Show required finite fields as non-active operator input examples. | C0+C3 |
| I1 | `./qualification/profiles/database-candidate.json` | Create | Bind PostgreSQL, poolers, snapshot tools, the database envelope, roles, journal, and TLS. | C0+C4 |
| I1 | `./qualification/profiles/drizzle-candidate.json` | Create | Bind the pinned ORM, Kit, driver, runtime, source layout, and metadata fixture identities. | C0+C4 |
| I1 | `./qualification/profiles/embedding-candidate.json` | Create | Bind Google and MLX artifacts, engine entry point, tokenizer, reference encoder, and containment inputs. | C0+C5 |
| I1 | `./qualification/profiles/host-candidate.json` | Create | Record exact host, signing, library, filesystem, and runtime inputs before testing. | C0+C3 |
| I1 | `./qualification/profiles/subscription-candidate.json` | Create | Describe the unproved subscription route and required secret-exclusion evidence without credentials. | C0+C3 |
| I1 | `./qualification/profiles/worker-candidate.json` | Create | Record the exact sandbox, image, bridge, runner, transport, and network candidate. | C0+C3 |
| I1 | `./qualification/support-matrix.json` | Create | Distinguish candidates, qualified tuples, exclusions, and required private-pilot status. | C1 |
| I1 | `./rust-toolchain.toml` | Create | Pin the Rust compiler and required build targets without installing them during drafting. | C1 |
| I1 | `./rust/config.rs` | Create | Resolve registered configuration and reject missing limits or unknown policy versions. | C1 |
| I1 | `./rust/control/admission.rs` | Create | Check reviewed intent, resource authority, and qualified profiles before creating work. | C1+C2 |
| I1 | `./rust/control/artifacts.rs` | Create | Publish complete immutable content before acknowledging its metadata. | C1+C2 |
| I1 | `./rust/control/budget_profile.rs` | Create | Resolve approved profiles and preserve aggregate reservations across restarts. | C1+C2 |
| I1 | `./rust/control/events.rs` | Create | Persist event sequence positions and consistent snapshot boundaries. | C1+C2 |
| I1 | `./rust/control/migrations.rs` | Create | Apply only packaged control-schema migrations and reject unknown newer versions. | C1+C2 |
| I1 | `./rust/control/mod.rs` | Create | Define the shared persistence and policy module boundary. | C1+C2 |
| I1 | `./rust/control/operations.rs` | Create | Bind operation identifiers, request digests, outcomes, and reconciliation ownership. | C1+C2 |
| I1 | `./rust/control/store.rs` | Create | Own bounded SQLite connections, WAL durability, and the serialized writer. | C1+C2 |
| I1 | `./rust/error.rs` | Create | Return typed failures, uncertainty, and retry conditions without credential values. | C1 |
| I1 | `./rust/lib.rs` | Create | Expose typed host modules for the single service and its behavioral tests. | C1 |
| I1 | `./rust/main.rs` | Create | Define versioned CLI, service, MCP bridge, qualification, and installation entry points. | C1 |
| I1 | `./rust/mcp.rs` | Create | Expose approved operations through authenticated transports without a generic host command tool. | C1 |
| I1 | `./rust/plan_check.rs` | Create | Check inventory, local schema references, fixture coverage, and planning gates without executing qualification. | C0+C1 |
| I1 | `./rust/qualification.rs` | Create | Run registered cases and import bounded reviews. Publish measured-case review, reviewed case, and matched evaluation atomically with exact guards. | C1 |
| I1 | `./schemas/backup-destination-receipt-v1.schema.json` | Create | Distinguish finalized restoration sets from checked copies and their actual protection properties. | C0+C1 |
| I1 | `./schemas/backup-profile-v1.schema.json` | Create | Define local-only protection and versioned destination receipts without activating the deferred external engine. | C0+C1 |
| I1 | `./schemas/budget-profile-v1.schema.json` | Create | Define finite limits, profile revisions, lower overrides, consumption, and amendment authority. | C0+C1 |
| I1 | `./schemas/check-evidence-v1.schema.json` | Create | Bind tests and analyzer outputs to current source, environment, intent, and execution provenance. | C0+C1 |
| I1 | `./schemas/chunk-manifest-v1.schema.json` | Create | Bind exact source spans, tokenizer limits, extraction methods, and coverage outcomes. | C0+C1 |
| I1 | `./schemas/compatibility-profile-v1.schema.json` | Create | Bind candidate inputs, qualification states, exclusions, and evidence provenance. | C0+C1 |
| I1 | `./schemas/database-lease-v1.schema.json` | Create | Bind feature, database, phase, role, epoch, expiry, limits, and revocation state. | C0+C1 |
| I1 | `./schemas/dependency-receipt-v1.schema.json` | Create | Record installation inputs, outputs, readiness, interrupted state, and provenance. | C0+C1 |
| I1 | `./schemas/drizzle-profile-v1.schema.json` | Create | Bind pinned framework layouts, source artifacts, history rules, and unsupported outcomes. | C0+C1 |
| I1 | `./schemas/embedding-profile-v1.schema.json` | Create | Bind Google checkpoint provenance, tokenizer, prompts, precision, dimensions, and cache identity. | C0+C1 |
| I1 | `./schemas/embedding-runtime-v1.schema.json` | Create | Define bounded engine readiness, input identity, output order, cancellation, and failure. | C0+C1 |
| I1 | `./schemas/environment-profile-v1.schema.json` | Create | Bind image, platform, toolchain, dependency, database, and fixture revisions. | C0+C1 |
| I1 | `./schemas/file-inventory-v1.schema.json` | Create | Define exact planned paths, actions, dependencies, checks, and inventory amendment receipts. | C0+C1 |
| I1 | `./schemas/gateway-operation-v1.schema.json` | Create | Restrict named operations, registered resources, provider fields, budgets, and result redaction. | C0+C1 |
| I1 | `./schemas/git-profile-v1.schema.json` | Create | Define Git executables, object formats, operations, process policy, and remote restrictions. | C0+C1 |
| I1 | `./schemas/graph-transition-v1.schema.json` | Create | Define typed graph mutations, expected revisions, scope, and transition receipts. | C0+C1 |
| I1 | `./schemas/intent-amendment-v1.schema.json` | Create | Bind exact intent diffs, review, impact, approval, and stale-state rejection. | C0+C1 |
| I1 | `./schemas/intent-revision-v1.schema.json` | Create | Define immutable requirements, acceptance, constraints, non-goals, and author provenance. | C0+C1 |
| I1 | `./schemas/model-provider-profile-v1.schema.json` | Create | Distinguish subscription and API authority, account references, routes, metering, and qualification. | C0+C1 |
| I1 | `./schemas/native-engine-policy-v1.schema.json` | Create | Bind engine process access, native runtime inputs, and required denial probes. | C0+C1 |
| I1 | `./schemas/operation-receipt-v1.schema.json` | Create | Define request identity, durable intent, known result, safe retry, and uncertain external outcome. | C0+C1 |
| I1 | `./schemas/operator-auth-v1.schema.json` | Create | Define browser challenges, session metadata, pairing receipts, expiry, and revocation without secrets. | C0+C1 |
| I1 | `./schemas/operator-view-v1.schema.json` | Create | Define authorized projections, state revisions, stream positions, and command outcomes. | C0+C1 |
| I1 | `./schemas/parser-job-v1.schema.json` | Create | Define bounded batches, source hashes, language profiles, spans, coverage, and limits. | C0+C1 |
| I1 | `./schemas/preservation-manifest-v1.schema.json` | Create | Inventory all feature output and bind ownership, retained content, restoration, and cleanup eligibility. | C0+C1 |
| I1 | `./schemas/private-pilot-v1.schema.json` | Create | Declare pilot source, data, environment, budgets, boundary prerequisites, and private evidence location. | C0+C1 |
| I1 | `./schemas/qualification-result-v1.schema.json` | Create | Define case/check variants, qualification-only reviews, bound execution evidence, and reviewed qualification guards. | C0+C1 |
| I1 | `./schemas/quality-profile-v1.schema.json` | Create | Define UB progression, analyzer pins, supported languages, finite checks, and explicit unsupported results. | C0+C1 |
| I1 | `./schemas/recovery-manifest-v1.schema.json` | Create | Bind a consistent restoration set and its protected objects, operation uncertainty, and recovery classes. | C0+C1 |
| I1 | `./schemas/repository-profile-v1.schema.json` | Create | Declare admitted source layout, generators, checks, metadata, and exact compatibility scope. | C0+C1 |
| I1 | `./schemas/retrieval-evaluation-v1.schema.json` | Create | Bind corpora, frozen judgments, metrics, target thresholds, resources, and measurement evidence. | C0+C1 |
| I1 | `./schemas/retrieval-generation-v1.schema.json` | Create | Define immutable index partitions, provenance, encoding profile, publication, and retained references. | C0+C1 |
| I1 | `./schemas/run-admission-v1.schema.json` | Create | Bind approved spec, runbook, source, profiles, effective budgets, delivery, and operator authority. | C0+C1 |
| I1 | `./schemas/schema-plan-v1.schema.json` | Create | Define typed DDL, exact compiler and preview identities, prior state, authority, and postconditions. | C0+C1 |
| I1 | `./schemas/schema-receipt-v1.schema.json` | Create | Distinguish database commit evidence, journal identity, SQLite reconciliation, and uncertainty. | C0+C1 |
| I1 | `./schemas/source-manifest-v1.schema.json` | Create | Define exact path, mode, blob, link, object format, and source-revision identity. | C0+C1 |
| I1 | `./schemas/task-assignment-v1.schema.json` | Create | Bind scope, reservations, native attribution, requested models, attempts, and context revisions. | C0+C1 |
| I1 | `./schemas/worker-message-v1.schema.json` | Create | Define versioned worker requests and host responses without administrative handler access. | C0+C1 |
| I1 | `./schemas/worker-provisioning-v1.schema.json` | Create | Define public bootstrap metadata, instance binding, ticket receipt, and generation ownership. | C0+C1 |
| I1 | `./tests/fixtures/backup/generations.jsonl` | Create | Define complete, partial, corrupt, retained, and obsolete-authority local recovery cases. | C0+C2+C7 |
| I1 | `./tests/fixtures/contracts/intake.valid.json` | Create | Provide a complete public specification intake with bounded authority. | C0+C2+C3 |
| I1 | `./tests/fixtures/contracts/invalid.jsonl` | Create | Define missing, oversized, unsupported, and cross-principal contract cases. | C0+C2+C3 |
| I1 | `./tests/fixtures/database/baseline.sql` | Create | Define public tables, constraints, rows, and baseline audit cases. | C0+C2+C4 |
| I1 | `./tests/fixtures/database/data.csv` | Create | Supply synthetic test data without copied application content. | C0+C2+C4 |
| I1 | `./tests/fixtures/database/expected.json` | Create | Define baseline fingerprints, effective privileges, journals, and known or uncertain outcomes. | C0+C2+C4 |
| I1 | `./tests/fixtures/database/faults.jsonl` | Create | Define lease, commit, cancellation, role, timeout, and delayed-backend interruptions. | C0+C2+C4 |
| I1 | `./tests/fixtures/database/protocol.jsonl` | Create | Enumerate actual PostgreSQL client operations through the complete broker path. | C0+C2+C4 |
| I1 | `./tests/fixtures/database/roles.sql` | Create | Define disposable public role and privilege fixtures for boundary tests. | C0+C2+C4 |
| I1 | `./tests/fixtures/drizzle/cases.jsonl` | Create | Define supported schema edits, stale hashes, branch conflicts, and unsupported custom SQL. | C0+C2+C4 |
| I1 | `./tests/fixtures/drizzle/expected.json` | Create | Bind complete expected history and subsequent-generation behavior for each public case. | C0+C2+C4 |
| I1 | `./tests/fixtures/drizzle/golden.bundle.json` | Create | Capture exact public source, SQL, snapshots, and journals from reviewed pinned generation. | C0+C2+C4 |
| I1 | `./tests/fixtures/drizzle/manifest.json` | Create | Bind pinned source provenance, every fixture case, required generation, and expected history. | C0+C2+C4 |
| I1 | `./tests/fixtures/drizzle/profile.json` | Create | Pin the candidate ORM, Kit, driver, runtime, layout, and supported schema subset. | C0+C2+C4 |
| I1 | `./tests/fixtures/environment/cases.jsonl` | Create | Define input revisions, private directory ownership, cache poisoning, and storage limits. | C0+C2+C4 |
| I1 | `./tests/fixtures/environment/manifest.json` | Create | Enumerate dependency, native-package, workspace, script, and recovery cases. | C0+C2+C4 |
| I1 | `./tests/fixtures/environment/registry-responses.json` | Create | Provide synthetic scoped-package responses, redirects, access changes, and invalid content. | C0+C2+C4 |
| I1 | `./tests/fixtures/environment/workspace/package.json` | Create | Define a small local-workspace dependency fixture without copying host packages. | C0+C2+C4 |
| I1 | `./tests/fixtures/environment/workspace/packages/local/index.js` | Create | Provide deterministic local package behavior for source and dependency identity tests. | C0+C2+C4 |
| I1 | `./tests/fixtures/environment/workspace/packages/local/package.json` | Create | Define the linked local package whose private view must retain independent writes. | C0+C2+C4 |
| I1 | `./tests/fixtures/git/bytes.json` | Create | Preserve exact test bytes and encoded path cases without executable host fixtures. | C0+C2+C3 |
| I1 | `./tests/fixtures/git/config-canaries.json` | Create | Define forbidden hooks, filters, includes, helpers, redirects, and alternate stores. | C0+C2+C3 |
| I1 | `./tests/fixtures/git/scenarios.jsonl` | Create | Generate isolated repositories with conflicts, races, modes, history, and interrupted refs. | C0+C2+C3 |
| I1 | `./tests/fixtures/graph/scenarios.jsonl` | Create | Define intent, plan, drift, impact, cycle, and amendment cases. | C0+C2+C7 |
| I1 | `./tests/fixtures/identity/canaries.json` | Create | Name synthetic secrets and forbidden resource markers generated only in private test state. | C0+C2+C3 |
| I1 | `./tests/fixtures/identity/cases.jsonl` | Create | Define pairing, capability, expiry, peer, origin, and restoration denial cases. | C0+C2+C3 |
| I1 | `./tests/fixtures/knowledge/capacity.json` | Create | Define deterministic corpus expansion, queue loads, and bounded measurement samples. | C0+C2+C5 |
| I1 | `./tests/fixtures/knowledge/corpus.manifest.json` | Create | Allowlist eligible public source units and exclude queries, labels, expected answers, and evaluation code. | C0+C2+C5 |
| I1 | `./tests/fixtures/knowledge/evaluation-profile.json` | Create | Record approved counts, splits, formulae, packing, capacity, and measured-condition requirements. | C0+C2+C5 |
| I1 | `./tests/fixtures/knowledge/expected-results.json` | Create | Record exact lookup and access invariants without replacing graded relevance judgment. | C0+C2+C5 |
| I1 | `./tests/fixtures/knowledge/judgments.jsonl` | Create | Freeze independently reviewed source-unit grades and required evidence spans. | C0+C2+C5 |
| I1 | `./tests/fixtures/knowledge/queries.jsonl` | Create | Define exact, semantic, documentation, misleading, and missing-answer query partitions. | C0+C2+C5 |
| I1 | `./tests/fixtures/knowledge/reference-inputs.jsonl` | Create | Define at least 64 exact formatted inputs and their tokenizer and pooling identities. | C0+C2+C5 |
| I1 | `./tests/fixtures/knowledge/reference-vectors.json` | Create | Store provenance-bound FP32 reference results only after qualified reference execution. | C0+C2+C5 |
| I1 | `./tests/fixtures/legacy/expected.json` | Create | Bind imported provenance and rejected unsupported or live legacy state. | C0+C2+C7 |
| I1 | `./tests/fixtures/legacy/export.json` | Create | Provide an isolated synthetic supported legacy export without credentials or active ownership. | C0+C2+C7 |
| I1 | `./tests/fixtures/native-engine/cases.jsonl` | Create | Define denied host resources, listeners, outbound routes, IPC, and process restart cases. | C0+C2+C5 |
| I1 | `./tests/fixtures/native-engine/manifest.json` | Create | Bind the exact native engine, policy, canaries, access expectations, and runtime measurements. | C0+C2+C5 |
| I1 | `./tests/fixtures/operator/commands.jsonl` | Create | Define stale amendments, lost replies, duplicate actions, and forbidden authority changes. | C0+C2+C6 |
| I1 | `./tests/fixtures/operator/events.jsonl` | Create | Define replay, duplicate, gap, epoch, redaction, and session-expiry cases. | C0+C2+C6 |
| I1 | `./tests/fixtures/parser/cases.jsonl` | Create | Define malformed batches, byte offsets, fallback, crashes, oversized output, and stale identity. | C0+C2+C5 |
| I1 | `./tests/fixtures/parser/manifest.json` | Create | Bind parser input files, language profiles, coverage, limits, and expected denial probes. | C0+C2+C5 |
| I1 | `./tests/fixtures/parser/sources/sample.js` | Create | Supply public JavaScript units and executable-looking text as parser data. | C0+C2+C5 |
| I1 | `./tests/fixtures/parser/sources/sample.md` | Create | Supply public heading, requirement, table, and bounded text fallback cases. | C0+C2+C5 |
| I1 | `./tests/fixtures/parser/sources/sample.py` | Create | Supply public Python unit and indentation parsing cases. | C0+C2+C5 |
| I1 | `./tests/fixtures/parser/sources/sample.rs` | Create | Supply public Rust declaration and nested-scope parsing cases. | C0+C2+C5 |
| I1 | `./tests/fixtures/parser/sources/sample.ts` | Create | Supply public TypeScript type and declaration parsing cases. | C0+C2+C5 |
| I1 | `./tests/fixtures/parser/sources/sample.tsx` | Create | Supply public TSX mixed syntax and source-range cases. | C0+C2+C5 |
| I1 | `./tests/fixtures/preservation/bytes.json` | Create | Encode exact content and metadata for independent archive restoration checks. | C0+C2+C7 |
| I1 | `./tests/fixtures/preservation/cases.jsonl` | Create | Define ignored files, binaries, links, unknown files, foreign ownership, and open writers. | C0+C2+C7 |
| I1 | `./tests/fixtures/quality/cases.jsonl` | Create | Define analyzer language support, stale coverage, unsupported results, and failed UB progression. | C0+C2+C9 |
| I1 | `./tests/fixtures/quality/coverage.lcov` | Create | Provide public source-bound coverage records for qualified analyzer checks. | C0+C2+C9 |
| I1 | `./tests/fixtures/quality/subject.rs` | Create | Provide deterministic Rust code to expose real analyzer support or explicit unsupported outcomes. | C0+C2+C9 |
| I1 | `./tests/fixtures/quality/subject.ts` | Create | Provide deterministic TypeScript code for duplication, complexity, and mutation behavior. | C0+C2+C9 |
| I1 | `./tests/fixtures/reference-app/drizzle.config.ts` | Create | Describe public offline schema generation without database owner credentials. | C0+C2+C4 |
| I1 | `./tests/fixtures/reference-app/package.json` | Create | Declare the public Node application and exact candidate Drizzle and PostgreSQL client dependencies. | C0+C2+C4 |
| I1 | `./tests/fixtures/reference-app/runbook.json` | Create | Declare finite public test operations, profiles, delivery mode, and expected outcomes. | C0+C2+C4 |
| I1 | `./tests/fixtures/reference-app/scenarios.jsonl` | Create | Define deterministic feature changes and interruption points without private pilot inputs. | C0+C2+C4 |
| I1 | `./tests/fixtures/reference-app/spec.md` | Create | Define a small public feature with evidence, recovery, conflict, and preservation requirements. | C0+C2+C4 |
| I1 | `./tests/fixtures/reference-app/src/schema.ts` | Create | Define the public application schema used by dependency and migration checks. | C0+C2+C4 |
| I1 | `./tests/fixtures/reference-app/src/server.mjs` | Create | Exercise the selected PostgreSQL client and controlled application behavior inside the feature. | C0+C2+C4 |
| I1 | `./tests/fixtures/runner/expected.json` | Create | Bind native assignments, requested models, observed provenance, and unsupported capability outcomes. | C0+C2+C3 |
| I1 | `./tests/fixtures/runner/transcript.jsonl` | Create | Capture reviewed public protocol cases from the exact runner version with no account credentials. | C0+C2+C3 |
| I1 | `./tests/fixtures/schema/expected.json` | Create | Bind compiled SQL, postconditions, review identities, and application journal outcomes. | C0+C2+C4 |
| I1 | `./tests/fixtures/schema/plans.jsonl` | Create | Enumerate supported typed DDL, denied operations, identifiers, and data-loss classes. | C0+C2+C4 |
| I1 | `./tests/fixtures/state/faults.jsonl` | Create | Define transaction, review/case/evaluation import, acknowledgement, replay, and stale concurrency interruptions using the allocated fault IDs. | C0+C2+C3 |
| I1 | `./tests/fixtures/state/transitions.jsonl` | Create | Enumerate permitted and forbidden durable transitions with expected revisions. | C0+C2+C3 |
| I1 | `./tests/fixtures/worker/messages.jsonl` | Create | Define bounded worker transport and stale-generation request scenarios. | C0+C2+C3 |
| I1 | `./tests/support/corpus.rs` | Create | Generate bounded public capacity data from the frozen fixture seed. | C2 |
| I1 | `./tests/support/faults.rs` | Create | Inject named persistence and process faults with operation-bound expected outcomes. | C2 |
| I1 | `./tests/support/fixtures.rs` | Create | Materialize exact fixture bundles only into private disposable test directories. | C2 |
| I1 | `./tests/support/gates.rs` | Create | Require explicit native-profile and data authority for hardware or provider tests. | C2 |
| I1 | `./tests/support/mod.rs` | Create | Share isolated test-state setup without a production authentication bypass. | C2 |
| I1 | `./crates/spec-relay-worker/Cargo.toml` | Create | Create the workspace skeleton in I1. Add the original runtime behavior in I2. | C0+C1 |
| I2 | `./crates/spec-relay-worker/src/app_server.rs` | Create | Control the version-qualified Codex runtime without upstream credentials. | C3 |
| I2 | `./crates/spec-relay-worker/src/bootstrap.rs` | Create | Receive one-use provisioning through non-TTY STDIN and bind current instance identity. | C3 |
| I2 | `./crates/spec-relay-worker/src/bridge_transport.rs` | Create | Use protected host endpoints and current audience-bound grants. | C3 |
| I2 | `./crates/spec-relay-worker/src/checkpoint.rs` | Create | Preserve acknowledged work through the host before reporting durable progress. | C3 |
| I2 | `./crates/spec-relay-worker/src/checks.rs` | Create | Run admitted tests inside the feature and bind results to immutable candidates. | C3 |
| I2 | `./crates/spec-relay-worker/src/dependency_install.rs` | Create | Perform bounded task-private installs and preserve unknown files on recovery. | C3 |
| I1 | `./crates/spec-relay-worker/src/lib.rs` | Create | Create the workspace skeleton in I1. Add the original runtime behavior in I2. | C0+C1 |
| I1 | `./crates/spec-relay-worker/src/main.rs` | Create | Create the workspace skeleton in I1. Add the original runtime behavior in I2. | C0+C1 |
| I2 | `./crates/spec-relay-worker/src/orchestrator.rs` | Create | Resume scoped spec work through host tools and native child assignments. | C3 |
| I2 | `./crates/spec-relay-worker/src/quality.rs` | Create | Invoke only pinned external analyzers inside the feature with finite limits. | C3 |
| I2 | `./crates/spec-relay-worker/src/source_view.rs` | Create | Materialize private source manifests and collect consistent changes without host links. | C3 |
| I2 | `./crates/spec-relay-worker/src/worker_database_facade.rs` | Create | Manage private in-container facade configuration and phase retirement. | C3 |
| I2 | `./crates/spec-relay-worker/src/worker_model_auth.rs` | Create | Return only limited model grants through the qualified runner helper. | C3 |
| I2 | `./crates/spec-relay-worker/tests/worker_contract.rs` | Create | Exercise bootstrap, view isolation, retries, facade retirement, and credential-helper boundaries. | C3 |
| I2 | `./rust/gateways/credentials.rs` | Create | Resolve purpose-scoped host credentials without returning values to worker tools. | C1+C2 |
| I2 | `./rust/gateways/github.rs` | Create | Implement named repository and PR operations without merge or release authority by implication. | C1+C2 |
| I2 | `./rust/gateways/mod.rs` | Create | Define finite operation adapters and reject arbitrary destinations or command forwarding. | C1+C2 |
| I2 | `./rust/gateways/model_gateway.rs` | Create | Preserve qualified model requests while enforcing profile, usage, and route authority. | C1+C2 |
| I2 | `./rust/gateways/package_cache.rs` | Create | Cache checked immutable downloads under current access and retention rules. | C1+C2 |
| I2 | `./rust/gateways/package_gateway.rs` | Create | Constrain registry coordinates, redirects, private-package access, and response content. | C1+C2 |
| I2 | `./rust/identity/certificate_store.rs` | Create | Restrict Keychain access, certificate issuance, renewal, and missing-key behavior. | C1+C2 |
| I2 | `./rust/identity/grant_rotation.rs` | Create | Issue, renew, fence, and revoke audience-bound feature capabilities. | C1+C2 |
| I2 | `./rust/identity/local_socket.rs` | Create | Check peer ownership and service epoch on the private operator CLI channel. | C1+C2 |
| I2 | `./rust/identity/mod.rs` | Create | Define purpose-separated certificate, operator, and worker authority interfaces. | C1+C2 |
| I2 | `./rust/identity/operator_pairing.rs` | Create | Bind one-use pairing codes to browser challenges without exposing them to agents. | C1+C2 |
| I2 | `./rust/identity/worker_listener.rs` | Create | Serve only worker-authorized handlers on the dedicated TLS listener. | C1+C2 |
| I2 | `./rust/platform/compatibility.rs` | Create | Compare actual inputs with qualified profiles and block unknown tuples. | C1+C2 |
| I2 | `./rust/platform/git_sandbox.rs` | Create | Render local and remote Git access policies without inheriting unrelated qualifications. | C1+C2 |
| I2 | `./rust/platform/install.rs` | Create | Produce activation previews and versioned registration or rollback receipts. | C1+C2 |
| I2 | `./rust/platform/launch_agent.rs` | Create | Manage only the recorded per-user service registration and current process identity. | C1+C2 |
| I2 | `./rust/platform/mod.rs` | Create | Define the selected macOS host and sandbox integration boundary. | C1+C2 |
| I2 | `./rust/platform/native_engine_sandbox.rs` | Create | Render and enforce the separately qualified MLX process policy. | C1+C2 |
| I2 | `./rust/platform/parser_sandbox.rs` | Create | Render and enforce the separately qualified parser process policy. | C1+C2 |
| I2 | `./rust/platform/process.rs` | Create | Bound child resources, handles, output, cancellation, and uncertain termination. | C1+C2 |
| I2 | `./rust/platform/sandbox_backend.rs` | Create | Provision mountless feature topology through registered lifecycle operations. | C1+C2 |
| I2 | `./rust/version/git_adapter.rs` | Create | Map typed source operations to the selected Git backend and expected refs. | C1+C2 |
| I2 | `./rust/version/git_process.rs` | Create | Enforce pinned executables, isolated configuration, process limits, and transport policy. | C1+C2 |
| I2 | `./rust/version/integration.rs` | Create | Fence the feature candidate slot and reconcile conditional Git and SQLite outcomes. | C1+C2 |
| I2 | `./rust/version/mod.rs` | Create | Define source ownership and integration operations without filesystem authority delegation. | C1+C2 |
| I2 | `./rust/version/publication.rs` | Create | Restrict source delivery to admitted repositories and branch history policy. | C1+C2 |
| I2 | `./rust/version/reservations.rs` | Create | Serialize write-scope claims and preserve task ownership history. | C1+C2 |
| I2 | `./rust/version/source_manifest.rs` | Create | Bind source paths, modes, links, object formats, and exact blob content. | C1+C2 |
| I5 | `./tests/activation.rs` | Create | Check reviewable setup plans, changed registrations, missing evidence, and conditional rollback. | C2+C8 |
| I5 | `./tests/backup_authority.rs` | Create | Reject revived grants, wrong-purpose checks, unqualified checkers, substituted evidence, unknown destinations, and unsafe overwrite. | C2+C7 |
| I5 | `./tests/backup_recovery.rs` | Create | Construct complete no-feature evidence chains and restore local sets with qualified actual checks and complete retained content. | C2+C7 |
| I2 | `./tests/budget_admission.rs` | Create | Reject missing limits, stale profiles, provider mismatch, resets, and unauthorized increases. | C2+C3 |
| I2 | `./tests/certificate_lifecycle.rs` | Create | Check Keychain access, renewal, trust separation, expiry, and conditional managed removal. | C2+C3 |
| I5 | `./tests/cleanup.rs` | Create | Reject foreign resources, open writers, unknown files, incomplete preservation, and repeated delivery. | C2+C7 |
| I2 | `./tests/compatibility_admission.rs` | Create | Reject stale or pending reviews, changed tuples, operational results used as qualification, and absent or mismatched normalized retrieval evaluations. | C2+C3 |
| I5 | `./tests/completion.rs` | Create | Require current candidate checks, independent reviews, delivery receipts, and no unresolved work. | C2+C7 |
| I1 | `./tests/contracts.rs` | Create | Reject wrong purpose, kind, scope, authority, schema, or retrieval binding. Reject final-wrapper references in earlier payloads. | C2+C3 |
| I5 | `./tests/drift_review.rs` | Create | Detect unsupported scope and stale evidence while preserving justified supporting work. | C2+C7 |
| I2 | `./tests/git_adapter.rs` | Create | Round-trip exact bytes, paths, modes, links, object formats, and disabled executable configuration. | C2+C3 |
| I2 | `./tests/git_recovery.rs` | Create | Race expected refs and reconcile interrupted local or remote publication without overwriting divergence. | C2+C7 |
| I2 | `./tests/grant_recovery.rs` | Create | Check expiry, revocation, generation replacement, and restored old capabilities. | C2+C7 |
| I5 | `./tests/graph_records.rs` | Create | Check typed relationships, provenance, task cycles, revisions, and evidence identity. | C2+C7 |
| I5 | `./tests/intent_amendment.rs` | Create | Reject stale approvals, authority expansion, changed digests, and duplicate intent transitions. | C2+C7 |
| I5 | `./tests/legacy_import.rs` | Create | Reject unsupported or live legacy input and preserve original provenance without restoring authority. | C2+C7 |
| I1 | `./tests/migrations.rs` | Create | Check fresh initialization, interrupted upgrades, newer versions, and legacy-state refusal. | C2+C3 |
| I2 | `./tests/model_gateway.rs` | Create | Check model routes, real streaming tools, bounded usage, revocation, and forbidden upstream access. | C2+C3 |
| I1 | `./tests/operations.rs` | Create | Check digests, atomic review/case/evaluation publication, failure before commit, lost acknowledgement, equal replay, and stale concurrent import. | C2+C3 |
| I5 | `./tests/operator_auth.rs` | Create | Reject peer substitution, wrong challenges, CSRF, session replay, and stale approvals. | C2+C6 |
| I5 | `./tests/operator_ui.rs` | Create | Check escaping, authorized views, headers, bounded assets, snapshots, and typed command receipts. | C2+C6 |
| I2 | `./tests/package_gateway.rs` | Create | Reject URL substitution, unauthorized cache hits, modified downloads, and leaked registry credentials. | C2+C4 |
| I1 | `./tests/qualification_manifest.rs` | Create | Reject missing cases, coverage, authority, finite limits, or reviewed-judgment dispatch prerequisites. Preserve every mandatory Q-03 case. | C2+C3 |
| I5 | `./tests/quality_integration.rs` | Create | Exercise the exact third-party tools inside the feature against supported language and coverage fixtures. | C2+C9 |
| I5 | `./tests/quality.rs` | Create | Reject missing, stale, unsupported, or misleading analyzer results and skipped UB stages. | C2+C9 |
| I5 | `./tests/recovery.rs` | Create | Interrupt dispatch and persistence and reconcile ownership without repeating uncertain effects. | C2+C7 |
| I2 | `./tests/reservations.rs` | Create | Race task claims and reject overlapping writes, stale ownership, and unsafe release. | C2+C3 |
| I5 | `./tests/scheduler.rs` | Create | Exercise fair queues, child waits, approved concurrency, database phases, and model-request accounting. | C2+C7 |
| I2 | `./tests/source_views.rs` | Create | Check private writes, consistent collection, unknown outputs, and unsupported Git-dependent builds. | C2+C3 |
| I1 | `./tests/store.rs` | Create | Check acknowledged durability boundaries, writer contention, and protected content ordering. | C2+C3 |
| I2 | `./tests/worker_bootstrap.rs` | Create | Reject unbound tickets, repeated redemption, leaked bootstrap values, and obsolete instances. | C2+C3 |
| I2 | `./tests/worker_model_auth.rs` | Create | Check limited helper grants, selected profiles, renewal, missing accounts, and refusal to change billing. | C2+C3 |
| I2 | `./tests/worker_transport.rs` | Create | Check real TLS routes, handler separation, renewal, audience, and prohibited bypasses. | C2+C3 |
| I3 | `./migrations/postgres/0001_schema_journal.sql` | Create | Provision the coordinator-owned application journal through the trusted database setup path. | C1+C4 |
| I3 | `./migrations/postgres/0002_drizzle_history.sql` | Create | Provision only the pinned framework history objects and restricted coordinator access. | C1+C4 |
| I3 | `./rust/environment/broker_projection.rs` | Create | Publish private broker configuration and authentication as derived state. | C1+C2 |
| I3 | `./rust/environment/database_lease_gate.rs` | Create | Fence PostgreSQL routes, startup metadata, lease renewal, revocation, and active streams. | C1+C2 |
| I3 | `./rust/environment/database_provisioning.rs` | Create | Create or restore only registered private feature databases and audited role profiles. | C1+C2 |
| I3 | `./rust/environment/database_snapshot.rs` | Create | Classify rebuildable data and coordinate required consistent logical snapshots. | C1+C2 |
| I3 | `./rust/environment/drizzle_profile.rs` | Create | Bind pinned source artifacts, exact SQL hashes, ordering, and compatible migration history. | C1+C2 |
| I3 | `./rust/environment/environment_profile.rs` | Create | Bind image, platform, toolchain, package, schema, and fixture identities. | C1+C2 |
| I3 | `./rust/environment/mod.rs` | Create | Define registered feature resources, phase authority, and environment identities. | C1+C2 |
| I3 | `./rust/environment/postgres_journal.rs` | Create | Own immutable operation history and the coordinator journal access contract. | C1+C2 |
| I3 | `./rust/environment/postgres_tls.rs` | Create | Construct the qualified direct coordinator TLS path and redact connection diagnostics. | C1+C2 |
| I3 | `./rust/environment/repository_profile.rs` | Create | Declare admitted source layout, tools, metadata, and explicit unsupported outcomes. | C1+C2 |
| I3 | `./rust/environment/schema_compiler.rs` | Create | Render exact SQL and postconditions without worker-provided SQL fragments. | C1+C2 |
| I3 | `./rust/environment/schema_executor.rs` | Create | Apply reviewed schema operations and database history in one qualified transaction. | C1+C2 |
| I3 | `./rust/environment/schema_fingerprint.rs` | Create | Normalize relevant catalog state under a versioned profile without claiming semantic proof. | C1+C2 |
| I3 | `./rust/environment/schema_plan.rs` | Create | Check the bounded typed DDL operations and admitted data-loss authority. | C1+C2 |
| I3 | `./rust/environment/schema_reconciliation.rs` | Create | Resolve journal and prior-backend state before any migration retry. | C1+C2 |
| I3 | `./tests/database_leases.rs` | Create | Check open-session expiry, gate fencing, facade retirement, and controller-loss uncertainty. | C2+C4 |
| I3 | `./tests/database_protocol.rs` | Create | Exercise the pinned PostgreSQL client through both poolers with TLS, prepares, bulk data, cancel, and pooling. | C2+C4 |
| I3 | `./tests/database_roles.rs` | Create | Check restored effective privileges, PUBLIC access, ownership, privileged functions, and cross-feature targets. | C2+C4 |
| I3 | `./tests/database_snapshot.rs` | Create | Check rebuildable classification, consistent snapshot binding, changing inputs, and credential exclusion. | C2+C4 |
| I3 | `./tests/dependency_install.rs` | Create | Check native packages, private installs, lock changes, unknown files, interruption, and disk exhaustion. | C2+C4 |
| I3 | `./tests/drizzle_profile.rs` | Create | Check exact pinned generation artifacts, complete history, hashes, ordering, and subsequent generation. | C2+C4 |
| I3 | `./tests/drizzle_recovery.rs` | Create | Check lost commits, changed history, interrupted publication, and restore without replay. | C2+C4 |
| I3 | `./tests/fixtures/environment/workspace/package-lock.json` | Create | Freeze the approved synthetic workspace fixture after authorized generation. | C0+C2+C4 |
| I3 | `./tests/fixtures/reference-app/package-lock.json` | Create | Freeze only the synthetic reference application's resolved dependencies after authorized generation. | C0+C2+C4 |
| I3 | `./tests/schema_execution.rs` | Create | Check typed DDL, exact review binding, data-loss authority, permissions, and unsupported operations. | C2+C4 |
| I3 | `./tests/schema_recovery.rs` | Create | Interrupt statements and commits and reject absent-row rollback guesses while prior backends remain active. | C2+C4 |
| I1 | `./crates/spec-relay-parser/Cargo.toml` | Create | Create the workspace skeleton in I1. Add the original runtime behavior in I4. | C0+C1 |
| I1 | `./crates/spec-relay-parser/src/main.rs` | Create | Create the workspace skeleton in I1. Add the original runtime behavior in I4. | C0+C1 |
| I4 | `./crates/spec-relay-parser/src/parser_worker.rs` | Create | Extract source-unit boundaries without host paths, plugins, or credentials. | C1+C5 |
| I4 | `./crates/spec-relay-parser/tests/parser_contract.rs` | Create | Exercise malformed inputs, span coverage, limits, and fresh-process behavior. | C1+C5 |
| I4 | `./rust/gateways/model_artifacts.rs` | Create | Retrieve only registered immutable model artifacts while keeping access credentials outside inference processes. | C1+C5 |
| I4 | `./rust/knowledge/chunking.rs` | Create | Apply language boundaries, bounded text fallback, and serialized token limits. | C1+C2 |
| I4 | `./rust/knowledge/context.rs` | Create | Assemble mandatory intent and current task evidence without trimming governing constraints. | C1+C2 |
| I4 | `./rust/knowledge/embedding_profile.rs` | Create | Check Google-derived model, tokenizer, prompts, precision, and dimensions. | C1+C2 |
| I4 | `./rust/knowledge/embedding_runtime.rs` | Create | Supervise only the selected native engine and bound readiness, requests, and restarts. | C1+C2 |
| I4 | `./rust/knowledge/embedding_vectors.rs` | Create | Check vector identity, order, size, finiteness, and normalization. | C1+C2 |
| I4 | `./rust/knowledge/evaluation.rs` | Create | Calculate the approved numerical, relevance, category, latency, and capacity gates. | C1+C2 |
| I4 | `./rust/knowledge/index_generation.rs` | Create | Publish checked immutable lexical and dense generations with protected references. | C1+C2 |
| I4 | `./rust/knowledge/mod.rs` | Create | Define provenance-aware retrieval without granting work ownership or intent authority. | C1+C2 |
| I4 | `./rust/knowledge/parser_supervisor.rs` | Create | Confine fresh parser batches and reject stale or incomplete structural output. | C1+C2 |
| I4 | `./rust/knowledge/provenance.rs` | Create | Separate accepted staging, feature overlays, and proposed findings with current access. | C1+C2 |
| I4 | `./rust/knowledge/retrieval.rs` | Create | Enforce authorized exact scoring, RRF, source-unit deduplication, and context limits. | C1+C2 |
| I4 | `./rust/knowledge/tokenizer.rs` | Create | Check exact serialized inputs and token bounds against the pinned model profile. | C1+C5 |
| I4 | `./tests/chunking.rs` | Create | Check source coverage, oversized units, tokenizer limits, overlap rules, and explicit fallback. | C2+C5 |
| I4 | `./tests/embedding_conformance.rs` | Create | Compare the approved reference inputs and vectors with numerical and normalization thresholds. | C2+C5 |
| I4 | `./tests/embedding_profile.rs` | Create | Reject wrong checkpoint, FP16, quantized weights, dimensions, prompts, or tokenizer identities. | C2+C5 |
| I4 | `./tests/embedding_runtime.rs` | Create | Reject wrong readiness, reordered output, partial batches, stale processes, and exceeded limits. | C2+C5 |
| I4 | `./tests/index_generation.rs` | Create | Check isolated build publication, retained generations, visibility changes, and incomplete indexes. | C2+C5 |
| I4 | `./tests/native_engine_boundary.rs` | Create | Check actual MLX filesystem, network, IPC, Metal, and credential-access boundaries. | C2+C5 |
| I4 | `./tests/parser_boundary.rs` | Create | Check actual process denial, fresh batches, bounds, invalid spans, and incomplete structural coverage. | C2+C5 |
| I4 | `./tests/retrieval_acceptance.rs` | Create | Check frozen reviewed judgments, exact evaluation bindings, acyclic publication, negative history, category metrics, baseline results, and access invariants. | C2+C5 |
| I4 | `./tests/retrieval_capacity.rs` | Create | Measure capacity, queued latency, memory accounting, and rebuild bounds. Preserve raw evidence and reject missing observations or overflow. | C2+C5 |
| I4 | `./tests/retrieval.rs` | Create | Check authorized corpus selection, exact channels, source-unit ranking, packing, and stale provenance. | C2+C5 |
| I5 | `./assets/app.css` | Create | Provide accessible layout, focus, status text, and bounded source presentation. | C0+C6 |
| I5 | `./assets/app.js` | Create | Initialize typed controls without executing repository markup or arbitrary commands. | C0+C6 |
| I5 | `./assets/commands.js` | Create | Reconcile operation receipts and reject stale or duplicate side effects. | C0+C6 |
| I5 | `./assets/events.js` | Create | Reconcile one authenticated stream per tab with snapshots, duplicates, gaps, and expiry. | C0+C6 |
| I5 | `./design_draft.md` | Change | Consolidate approved decisions, the unified inventory, validation, and remaining evidence gates. | C0 |
| I5 | `./discussion_summary.md` | Change | Preserve author decisions and reconcile predecessor context without manufacturing implementation evidence. | C0 |
| I5 | `./docs/backup-recovery.md` | Create | Explain local-only v1 protection, retained sets, fresh authority, and the deferred encrypted destination. | C0 |
| I5 | `./docs/cleanup-design.md` | Change | Preserve legacy ownership rules and link the v1 inventory and restoration contract. | C0 |
| I5 | `./docs/cleanup-operations.md` | Change | Separate legacy worktree cleanup from v1 sandbox removal and protected retention. | C0 |
| I5 | `./docs/compatibility-qualification.md` | Create | Distinguish documented candidates, tested artifacts, qualified tuples, and release activation. | C0 |
| I5 | `./docs/embedding-runtime.md` | Create | Record model precision, dimensions, engine pinning, reference conformance, and recovery. | C0 |
| I5 | `./docs/environment-profiles.md` | Create | Explain Linux installs, cache access, image identities, generated clients, and recovery. | C0 |
| I5 | `./docs/fork-notes.md` | Change | Preserve UB attribution and distinguish rewritten adapters from external tools. | C0 |
| I5 | `./docs/graph-governance.md` | Create | Explain immutable intent, autonomous planning, drift review, and bound operator amendments. | C0 |
| I5 | `./docs/installation.md` | Create | Explain preview, side-by-side v1 registration, signing, start-on-login, and conditional rollback. | C0 |
| I5 | `./docs/knowledge-service.md` | Create | Explain provenance, access, immutable indexes, exact retrieval, and context limits. | C0 |
| I5 | `./docs/legacy-compatibility.md` | Create | Explain unchanged legacy artifacts, active-run handling, optional import, and separate state roots. | C0 |
| I5 | `./docs/local-security-setup.md` | Create | Explain scoped trust installation, Keychain, operator pairing, and managed removal. | C0 |
| I5 | `./docs/model-policy.md` | Change | Bind Luna coding and review roles to provider profiles and explicit escalation. | C0 |
| I5 | `./docs/model-provider-setup.md` | Create | Explain operator-selectable qualified profiles, subscription-first work, optional API billing, and no fallback. | C0 |
| I5 | `./docs/native-engine-containment.md` | Create | Explain the selected deprecated-tool risk, exact process tuple, canaries, and fail-closed policy. | C0 |
| I5 | `./docs/operating-budgets.md` | Create | Explain setup inputs, resolved limits, persisted usage, amendments, and exhaustion. | C0 |
| I5 | `./docs/operator-interface.md` | Create | Explain authorized pages, replay, receipts, stale state, sessions, and accessibility. | C0 |
| I5 | `./docs/parent-workspace-design.md` | Change | Explain exported parent inputs and the v1 prohibition on host dependency mounts. | C0 |
| I5 | `./docs/parser-isolation.md` | Create | Explain fresh parser batches, language pins, bounded fallback, and independent qualification. | C0 |
| I5 | `./docs/qualification-work-packages.md` | Create | Explain bounded local qualification, operator inputs, public fixtures, private gates, and evidence storage. | C0 |
| I5 | `./docs/quickstart.md` | Change | Keep legacy instructions and add explicit routing to the qualified v1 setup path. | C0 |
| I5 | `./docs/repository-profiles.md` | Create | Publish the narrow Drizzle support matrix and private-pilot prerequisites without private inputs. | C0 |
| I5 | `./docs/retrieval-qualification.md` | Create | Define judgment freeze, exact review mappings, acyclic publication, negative history, leakage exclusions, metric gates, capacity, latency, and measurement limits. | C0 |
| I5 | `./docs/sandbox-runner-advice.md` | Change | Reconcile accepted boundary choices with exact qualification limits and the final implementation plan. | C0 |
| I5 | `./docs/schema-adapter.md` | Create | Explain typed DDL, review, role boundaries, unsupported SQL, journals, and lost-commit recovery. | C0 |
| I5 | `./docs/source-adapter.md` | Create | Explain Git policy, private views, exact source fidelity, conditional refs, and conflicts. | C0 |
| I5 | `./docs/third-party-inputs.md` | Create | Record pinned dependencies, licenses, source review, artifact provenance, and unsupported analyzers. | C0 |
| I5 | `./docs/verification.md` | Change | Preserve legacy test records and append only actual version-bound v1 evidence. | C0 |
| I5 | `./docs/worker-identity.md` | Create | Explain bootstrap, epoch, grants, renewal, revocation, and shared-feature limitations. | C0 |
| I5 | `./docs/workspace-operations.md` | Change | Retain legacy procedures and identify the v1 source, dependency, and schema adapters. | C0 |
| I5 | `./README.md` | Change | Describe both retained legacy use and qualified v1 setup without relabeling legacy security evidence. | C0 |
| I5 | `./rust/completion/backup_adapter.rs` | Create | Implement local-only destination operations and preserve the deferred external-adapter seam. | C1+C2 |
| I5 | `./rust/completion/cleanup_inventory.rs` | Create | Classify all worker output and reject unknown or unpreserved content. | C1+C2 |
| I5 | `./rust/completion/cleanup.rs` | Create | Remove only proven owned environments after current preservation gates pass. | C1+C2 |
| I5 | `./rust/completion/evidence.rs` | Create | Bind checks and independent reviews to exact source, environment, and intent. | C1+C2 |
| I5 | `./rust/completion/mod.rs` | Create | Define evidence acceptance, delivery, preservation, and cleanup as separate transitions. | C1+C2 |
| I5 | `./rust/completion/preservation.rs` | Create | Publish complete archives and require independent restoration before removal. | C1+C2 |
| I5 | `./rust/completion/recovery_manifest.rs` | Create | Bind SQLite, Git, artifacts, database recovery classes, and destination receipts. | C1+C2 |
| I5 | `./rust/graph/drift_review.rs` | Create | Flag unsupported growth, missing requirements, and stale links for scoped reassessment. | C1+C2 |
| I5 | `./rust/graph/graph_records.rs` | Create | Persist typed nodes, edges, revisions, source ranges, and evidence references. | C1+C2 |
| I5 | `./rust/graph/intent_amendment.rs` | Create | Bind operator approval to exact intent diffs, revisions, and policy scope. | C1+C2 |
| I5 | `./rust/graph/mod.rs` | Create | Define intent, plan, observation, and drift responsibilities without a new graph database. | C1+C2 |
| I5 | `./rust/graph/plan_revision.rs` | Create | Check autonomous task changes and independent review for material planning changes. | C1+C2 |
| I5 | `./rust/migration/activation.rs` | Create | Check required qualification and restoration before changing managed registrations. | C1+C2 |
| I5 | `./rust/migration/legacy_import.rs` | Create | Read only preserved supported exports and retain legacy provenance. | C1+C2 |
| I5 | `./rust/migration/mod.rs` | Create | Define the separate legacy boundary and version-aware activation checks. | C1+C2 |
| I5 | `./rust/operator/commands.rs` | Create | Check revisions and authority before recording operator command receipts. | C1+C2 |
| I5 | `./rust/operator/mod.rs` | Create | Define the local browser projection and typed command surface. | C1+C2 |
| I5 | `./rust/operator/operator_session.rs` | Create | Enforce secure sessions, Origin, Host, CSRF, expiry, and revocation. | C1+C2 |
| I5 | `./rust/operator/operator_views.rs` | Create | Render escaped authorized projections and packaged assets with safe headers. | C1+C2 |
| I5 | `./rust/operator/router.rs` | Create | Keep operator routes separate from worker listeners and local asset paths. | C1+C2 |
| I5 | `./rust/operator/stream.rs` | Create | Reconcile authorized event sequences, snapshot cursors, duplicates, and gaps. | C1+C2 |
| I5 | `./rust/quality/adapters.rs` | Create | Normalize pinned third-party analyzer results without running repository code on the host. | C1+C2 |
| I5 | `./rust/quality/mod.rs` | Create | Define UB progression and supported analyzer evidence requirements. | C1+C2 |
| I5 | `./rust/quality/policy.rs` | Create | Reject missing, stale, unsupported, or failed checks without fabricating a pass. | C1+C2 |
| I5 | `./rust/scheduler/assignments.rs` | Create | Bind tasks, native sessions, model roles, generations, and escalation decisions. | C1+C2 |
| I5 | `./rust/scheduler/coordinator.rs` | Create | Apply approved run transitions using current authority and expected revisions. | C1+C2 |
| I5 | `./rust/scheduler/dispatch.rs` | Create | Release parent capacity before child waits and count all provider dispatch. | C1+C2 |
| I5 | `./rust/scheduler/mod.rs` | Create | Define the durable run coordinator and bounded dispatch boundary. | C1+C2 |
| I5 | `./rust/scheduler/progress.rs` | Create | Distinguish useful durable progress from heartbeats and repeated narration. | C1+C2 |
| I5 | `./rust/scheduler/recovery.rs` | Create | Reconcile orphaned work and uncertain effects before replacement ownership. | C1+C2 |
| I5 | `./rust/scheduler/retry.rs` | Create | Persist finite attempts, cooldowns, waits, and recognized request repairs. | C1+C2 |
| I5 | `./skills/spec-relay/agents/openai.yaml` | Create | Expose v1 discovery metadata without changing the approved model policy. | C0+C2 |
| I5 | `./skills/spec-relay/references/execution-contract.md` | Create | Define bounded task, evidence, integration, and completion tool use. | C0+C2 |
| I5 | `./skills/spec-relay/references/operator-boundaries.md` | Create | Separate worker requests from operator intent, budget, billing, and permission changes. | C0+C2 |
| I5 | `./skills/spec-relay/references/qualification.md` | Create | Reject unqualified runtimes, missing profiles, and legacy evidence presented as v1 acceptance. | C0+C2 |
| I5 | `./skills/spec-relay/references/supervisor.md` | Create | Define durable continuation, ownership, retries, and recovery instructions. | C0+C2 |
| I5 | `./skills/spec-relay/references/ub-mode.LICENSE` | Create | Retain the license attached to the copied UB instruction text. | C0+C2 |
| I5 | `./skills/spec-relay/references/ub-principles.md` | Create | Copy the required UB progression with checked source identity and attribution. | C0+C2 |
| I5 | `./skills/spec-relay/SKILL.md` | Create | Describe v1 spec admission, runtime handshake, context, native agents, gates, recovery, and refusal of unsupported profiles. | C0+C2 |
| I5 | `./templates/amendment.html` | Create | Bind operator decisions to exact reviewed diffs and current revisions. | C0+C6 |
| I5 | `./templates/base.html` | Create | Render the escaped page shell and explicit local asset references. | C0+C6 |
| I5 | `./templates/feature.html` | Create | Show bounded task, requirement, evidence, capability, and timeline projections. | C0+C6 |
| I5 | `./templates/features.html` | Create | Show authorized feature state, blockers, usage, and cleanup status. | C0+C6 |
| I5 | `./templates/login.html` | Create | Render browser-bound pairing forms without exposing host credential values. | C0+C6 |
| I5 | `./tests/browser/operator.spec.js` | Create | Check real pairing, exact amendments, hostile content, sessions, and keyboard controls. | C0+C6 |
| I5 | `./tests/browser/package-lock.json` | Create | Freeze the browser test dependency graph after authorized resolution. | C0+C6 |
| I5 | `./tests/browser/package.json` | Create | Declare only the pinned development browser-testing dependency. | C0+C6 |
| I5 | `./tests/browser/playwright.config.js` | Create | Use isolated test state, declared browser builds, controlled trust, and redacted artifacts. | C0+C6 |
| I5 | `./tests/browser/recovery.spec.js` | Create | Check browser closure, service restart, replay, lost replies, and unchanged admitted work. | C0+C6 |
| I5 | `./THIRD_PARTY_NOTICES.md` | Create | Record dependency and copied UB instruction attribution for the packaged v1 release. | C0 |
| I5 | `./WORK_LOG.md` | Change | Record future actual changes, checks, blockers, and qualification provenance without invented passes. | C0 |
| I6 | `./tests/end_to_end.rs` | Create | Exercise public spec execution, conflict return, drift, delivery, recovery, and restore-before-cleanup. | C2+C7 |
| I6 | `./tests/private_pilot.rs` | Create | Require admitted pilot scope and passing prerequisites without exporting private evidence. | C2+C7 |
| Retain | `./LICENSE` | Retain | Retain the repository license and its original attribution. | C0 |
| Retain | `./pyproject.toml` | Retain | Retain the legacy Python package metadata and command. | C0 |
| Retain | `./scripts/install.py` | Retain | Retain the legacy installer without changing active MCP or skill registration. | C0 |
| Retain | `./scripts/vendor_upstream.py` | Retain | Retain upstream pinning and provenance tooling without selecting a new fork. | C0 |
| Retain | `./skills/ub-execute/agents/openai.yaml` | Retain | Retain the legacy skill source and launcher so its installed link stays unchanged. | C0 |
| Retain | `./skills/ub-execute/references/execution-contract.md` | Retain | Retain the legacy skill source and launcher so its installed link stays unchanged. | C0 |
| Retain | `./skills/ub-execute/references/supervisor.md` | Retain | Retain the legacy skill source and launcher so its installed link stays unchanged. | C0 |
| Retain | `./skills/ub-execute/references/ub-mode.LICENSE` | Retain | Retain the legacy skill source and launcher so its installed link stays unchanged. | C0 |
| Retain | `./skills/ub-execute/references/ub-principles.md` | Retain | Retain the legacy skill source and launcher so its installed link stays unchanged. | C0 |
| Retain | `./skills/ub-execute/scripts/ub.py` | Retain | Retain the legacy skill source and launcher so its installed link stays unchanged. | C0 |
| Retain | `./skills/ub-execute/SKILL.md` | Retain | Retain the legacy skill source and launcher so its installed link stays unchanged. | C0 |
| Retain | `./src/ub_execute/__init__.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/__main__.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/agent_policy.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/appserver.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/cleanup_archive.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/cleanup_inventory.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/cleanup_worker.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/cleanup.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/cli.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/contracts.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/lifecycle.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/mcp.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/node_runtime.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/parent_database.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/parent_leases.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/parent.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/processes.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/provenance.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/quality.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/resources.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/runtime.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/schema_staging.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/store.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/supervisor.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/tools.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/worker.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./src/ub_execute/workspace.py` | Retain | Keep the legacy implementation unchanged so existing runs retain their original behavior. | C0 |
| Retain | `./tests/test_appserver.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_cleanup_binding.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_cleanup.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_cli.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_environment_lease.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_execution.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_installer.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_lifecycle.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_mcp.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_model_policy.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_node_runtime.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_parent_database.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_parent_leases.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_parent.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_processes.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_quality_integration.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_quality.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_supervisor.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./tests/test_worker.py` | Retain | Retain the legacy behavior test as historical regression evidence, not v1 qualification. | C0 |
| Retain | `./upstream.lock.json` | Retain | Retain exact external analyzer and UB source provenance. | C0 |

#### Pinned Drizzle history evidence for the inventory

Read-only inspection of the pinned upstream source found two separate behaviors.
Its migration reader loads `meta/_journal.json`, resolves each tagged SQL file, and computes the SHA-256 of its text.
Its PostgreSQL migrator consults the latest recorded timestamp before applying newer entries and writes the hash with the timestamp.
That code does not supply Spec Relay's complete source-history or checksum consistency check.
The Drizzle adapter and its fixtures must enforce those stronger admitted-history requirements themselves.
[Pinned migration reader](https://github.com/drizzle-team/drizzle-orm/blob/0.39.3/drizzle-orm/src/migrator.ts), [Pinned PostgreSQL migration path](https://github.com/drizzle-team/drizzle-orm/blob/0.39.3/drizzle-orm/src/pg-core/dialect.ts).

The same prepared-parent lockfile contains `postgres` `3.4.9`.
Include that client as a candidate input for the representative profile rather than substituting another driver because it passes a smoke test.
A lockfile entry alone does not prove the application connection path or protocol compatibility.
The admitted pilot must establish its actual client configuration without exposing credentials.

Golden Drizzle bundles must come from the exact pinned public generation path and independent review.
They retain exact source, SQL, snapshots, journal order, timestamps, and hashes as data.
Do not generate expected output from the schema compiler under test and then count the comparison as independent conformance.
Generated migration names and serialization for the pinned Kit version require source inspection and capture before fixture acceptance.

#### Required qualification package contents and unresolved evidence

Every Q-00 through Q-05 package must bind:

- Exact candidate source and artifact revisions, toolchains, features, native inputs, process policies, and allowed resources.
- Every input fixture, immutable golden output, expected denial, result category, and test command.
- Finite operator-approved duration, retries, storage, model requests, tokens, and applicable spending or entitlement limits.
- The real implementation and configuration digests, failure-injection boundaries, and required independent review.
- Evidence destination, redaction, private-data authority, preservation, cleanup, and the rule for an uncertain external result.

Candidate profile files are not active configuration and must not contain usable secrets.
Q-00 must resolve their required immutable inputs before a run can leave candidate status.
Do not invent artifact hashes, copy documentation's latest versions, or claim that pinning a file proves its behavior.
The candidate manifest must distinguish input resolution from build success and build success from qualification.

These evidence gaps still need explicit results during the later authorized qualification phase:

| Required result | Current planning state | Gate if it cannot pass |
|---|---|---|
| Subscription-backed gateway with secrets outside workers | D-26B has priority, but its compliant route remains unproved. Optional D-26A requires separate operator choice and billing authority. | Block the selected profile without changing accounts, models, or billing. |
| Native runner child and model behavior | The required protocol and account capabilities need the actual pinned runtime. | Reject unsupported assignments or execution profiles. |
| Sandbox, Git, MLX, and parser process controls | Policies need their own actual supported tuple and denial evidence. | Do not reuse another helper's result or start an unconfined process. |
| Database protocol and schema recovery | Both poolers, the actual client, typed compiler, journal, and prior-backend reconciliation need real tests. | Keep affected phases closed without replay or owner credentials in a worker. |
| Google FP32 reference entry point and BF16 engine conformance | Q-03 must identify a maintained exact reference path and all model artifacts before generating reference vectors. | Block numerical qualification rather than add an unreviewed first-party Python service or substitute another encoder. |
| Analyzer language and coverage support | Required UB evidence depends on what the pinned external tools actually support for the selected code. | Report unsupported and block required acceptance without a fabricated metric. |
| Pinned Drizzle metadata and representative pilot | Public source review guides the adapter, but no generation, database operation, or pilot ran during drafting. | Do not claim v1 readiness while the required application workflow remains blocked. |
| Operator-specific capacity and budgets | D-27A defines the mechanism. Actual finite values remain setup inputs and cannot come from guessed paid defaults. | Refuse admission until all mandatory limits and reservations fit. |

The unified inventory closes path allocation for the listed scope.
It does not claim runtime compatibility, actual benchmark results, or implementation authorization.
The approved closing section supplies wire fields, state transitions, and qualification bindings for the listed schema targets.
The predecessor reconciliation below records approved changes without removing a runtime evidence gate.
A new architecture requirement discovered during future qualification returns to the author as a distinct decision.



### Closing contracts for P-01 through P-11

The author approved the unified inventory. These closing contracts define its records, tool boundaries, lifecycle guards, and qualification packages.
The author approved the complete Detailed Implementation section and requested final design reconciliation.
They add no tracked target and authorize no implementation.
External Codex, PostgreSQL, Drizzle, MCP, and MLX protocols retain their qualified upstream formats.
The records below describe Spec Relay's normalized state and tool arguments, not a claim that upstream systems implement this schema.

#### Common values and record rules

| Value | V1 representation and rule |
|---|---|
| Contract version | Integer `1`. Reject an unsupported version before dispatch. Do not infer compatibility from the installed skill name. |
| Identifier | Opaque case-sensitive ASCII string, 1 through 128 bytes, using letters, digits, underscore, and hyphen. Service-issued identity does not grant authority. |
| Scope | The internal literal `@installation` or a registered run ID. Only declared scope fields admit the literal. It is never a run_id or ordinary Identifier. |
| External identifier | Native agent IDs, model names, provider IDs, and upstream protocol identifiers retain their separately qualified formats. Do not apply the Spec Relay identifier grammar to them. |
| Counter or revision | Exact JSON integer from zero through 9,007,199,254,740,991. Reject fractions, coercions, negative values, and overflow. Never wrap or reset a revision. |
| Limit | Finite counter with an explicit unit. Zero disables the capability and never means unlimited. Codec and queue limits must permit the required protocol operation. |
| Instant | UTC RFC 3339 string. The service owns authority times. A caller's claimed time cannot extend a deadline. |
| Digest | Algorithm `sha256` and 64 lowercase hexadecimal digits. It identifies bytes and never acts as encryption, permission, or a reservation. |
| Git object identity | Explicit `sha1` or `sha256` object-format tag with the corresponding checked hexadecimal value. Admission must qualify the actual format. |
| Object reference | Kind, content digest, byte length, and service provenance reference. Current access comes from the ledger, not the claimed kind or a matching digest. |
| Record or profile reference | Identifier, immutable revision, and digest. A changed file or installation default cannot replace a run's admitted profile. |
| Logical operation key | Closed scope, principal, domain, and logical_id value naming the operations primary key. No content-digest back-reference or authority. |
| Resource reference | Kind, registered identifier, generation, and creation receipt. A reused process ID, database name, or sandbox label cannot establish ownership. |
| Relative source path | Valid UTF-8 path inside the admitted manifest. Reject NUL, absolute paths, traversal, administrative collisions, and unsupported case or link behavior. |
| Optional value | Absence means the field does not apply. Null means unknown only where the field definition permits unknown. Never convert unknown usage or observed identity into zero or success. |
| Native attribution | Requested model, nullable observed model, observation source, native session, and assignment reference. A worker label does not independently authenticate a model or reviewer. |
| Context reference | Exact packet digest plus intent, plan, graph, source, environment, and index revisions. It includes mandatory constraints and provenance. |
| Cursor | Bounded service-issued opaque value tied to the authorized query or subscription and current epoch. It carries no access permission. |
| Vector | Exactly 768 finite output values with the approved numerical profile. Derived storage uses tagged FP32 little-endian bytes. Reject a mismatched or incomplete encoding. |

A stored record contains `contract_version`, `kind`, `record_id`, `revision`, service-owned `created_at`, and its typed `body`.
A content digest lives in the reference outside the bytes it identifies.
Source blobs, SQL files, logs, and framework artifacts retain exact bytes. Do not canonicalize them before checking their content hashes.

Use RFC 8785 canonical JSON for the semantic operation request before calculating its SHA-256 request digest.
The semantic input includes operation name, resolved scope, relevant preconditions, and typed payload.
Run operations also bind their run ID and feature generation.
Installation operations bind installation identity and the recorded authority epoch through service normalization.
It excludes transport credentials and the replaceable request-correlation identifier.
The operation identity remains the idempotency lookup key.
Use a maintained canonicalization implementation and its reference cases, not custom cryptography.
[RFC 8785 canonical JSON](https://www.rfc-editor.org/rfc/rfc8785).

Use JSON Schema Draft 2020-12 for the listed schemas, with local registered references and closed object shapes.
Each schema embeds or locally references the common definitions. This requires no new shared-schema file.
Reject duplicate keys, unknown fields, malformed UTF-8, unsupported enums, invalid numeric values, and excessive nesting before an operation runs.
The selected codec profile supplies finite string, collection, request, response, queue, and nesting limits.
A schema default cannot create authority or supply an omitted budget.
The contract tests compare shared definitions and Rust wire types across every listed schema.
[JSON Schema core definitions](https://json-schema.org/draft/2020-12/json-schema-core).

Declared provider payloads use their separate version-qualified upstream schema.
They cannot introduce arbitrary URLs, authentication headers, or operation fields outside the gateway catalog.
Preserve supported protocol fields and reject unsupported input explicitly rather than silently stripping meaning.

#### Request, result, and idempotency boundary

The standard MCP method envelope remains the upstream MCP envelope.
Tool arguments use the Spec Relay worker message schema and the tool-specific definitions described below.
The dedicated internal HTTP bridge carries the same semantic operation identity.
This does not claim public Streamable HTTP MCP authorization compliance.

The following Request row describes worker messages.
Local and browser operator commands use their separate closed command envelopes.
Their normalized installation operations do not inherit worker-only run fields.

| Envelope part | Required fields or behavior |
|---|---|
| Request | `contract_version`, `request_id`, `run_id`, `feature_generation`, `payload_type`, and typed `payload`. A mutation also needs `operation_id` and all relevant `expected` preconditions. A recognized payload repair also needs `repair_of_operation_id`. |
| Preconditions | Registered resource reference and expected revision. Null means that the resource must not exist, not an unknown revision. The normalized interface catalog defines every mandatory precondition. |
| Transport authority | Resolve principal, audience, epoch, permissions, expiry, revocation, and budget from current authenticated state. Caller attribution cannot replace these values. |
| Result | `request_id`, `operation_id` where applicable, `outcome`, current revisions, receipt or result reference, and a typed error or wait condition. No raw credential enters this envelope. |
| Outcome | One of `ok`, `accepted`, `conflict`, `denied`, `unsupported`, `retryable`, `uncertain`, or `damaged`. These values do not replace task or operation lifecycle states. |
| Error | Registry code, class, affected public resource references, expected and current revisions where authorized, remaining retry budget, and a permitted next action. Keep raw provider diagnostics outside this response. |
| Repair | Only a recognized code and unchanged approved intent can authorize a bounded repair. HTTP status or error text alone cannot authorize replay or a permission increase. |

The idempotency record binds authority domain, stable principal, resolved scope, operation identity, and semantic request digest.
Authenticate current receipt access before returning an old result.
For a matching committed request, return the stored receipt without reapplying obsolete state preconditions as a new mutation.
A reused identity with another digest returns `REQUEST_DIGEST_CONFLICT`.
An unfinished request reconciles its original intent. It does not become a fresh attempt after restart.

An identical retry keeps the original operation identity, semantic digest, logical retry counters, and deadline.
A repaired request with different semantic content uses a new operation identity linked through `repair_of_operation_id`.
The host checks the recognized repair code and original request before recording that successor.
The original receipt remains immutable. Each successor retains the same logical operation root and aggregate retry, work, budget, and deadline counters.
A repair cannot reset transmission counts, create new authority, or bypass an uncertain prior effect.

Generation replacement cannot rewrite the original request.
A replacement worker can query an authorized operation receipt and request reconciliation under current authority.
It cannot edit the old generation field to turn the original effect into a new operation.

The service also derives business keys for integration, schema application, delivery, and cleanup.
These keys bind actual resources, generations, source or plan digests, and relevant prior revisions.
A new caller operation identifier cannot bypass an existing uncertain effect for the same business transition.
Model requests retain their qualified native turn and attempt correlation rather than using a prompt hash as proof of duplication.
If the native client hides required retry lineage, its operation-level guarantee remains unqualified. Aggregate limits still apply, and required guarantees block that profile.

The error registry includes invalid input, unsupported version, unqualified profile, denied or revoked capability, exhausted budget, and stale revision.
It also includes uncertain outcome, damaged state, missing native capability, snapshot required, and incomplete preservation.
Every code has a defined class and allowed next action in the contract fixtures.
Unknown errors preserve diagnostics and current state. They do not trigger an invented repair.

#### Normalized interfaces v1

The operator HTTPS listener, worker HTTPS listener, and local operator socket are separate routers.
No router mounts another router's handlers.
Listener identity, hostname, and port remain installation inputs bound to the qualified transport profile.
The following relative paths and methods define protocol v1 names.

| Listener | Method and path | Request and result |
|---|---|---|
| Operator | `GET` `/` | Authorized feature-list HTML, or the packaged pairing page without private data. |
| Operator | `GET` `/features/{run_id}` | Authorized feature-detail HTML. Unknown or invisible run returns 404. |
| Operator | `GET` `/assets/{release_id}/{asset_id}` | Exact packaged asset-manifest lookup. No filesystem path interpretation. |
| Operator | `GET` `/operator/v1/auth/challenge` | Issue browser-bound challenge, expiry, prelogin CSRF value, and binding cookie. No operator session yet. |
| Operator | POST `/operator/v1/auth/pair` | Challenge ID, one-use pairing code, and prelogin CSRF. Set the session credential only through the protected Set-Cookie header. Return non-secret session metadata. Exclude the credential from response bodies, receipts, logs, and stored records. |
| Operator | POST `/operator/v1/auth/logout` | Current session and CSRF. Revoke it, clear its cookie, return 204. |
| Operator | `GET` `/operator/v1/features` | Bounded authorized feature projection and snapshot cursor. |
| Operator | `GET` `/operator/v1/features/{run_id}` | Authorized run, revisions, limits, blockers, current candidate, and scoped activity. |
| Operator | `GET` `/operator/v1/events` | Authorized SSE subscription. Use a bounded cursor or Last-Event-ID. Query filters contain registered IDs, not credentials. |
| Operator | POST `/operator/v1/commands` | Closed OperatorCommand envelope below. Return a durable operation receipt or explicit pending result. |
| Operator | `GET` `/operator/v1/operations/{operation_id}` | Current authorized operation status and its immutable result receipt. |
| Worker | POST `/worker/v1/bootstrap/redeem` | One-use ticket and backend-bound public provisioning fields. Return only the admitted feature grant and expiry through this special protected response. |
| Worker | POST `/worker/v1/grants/renew` | Current grant and requested narrower scope. Rotate within the original authority and deadline. |
| Worker | POST `/worker/v1/tools/{tool_name}` | Existing WorkerMessage with payload_type equal to the allowlisted tool name. No dynamic handler or command lookup. |
| Worker | `GET` `/worker/v1/operations/{operation_id}` | Receipt lookup within the current feature and grant. No operator result. |
| Worker | PUT `/worker/v1/uploads/{upload_id}/chunks/{ordinal}` | Bytes for a host-issued staged upload. Require the declared length and chunk digest. Equal repeated chunks are idempotent. |
| Worker | `GET` `/worker/v1/reads/{read_id}/objects/{object_id}/chunks/{ordinal}` | Exact authenticated chunk from a current assignment-bound read session. Recheck grant, membership, generation, expiry, and byte allowance. |

`artifact_stage` allocates the upload record and finite byte allowance before any upload PUT.
Checkpoint submission closes a complete upload only after the host checks every digest and current authority.
The endpoint returns no host path. A staged upload cannot become a trusted database dump or execution profile by claiming its kind.

All other paths return 404. Unsupported methods return 405 without invoking a handler.
Worker and operator object lookups return the same 404 for absent and unauthorized objects.
Authorization failures on a visible operation can return their explicit registry code.
Request parsing finishes before dispatch and rejects duplicate keys, unknown variants, invalid encoding, and admitted-size overflow.

Operation lookup requires the request's domain and scope, in addition to its operation ID.
The operator endpoint accepts `scope_id` equal to the internal literal `@installation` or a registered run ID.
It accepts a registered `domain` query field. Current operator authorization must permit that exact scope and domain.
The worker endpoint derives its run scope from the grant and accepts only an admitted domain field.
The authenticated actor supplies the principal. Never infer an ambiguous composite identity from an operation ID alone.

OperatorCommand contains `contract_version`, `request_id`, `operation_id`, `command`, `expected`, and typed `payload`.
The authenticated session supplies the principal. A payload principal cannot replace it.
The command result uses the existing outcome envelope and a non-secret receipt reference.
The expected map must contain exactly the preconditions required by its command, plus permitted narrower guards.
An omitted required guard fails input checks.

| Operator command | Closed payload | Mandatory preconditions |
|---|---|---|
| `run_admit` | Reviewed package ref, repository/profile refs, effective budget, delivery mode, instruction bundle ref | New run must not exist. Repository registration and every selected profile revision must match. |
| `run_pause` | Run ID, reason | Run revision and feature generation. Only a nonterminal admitted run. |
| `run_resume` | Run ID, reason | Paused run revision, generation, and unchanged admitted provider profile. Current prerequisites must pass. |
| `run_cancel` | Run ID, reason | Run revision and generation. The coordinator's state-transition function fences dispatch and starts preservation. |
| `intent_approve` | Exact amendment ref and proposal digest | Base intent revision, amendment revision, affected plan revision, and current operator authority. |
| `intent_reject` | Amendment ref, reason | Amendment revision and proposal digest. |
| `budget_amend` | Run ID, exact new profile/ref or limit differences, reason | Run and budget revisions, current consumed totals, exact proposal digest. Never reset consumption. |
| `provider_select_default` | Qualified provider profile ref | Installation provider-selection revision and selected profile revision. Affects future admissions only. |
| `cleanup_retry` | Existing cleanup job and exact inventory ref | Cleanup revision, resource generations, unchanged preservation basis. No new coding or delivery. |
| `run_reconcile` | Existing blocked/recovering run, reason | Run revision and named unresolved operation refs. Starts only admitted reconciliation, not new authority. |

Provider registration, credentials, trust changes, installation, repository registration, and backup-destination activation remain local-CLI operations.
They do not acquire browser or worker routes through this table.
##### Local operator command contract v1

The local command envelope contains `contract_version, request_id, operation_id, command, expected, payload`.
The service derives the principal from the checked socket peer.
The envelope contains no caller principal, raw credential, arbitrary command, or arbitrary service URL.

Every command requires the current installation revision and authority epoch in `expected`.
The table adds command-specific guards.
A `new` guard means expected absence. It never means an unknown revision.
All references identify immutable registered records.

| Command | Closed payload fields | Additional guards | Non-secret result |
| --- | --- | --- | --- |
| `pair_code_issue` | `challenge_id, operator_origin, terminal_delivery_ref` | Current challenge revision, matching installation/origin/browser binding, unexpired challenge, and checked interactive delivery channel | `challenge_ref, expires_at, delivery_status`. The code uses only the separate protected frame. |
| `provider_register` | `provider_id, candidate_profile_ref, qualification_ref, credential_ref?` | New provider ID, current provider catalog revision, exact qualified profile digest, and credential binding required by its selected auth mode | Registered provider profile ref and qualification state |
| `provider_revoke` | `provider_ref, reason` | Current provider revision | Revoked provider ref and affected run IDs. Stop new dispatch and reconcile old effects. |
| `repository_register` | `repository_id, local_root, repository_profile_ref, git_profile_ref, preparation_manifest_ref` | New repository ID, current repository catalog, exact preparation digest, and checked canonical local root identity | Repository registration ref and checked source baseline |
| `budget_profile_put` | `profile_id, limits, provider_policy_ref, reason` | Expected absence or current profile revision and provider policy revision | New immutable budget-profile ref. No active run consumption changes. |
| `install_plan` | `action, candidate_bundle_ref?, target_manifest_ref, prior_activation_ref?, reason` | Current activation revision, exact managed-target observations, and required candidate evidence | Activation-plan ref, exact plan digest, observed targets, and expiry |
| `install_apply` | `plan_ref, plan_digest` | Current reviewed plan revision, matching digest, unchanged managed targets, prior activation, and required evidence | Operation receipt and activation ref, or recorded pending/uncertain result |
| `trust_apply` | `plan_ref, plan_digest` | Reviewed `trust_install` plan, exact trust-store scope, certificate digest, and unchanged trust state | Receipt and installed trust-object ref |
| `trust_remove` | `plan_ref, plan_digest` | Reviewed `trust_remove` plan, exact owned trust-object identity, and unchanged trust state | Removal receipt. No deletion of unrelated trust objects. |
| `destination_register` | `destination_id, destination_profile_ref, location, credential_ref?` | New destination ID, current destination catalog, and checked destination profile | Registered destination ref and inactive status |
| `destination_activate` | `destination_ref, plan_ref, plan_digest, check_receipt_ref` | Current destination and activation-plan revisions, exact reviewed digest, and successful current destination check | Active destination ref and activation receipt |

`install_plan.action` is one of `install, update, rollback, remove_managed, trust_install, trust_remove, destination_activate`.
Conditional payload fields follow that variant. Unknown variants or fields fail INPUT_INVALID.
A rollback requires the prior activation ref and its checked preserved bundle.
Trust and destination plans have no candidate software bundle unless they change managed software too.

A setup plan records exact input refs, target observations, proposed changes, required authority, and expiry.
A plan has no effect until its matching apply command passes current guards.
V1 destination activation accepts only the approved local-only adapter.
An external destination profile may remain an inactive proposal. It cannot acquire active authority through this command.

`local_root` and destination `location` are local-operator-only typed paths.
The service checks their allowed roots, path identity, ownership, and substitution resistance.
They are absent from worker and browser command types.
An approved profile chooses provider endpoints. No command payload overrides those endpoints.

Before provider registration, the protected interactive vault path stores any required secret and returns an opaque credential ref.
The service checks credential kind, provider/account binding, and setup authority.
A credential ref never authorizes a worker to read the vault.
Budget profile publication does not amend an active run. Active budget changes still use the existing reviewed command.

Pairing codes use a separate, connection-bound SecretFrame.
It contains only `request_id, challenge_id, code, expires_at`.
The service sends it once to the checked interactive delivery channel.
It excludes that frame from logs, receipts, persistence, agent output capture, and ordinary command results.
A lost secret frame requires a new challenge and authorization.
Replaying the operation returns only its non-secret receipt. It never returns the code again.

The existing error registry applies to local commands.
Wrong peer authority fails before payload dispatch.
Unknown command fields fail INPUT_INVALID. Stale targets fail REVISION_CONFLICT.
An unqualified profile fails PROFILE_UNQUALIFIED.
Uncertain application returns the original operation for reconciliation.
Apply commands never create a new effect merely because a client lost its response.

**Acceptance:** One positive and every missing-guard case per command, unknown variants, changed targets,
wrong peer, consumed pairing code, lost secret response, changed credential binding, and forbidden external activation.
Use existing operator-auth, activation, lifecycle, and contract fixture allocations.

##### Worker operation guards

The worker catalog retains its existing argument definitions, with these mandatory guard groups:

| Worker operation group | Mandatory guards |
|---|---|
| Task creation or plan change | Current run, intent and plan revisions. Material changes also require the exact independent review. |
| Task claim | Current task and governing plan revisions. Reservation overlap and budget checks occur inside the writer transaction. |
| Checkpoint | Own task/view revision, reservation generation, assignment, and context ref. A sibling head change is not a failed guard. |
| Source or artifact read session | Current assignment revision, admitted source or visible artifact, run generation, grant, declared purpose, and reserved transfer allowance. |
| Check start and red confirmation | Assignment, admitted check revision, source/test/environment refs, and job revision where applicable. |
| Proposal and review | Exact task/proposal source, governing intent, environment, assignment, and review target tuple. |
| Acceptance | Task/proposal revisions and all current required evidence/review refs. |
| Integration | Accepted proposal, current feature head, candidate-slot revision, intent, and environment. |
| Schema request or application | Reviewed plan, exact SQL/compiler digest, target database, phase generation, prior fingerprint, and permission recipe. |
| Cleanup | Run/finalization revision, exact inventory, owned resource generations, closed writers, and checked preservation receipt. |
| Completion | Current combined candidate, run/intent/environment revisions, coverage, final checks, independent review, and delivery authority. |

Read-only context and receipt tools require current authorization and bounded query inputs, not fictitious mutation revisions.
Cancel requests guard the owned job revision. An old cancellation cannot cancel a replacement job with a reused label.



The exact upstream Codex, model, package, and PostgreSQL protocol routes remain separate qualified adapter profiles.
This normalized catalog cannot authorize an arbitrary upstream URL or fill an unproved subscription route.

##### HTTP outcomes and error actions

| Registry code | HTTP status | Permitted next action |
|---|---|---|
| `INPUT_INVALID` | 400 | Reject without effect. A recognized schema correction may create a linked successor within its original limits. |
| `REQUEST_TOO_LARGE` | 413 | Reject without effect. Use an admitted upload or smaller task. Do not silently truncate. |
| `VERSION_UNSUPPORTED` | 422 | Stop this profile. Upgrade or choose another explicitly qualified contract. |
| `AUTH_REQUIRED`, `GRANT_EXPIRED` | 401 | Authenticate or renew within the original authority. No account or billing switch. |
| `CAPABILITY_DENIED`, `GRANT_REVOKED` | 403 | Block the denied action. Require authorized recovery or an operator decision. |
| `REVISION_CONFLICT` | 409 | Refresh current state. A changed mutation uses a linked new request identity where policy allows correction. |
| `REQUEST_DIGEST_CONFLICT` | 409 | Inspect the original request. Never overwrite its digest or result. |
| `RESOURCE_BUSY` | 409 | Persist a bounded wait with a known trigger. No dispatch before ownership is available. |
| `SNAPSHOT_REQUIRED` | 409 | Retrieve a new authorized projection and resume after its cursor. |
| `PRESERVATION_INCOMPLETE` | 409 | Block removal and retain content. Resume the same cleanup job only after the guard passes. |
| `PROFILE_UNQUALIFIED`, `NATIVE_CAPABILITY_MISSING` | 422 | Block the affected path. No weaker fallback. |
| `BUDGET_EXHAUSTED` | 429 | Stop new charged work. A reset or alternate identity cannot bypass the limit. |
| `RATE_LIMITED` | 429 | Retry only an established safe request after the persisted delay and within aggregate limits. |
| `TRANSIENT_NO_EFFECT` | 503 | Retry the same request only when the adapter proves no uncertain external effect remains. |
| `STATE_DAMAGED` | 503 | Preserve state and use admitted diagnostic recovery. Do not create an empty replacement root. |
| `OPERATION_PENDING`, `OUTCOME_UNCERTAIN` | 202 | Return the recorded operation. Poll or reconcile it. Do not create another external effect. |

Success returns 200 with the durable result. An accepted asynchronous operation returns 202 with its operation ID.
Admission may return 201 only after its control transaction commits.
The HTTP status never replaces outcome, effect state, retry policy, or current authority.
Unknown internal errors return 500 and a non-secret diagnostic ID.
The handler preserves its operation record before responding. The client checks that record before considering another mutation.

**Acceptance:** Generate request/response and forbidden-route fixtures for every row.
Require identical results for browser, CLI, worker, and Rust decoding of the shared command definitions.
Reject missing guards, hidden-object enumeration, wrong-listener routes, stale sessions, wrong tool discriminators, and unsafe status-based retries.

#### Schema field registry

The common record fields above apply to persisted records.
This table lists required body fields and conditional fields for the 39 approved schema targets.
C-01 through C-16 and the accepted RR-01 through RR-16 corrections add nested definitions without adding a schema filename.
The [persisted-kind registry](#persisted-kinds-and-reference-targets-v1) declares exact body definitions and reference targets.
The route, error, behavior-cycle, instruction, snapshot, and preservation contracts define their closed variants.
A field that applies only to a particular state must appear in that state's closed variant.
A candidate may retain unresolved input references, but cannot satisfy execution readiness until its required inputs resolve.

| Exact schema target | Required body fields and state-specific fields | Semantic guard |
|---|---|---|
| `schemas/backup-destination-receipt-v1.schema.json` | `scope, owner_ref, backup_id, destination_id, restoration_set_ref, copy_ref, manifest_digest, protection, state, completed_at, check_ref, restoration_receipt_ref` | Body selects InstallationDestinationReceipt or RunDestinationReceipt. Ownership and references follow the receipt encoding contract. Report actual local-disk protection. A completed set and a checked destination copy remain different records. |
| `schemas/backup-profile-v1.schema.json` | `profile_id, protection_mode, destination_refs, cadence_seconds, minimum_generations, protected_ref_policy, limits_ref, restoration_policy_ref` | Active v1 mode is local_only. Preserve the approved schedule, minimum retention, and exact cleanup inventory. |
| `schemas/budget-profile-v1.schema.json` | `profile_id, installation_limits, run_limits, provider_policy, lower_override_fields, duration_policy, authority_ref, database_envelope, enforcement_classes, preservation_reservation` | Freeze revisions and resolve actual finite values. Zero disables a capability and never means unlimited. |
| `schemas/check-evidence-v1.schema.json` | `evidence_id, check_id, attempt_id, candidate_ref, intent_ref, environment_ref, profile_ref, command_ref, native_job_ref, status, exit_code, started_at, finished_at, logs_ref, result_ref, provenance, assignment_ref, check_definition_ref, phase, source_fingerprint, test_scope, test_fingerprint, runner_profile_ref, dispatch_sequence, finish_sequence, result_class, assertion_ref, producer_profile_ref, suite_digest, dispatch_receipt_ref` | Required unsupported, skipped, stale, or incomplete checks cannot establish acceptance. |
| `schemas/chunk-manifest-v1.schema.json` | `source_ref, source_unit_id, path, spans, language, extractor_profile_ref, method, coverage, formatted_input_digest, token_count, chunk_ordinal, acceptance_state, profile_ref` | Bind exact byte ranges and explicit structural or text fallback. Preserve source even when extraction is incomplete. |
| `schemas/compatibility-profile-v1.schema.json` | `profile_id, scope, exact_inputs, artifact_digests, features, process_policies, supported_operations, exclusions, state, required_results, qualified_results, security_status, database_envelope_ref, shared_availability_scope, required_enforcement_results, privilege_vocabulary, membership_mapping, data_encoding_profile` | Unknown inputs invalidate affected claims. A product name or changed policy cannot inherit another tuple's qualification. |
| `schemas/database-lease-v1.schema.json` | `lease_id, run_id, instance_ref, generation, authority_epoch, database_ref, role_profile_ref, phase_id, expires_at, renew_after, phase_deadline, limits_ref, projection_ref, facade_ref, state, fence_ref` | Require current lease and route binding. A frontend password alone grants no database access. |
| `schemas/dependency-receipt-v1.schema.json` | `install_id, task_view_ref, input_digest, image_ref, runtime_abi, manager_ref, lock_refs, configuration_refs, script_policy_ref, installed_inventory_ref, generated_refs, state, readiness_ref` | A partial directory cannot establish readiness. Changed inputs create a new environment revision. |
| `schemas/drizzle-profile-v1.schema.json` | `profile_id, orm_ref, kit_ref, client_ref, node_ref, package_manager_ref, postgres_ref, layout, generated_artifacts, history_mapping, supported_schema_ops, required_cases, exclusions` | Bind exact SQL text hashes, source journal, database history, and subsequent generation without raw privileged SQL. |
| `schemas/embedding-profile-v1.schema.json` | `profile_id, upstream_checkpoint_ref, conversion_ref, model_files, tokenizer_ref, prompt_profile, encoder_mode, weight_dtype, output_dtype, dimensions, pooling, projection, normalization, reference_profile_ref` | Require the selected Google-derived text pipeline, BF16 weights, 768 dimensions, and complete provenance. |
| `schemas/embedding-runtime-v1.schema.json` | `runtime_id, profile_ref, process_ref, policy_ref, state, batch_id, input_refs, input_digests, token_counts, deadline_at, outputs, metrics, error` | Reject reordered, non-finite, incomplete, over-limit, or obsolete output. No inference request grants host authority. |
| `schemas/environment-profile-v1.schema.json` | `profile_id, image_ref, architecture, os_ref, libc_ref, runtime_refs, package_profile_ref, database_baseline_ref, schema_ref, fixture_ref, generated_refs, limits_ref, supported_operations, database_resource_profile_ref, snapshot_profile_ref, restore_role_profile, data_encoding_profile` | An environment is an exact revision, not an inferred property of the prepared parent. |
| `schemas/file-inventory-v1.schema.json` | `inventory_revision, implementation_baseline, entries, prior_target_coverage, approval_ref, amendment_refs` | Each entry has exact path, action, batch, rationale, checks, and dependencies. Reject unlisted tracked additions. |
| `schemas/gateway-operation-v1.schema.json` | `operation_name, resource_ref, provider_profile_ref, permitted_request_shape, request_digest, authority_ref, reservation_ref, deadline_at, dispatch_ref, response_policy_ref` | Targets and fields come from the admitted catalog. Credentials and arbitrary endpoint overrides are absent. |
| `schemas/git-profile-v1.schema.json` | `profile_id, executable_ref, object_format, permitted_operations, configuration_digest, local_policy_ref, transport_policy_ref, remote_refs, history_policy, sync_policy_ref, limits_ref, required_results` | Reject inherited executable configuration and unregistered remotes. Expected-ref checks still need SQLite reconciliation. |
| `schemas/graph-transition-v1.schema.json` | `transition_id, run_id, base_graph_revision, intent_revision, plan_revision, added_nodes, changed_nodes, added_edges, removed_edges, impact, source_refs, review_ref, authority_ref` | Node and edge kinds constrain endpoints. Task dependency edges remain acyclic. Graph links do not prove fulfillment. |
| `schemas/intent-amendment-v1.schema.json` | `amendment_id, run_id, base_intent_ref, proposed_intent_ref, exact_diff_ref, proposal_digest, affected_refs, impact, review_ref, operator_approval_ref, state` | Only an operator can approve changed intent. Permission and budget changes require their own authority. |
| `schemas/intent-revision-v1.schema.json` | `intent_id, revision, requirement_nodes, acceptance_nodes, constraint_nodes, non_goal_nodes, source_ref, author_ref, approval_ref` | Retain stable normative identifiers and approved history. Summaries and retrieved findings cannot replace intent. |
| `schemas/model-provider-profile-v1.schema.json` | `profile_id, auth_mode, account_ref, workspace_ref, credential_ref, model_routes, runner_profile_ref, request_shape_ref, transports, usage_policy_ref, data_scope, qualification_state, authority_ref` | The operator chooses the admitted profile. Never switch account, model, or billing after a failed request. |
| `schemas/native-engine-policy-v1.schema.json` | `policy_id, profile_ref, executable_refs, model_refs, readable_refs, writable_refs, local_listener, permitted_ipc, permitted_metal_resources, limits_ref, denial_cases, qualification_ref` | A versioned native profile grants only declared resources. Unknown policy behavior blocks engine admission. |
| `schemas/operation-receipt-v1.schema.json` | `scope, operation_id, logical_operation_id, repair_of_operation_id, request_digest, operation_type, state, effect_state, resource_refs, intent_ref, provider_receipt_ref, result_ref, error, retry, reconciliation, created_at, updated_at, registry_code, allowed_next_action, response_status`. InstallationOperationReceipt adds `installation_ref, authority_epoch`. RunOperationReceipt adds `run_id, generation`. | Body selects exactly one scope variant. Each request retains its original digest. A linked repair preserves logical counters. Uncertain dispatch never returns an unconditional retry permission. |
| `schemas/operator-auth-v1.schema.json` | `challenge_id, browser_binding_ref, prelogin_csrf_ref, expires_at, failure_count, pairing_receipt_ref, session_id, session_verifier_ref, origin, idle_deadline, absolute_deadline, authority_epoch, state, auth_route_variant, request_variant, result_variant` | Route/request/result variants are wire-only. Persist only the metadata variant. Raw codes, cookies, passwords, and private keys stay out of records. |
| `schemas/operator-view-v1.schema.json` | `view_id, authorized_scope, snapshot_revision, visible_sequence, cursor, authority_epoch, feature_generations, projections, pending_commands, stale, snapshot_required, operator_command, command_preconditions, command_result` | Stream positions cannot authorize reads. Session expiry stops controls while admitted work retains its authority. |
| `schemas/parser-job-v1.schema.json` | `job_id, batch_id, profile_ref, source_inputs, input_digests, languages, limits_ref, deadline_at, units, spans, coverage, outcome, error` | Accept bounded bytes rather than host paths. Fresh fallback cannot claim complete structural coverage. |
| `schemas/preservation-manifest-v1.schema.json` | `inventory_id, state, capture_payload_digest, capture_manifest_ref, run_id, resource_refs, source_ref, entries, unknown_entries, open_writers, unresolved_operations, retained_refs, archive_ref, restoration_receipt_ref, expected_generations, filesystem_profile_ref, metadata_object_refs, refusal_reasons, comparison_receipt_ref` | Unknown content or open writers block removal. Every owned resource and required byte must remain recoverable. |
| `schemas/private-pilot-v1.schema.json` | `pilot_id, repository_ref, source_baseline, feature_ref, data_scope, parent_export_ref, environment_profile_ref, provider_profile_ref, budget_profile_ref, prerequisite_results, evidence_destination_ref, authority_ref` | Private source and data stay outside public evidence. Relevant boundary results must pass before private processing. |
| `schemas/qualification-result-v1.schema.json` | Body selects `QualificationCase` or `RestorationCheck` using `result_purpose`. The [qualification/check contract](#qualification-review-and-operational-checks-v1) lists each closed field set and review-status condition. Nested `QualificationPayload` and `QualificationReview` define measured evidence and the separate review kind. Local `RetrievalJudgmentCaseInputs` and `RetrievalEvaluationCaseInputs` close the two Q-03 input shapes. | Only reviewed passing qualification_case can qualify a profile. Actual restoration_check requires a qualified checker and current execution evidence, with no review_ref. |
| `schemas/quality-profile-v1.schema.json` | `profile_id, tool_refs, source_language_profiles, coverage_format, thresholds, required_stages, required_checks, unsupported_policy, command_refs, limits_ref, behavior_cycle_profile, tdd_exception_policy, check_producer_profiles` | Pin external tools and supported languages. Optional checks cannot silently replace mandatory UB evidence. |
| `schemas/recovery-manifest-v1.schema.json` | `backup_id, control_snapshot_ref, control_revision, schema_version, event_position, artifact_refs, git_refs, database_recovery_classes, unresolved_operations, profile_refs, preservation_refs, integrity_results, database_archive_refs, data_check_manifests, ownership_recipe_refs, restoration_profile_refs, snapshot_uncertainty, restore_executor_profile, data_encoding_profile` | All required content belongs to one checked restoration set. Restoring references cannot recreate a secret or old grant. |
| `schemas/repository-profile-v1.schema.json` | `profile_id, repository_ref, source_layout, source_view_requirements, package_profile_ref, generator_refs, check_refs, schema_profile_ref, framework_profile_ref, data_scope, exclusions` | Reject unsupported local Git, generator, or migration behavior before execution depends on it. |
| `schemas/retrieval-evaluation-v1.schema.json` | `evaluation_id, corpus_ref, query_ref, judgment_ref, partition_refs, reference_vectors_ref, metric_profile, required_gates, measurement_profile, results, review_ref, candidate_profile_ref, profile_input_digest, judgment_payload_ref, judgment_qualification_ref, measurement_payload_ref, qualification_case_ref`. Local `RetrievalJudgmentPayload`, `RetrievalReviewCoverage`, and `RetrievalMeasurementPayload` definitions follow the [evaluation contract](#retrieval-evaluation-review-and-publication-v1). | Installation-only. review_ref equals qualification_case_ref.review_ref and targets its exact qualification evidence through qualification-review. All copied evidence equals the measured payload. Preserve held-out, category, and access gates. |
| `schemas/retrieval-generation-v1.schema.json` | `generation_id, source_baselines, overlay_refs, access_partition_refs, chunk_manifest_refs, embedding_profile_ref, chunker_ref, index_artifact_ref, counts, build_intent_ref, state, integrity_ref` | Publish complete immutable generations only. Every query still checks current access and compatible encoding. |
| `schemas/run-admission-v1.schema.json` | `run_id, repository_id, source_baseline, staging_baseline, intent_ref, runbook_ref, repository_profile_ref, environment_profile_ref, provider_profile_ref, budget_profile_ref, effective_limits, delivery, authority_ref, instruction_bundle_ref, database_resource_profile_ref, snapshot_authority_ref` | Bind the reviewed package and exact selected profiles before provisioning. A worker cannot admit another feature. |
| `schemas/schema-plan-v1.schema.json` | `plan_id, run_id, source_ref, intent_ref, target_database_ref, prior_schema_ref, operation_profile_ref, compiler_ref, operations, sql_preview_ref, data_loss_class, permission_recipe_ref, expected_postconditions, framework_artifact_refs, review_ref, type_recipe_profile_ref, renderer_profile_ref, fingerprint_profile_ref` | Accept only the approved typed operation set. Worker-supplied SQL fragments and schema-owner credentials are absent. |
| `schemas/schema-receipt-v1.schema.json` | `operation_id, plan_ref, sql_digest, database_ref, prior_schema_ref, resulting_schema_ref, database_journal_ref, prior_backend_ref, lease_ref, database_outcome, sqlite_receipt_ref, environment_revision, uncertainty, fingerprint_input_ref, renderer_profile_ref, exact_postconditions` | An absent journal row cannot prove rollback while the prior backend might still commit. |
| `schemas/source-manifest-v1.schema.json` | `repository_id, source_ref, object_format, tree_oid, entries, materializer_profile_ref, total_bytes, provenance_ref` | Each entry binds path, blob digest, Git object identity, object type, mode, and supported link representation. |
| `schemas/task-assignment-v1.schema.json` | `task_id, logical_work_id, attempt_id, task_state, attempt_state, attempt_outcome, ub_phase, phase_evidence_refs, run_id, plan_revision, requirement_ids, scope, dependency_ids, native_assignment_ref, requested_model, observed_model, observation_source, context_ref, source_ref, environment_ref, checks, budget_ref, instruction_bundle_ref, applicable_instructions, test_scope, behavior_cycle_refs, tdd_exception_ref` | Preserve attempt lineage and independent review attribution. Unknown observed models remain unknown. |
| `schemas/worker-message-v1.schema.json` | `contract_version, request_id, operation_id, repair_of_operation_id, run_id, feature_generation, payload_type, expected, payload, route_variant, precondition_variant, registry_code, allowed_next_action, read_open_variant, read_session_variant, object_descriptor_variant, logical_operation_key` | Apply mutation and repair fields only to their closed variants. Derive authority from transport and current ledger state. Native agent labels remain attribution. |
| `schemas/worker-provisioning-v1.schema.json` | `provision_id, run_id, instance_ref, image_ref, feature_generation, authority_epoch, endpoint_refs, public_trust_ref, ticket_verifier_ref, ticket_expiry, redemption_ref, state` | Store bootstrap verifiers and public trust metadata only. Deliver the one-use ticket through the protected STDIN channel. |

The existing quality-profile definitions include BehaviorSuite and ProcessAssertion.
The existing check-evidence definitions include CheckResult and the exact producer binding.
Worker-message includes ReadOpen, ReadSession, and bounded object descriptors.
Source-manifest includes the matching admitted entry descriptors.
Worker-provisioning includes LocalCommand, LocalResult, and SetupPlan.
Operator-auth includes SecretFrame only in its wire-only variants.
The stored-record codec rejects SecretFrame and every raw credential variant.
Snapshot, environment, compatibility, and recovery profiles bind the selected restore-role recipe and data-encoding revision.
The catalog profile binds the exact privilege vocabulary and major-specific membership mapping.
These definitions use the existing schema targets and the closed contracts above.

Worker-message defines LogicalOperationKey as a closed stable-identity value, not a RecordRef.
The service populates this key only in the stored SemanticRequest variant.
The wire request codec rejects caller-supplied logical_operation_key.
Environment-profile defines ResourceIdentity and the installation/run ResourceMetadata variants.
Worker-provisioning defines InstallationRegistration before dependent resource records.
Preservation-manifest defines FilesystemComparisonReceipt and state-specific capture/verification manifests.
Recovery-manifest defines the closed FilesystemRestorationReceipt, DatabaseRestorationReceipt, and RestorationSetReceipt variants.
Actual restore-actor retirement belongs in the database receipt, not the immutable recovery input.
Operation-receipt defines InstallationOperationReceipt and RunOperationReceipt.
Backup-destination-receipt defines InstallationDestinationReceipt and RunDestinationReceipt.
Their Body entry points select the closed scope variants in the [receipt encoding contract](#installation-and-run-receipt-encoding-v1).
Qualification-result defines QualificationCase, RestorationCheck, QualificationPayload, and QualificationReview.
The result Body selects only the two purpose variants. The qualification-review registry entry selects its separate nested definition.
Their fields, profile promotion, reference guards, and publication order follow the [qualification/check contract](#qualification-review-and-operational-checks-v1).
These additions use existing schema filenames and planned modules.

#### Relevant revisions and context freshness

Handlers check the revisions that govern their own effect.
A global event counter cannot substitute for the subject's actual preconditions.

| Operation | Relevant current state and guard |
|---|---|
| Checkpoint | Own task view, reservation generation, assignment authority, and governing context. Another task's accepted-head change does not invalidate unmerged bytes. |
| Proposal review | Exact proposed source, intent, environment, and review assignment. Proposal review cannot establish combined integration-candidate behavior. |
| Integration | Current feature head, integration slot, accepted proposal, governing intent, and environment. An older task base needs a new combined candidate and fresh checks. |
| Graph observation | Exact observed source and provenance. A new observation alone cannot change governing intent, scope, or a completed check's source identity. |
| Operator amendment | Exact proposal digest, relevant base revisions, current operator authority, and separately required permission or budget changes. |
| Cleanup | Exact inventory, owned resource generations, closed jobs, preservation receipt, and finalization lease. A run-completed flag cannot replace them. |

Changes to governing source, intent, environment, or dependencies require an explicit impact and revalidation record.
Do not rewrite an old check as though it ran against new bytes.
Independent work may continue when its governing inputs remain valid. Unknown impact blocks the affected acceptance transition.

Assignments, recovery, compaction, and continued sessions must restore governing context from durable records.
The current packet contains mandatory intent, scope, source, environment, checks, and the approved plan references.
A native adapter that cannot expose compaction or continuation boundaries must qualify bounded episodes with a fresh packet.
It cannot rely solely on a model's memory of an earlier conversation.
A packet digest proves identity rather than semantic compliance. Required checks and independent review still apply.

#### Immutable instruction bundle v1

Preparation resolves applicable repository instructions in the trusted Codex preparation environment before worker admission.
It collects root-to-repository ancestor `AGENTS.md` files and the relevant tracked or explicitly approved task-tree instruction files.
It records the repository's explicit AGENTS/CLAUDE precedence rule where both exist.
It does not search unrelated host folders or give the worker a host path reader.

The bundle records each instruction's source identity, exact exported bytes, SHA-256, logical scope, precedence, and provenance.
Ancestor instructions use logical labels such as `repository_ancestor_1`, not worker-readable host paths.
The bundle also records approved packaged skill identities and any approved preparation-time adaptation.
Admission pins the complete bundle digest and operator approval alongside intent and runbook revisions.

Do not export secrets, personal memory stores, or private host configuration through this mechanism.
If an instruction depends on unavailable host tools or contains sensitive values, preparation reports that dependency.
It needs an explicitly reviewed replacement or resource binding before admission.
Preserve the approved instruction meaning and export provenance. Do not silently omit a rule or copy a secret to satisfy exact-byte retention.
The sensitive original remains outside worker context and ordinary artifacts.

Precedence follows the host/runtime instruction hierarchy and the repository's admitted rules.
Within repository scope, a more specific applicable instruction can refine an earlier instruction.
It cannot enlarge run authority, override higher-priority instructions, or change approved intent.
An unresolved instruction conflict blocks the affected assignment before coding.

Task context includes every applicable governing instruction as mandatory context, not an optional search result.
The packet contains the exact bundle revision and a deterministic applicable-instruction list.
Assignment, native child startup, compaction, continuation, and recovery rebuild that same mandatory context from retained records.
An instruction change creates a new bundle revision with impact review and affected-context invalidation.
A worker's proposed edit to an AGENTS file cannot automatically activate different governing instructions.

If mandatory context exceeds the existing packet ceiling, decompose or block the task.
Do not trim instructions to make retrieval fit.
A required instruction referenced outside the available bundle is an explicit missing input, not a permission to read the host.

**Acceptance:** Test an ancestor instruction outside the exported source tree and a more-specific task instruction.
Test AGENTS/CLAUDE precedence, conflicting rules, secret-bearing input, unsupported host commands, changed bundle revisions, compaction, and worker replacement.
The replacement must receive the same applicable rule bytes and precedence without a host mount or memory query.

#### Nested structures and invariants

| Structure | Required contents and guard |
|---|---|
| Source entry | Relative path, object type, mode, content reference, Git object identity, size, and supported link representation. A source link never authorizes reading another host path. |
| Task scope | Explicit file entries or directory-prefix entries with a defined read or write mode. Normalize them before checking overlap. No ambiguous worker-selected glob changes the admitted write scope. |
| Usage ledger | Effective capacity, reserved usage, known consumption, uncertain consumption, released reservations, remaining allowance, and ledger sequence. Checked arithmetic must preserve every previous debit. |
| Retry record | Logical operation, work lineage, cycle count, transmission count, recognized repairs, next eligible time, deadline, and policy revision. A child or restart cannot reset them. |
| Wait record | Reason code, known prerequisite, automatic trigger, next check, finite deadline, and retained refs. Missing authority is a blocker, not an endless wait. |
| Blocker | Exact violated requirement or invariant, affected refs, evidence, attempted repairs, permitted resolver, and resume preconditions. An agent final message cannot clear it. |
| Graph node | Typed identifier, kind, intent or plan revision, source or evidence refs, and immutable provenance. Requirement, acceptance, constraint, and non-goal nodes change only through approved intent amendment. |
| Graph edge | Typed source and destination, edge kind, owning revision, and evidence where applicable. Check endpoint kinds. Only task dependency edges require an acyclic graph. |
| Schema operation | Closed discriminator with typed identifiers, allowed type refs, and typed literal values. Initial operations cover the D-29A table, column, constraint, index, removal, and permission recipes. No raw SQL expression or command field exists. |
| SQL execution bundle | Trusted compiler identity, exact application SQL bytes, declared bindings, prior fingerprint, postconditions, and system journal template identity. Worker upload metadata cannot establish trusted compiler provenance. |
| Framework mapping | Exact source migration, snapshot and journal refs, text hash, order, timestamp, supported typed plan, and corresponding database history entry. Do not mark a different artifact as applied. |
| Review | Reviewer assignment, requested and observed model provenance, exact target tuple, verdict, findings, requirement coverage, and review artifact. The reviewer must satisfy the independent assignment policy. |
| Operator approval | Current operator principal and session epoch, decision kind, exact proposal digest, expected revisions, scope, and committed decision receipt. Quoted approval text from a worker supplies no authority. |
| Context packet | Mandatory intent, current scope and ownership, dependency and source refs, accepted knowledge with provenance, checks, deliverables, and escalation limits. Oversized mandatory context needs decomposition or a blocker. |
| Backup protection | Actual application encryption, independent-device status, and destination kind. Local-only v1 cannot claim external protection or infer that the operator enabled disk encryption. |
| Qualification measurement | Units, measurement method, exact inputs, sample count, concurrency, raw result refs, thresholds, pass or fail, and exclusions. No product-average score can remove a required invariant failure. |

Graph endpoint rules permit task-to-requirement implementation links, evidence-to-acceptance test links, constraint-to-work restrictions, and provenance between recorded objects.
Findings and observations can reference source units but cannot become governing instructions.
A link is a traceability claim that still needs current evidence and semantic review.
Growth triggers reassessment, never automatic deletion of source or approved intent.

The initial schema operation discriminator permits only the following variants.
Each variant uses registered object and type references with checked identifiers and the current prior fingerprint.
The compiler supplies all SQL syntax and rejects a field that could carry an arbitrary expression or command.

| Schema operation | Typed inputs and limits |
|---|---|
| `create_table` | Registered namespace, identifier, typed column specifications, and supported primary-key specification. No executable defaults or arbitrary table options. |
| `rename_table`, `rename_column` | Existing object reference and exact new identifier. Bind the rename to source and metadata changes. |
| `add_column` | Existing table and typed column specification with admitted type, nullability, and optional literal default. |
| `set_column_nullability` | Existing column and explicit not-null value. Check existing data before accepting the postcondition. |
| `set_literal_default`, `drop_default` | Existing column and a type-checked literal where required. A text field cannot stand for a SQL expression. |
| `add_constraint` | Supported primary, foreign, or unique kind, explicit object and column refs, name, and admitted referential-action recipe. |
| `create_column_index` | Existing table, name, column refs, uniqueness, and a registered ordinary-index recipe. No expression, predicate, or concurrent flag. |
| `drop_object` | Explicit table, column, constraint, or index reference, prior definition digest, and admitted data-loss class. No dependency cascade. |
| `apply_permission_recipe` | A predefined registered ownership and grant recipe for the target objects. The caller cannot name another principal or supply a grant statement. |

A column type must resolve through the admitted finite type profile, including its baseline safety audit.
Unsupported functions, type transformations, policy changes, and custom SQL cannot enter through a nested specification field.
Framework metadata uses only the trusted profile's predefined journal mapping and exact reviewed artifact.

Native reviews and check reports remain evidence within the declared shared-feature trust model.
Separate labels and task views do not provide adversarial isolation between agents in one feature.
The host checks current assignments, source, policy, and result provenance without claiming hardware attestation.

#### V1 worker tool catalog

The dedicated worker listener exposes only the following semantic operations.
All requests remain bounded by the current feature and its admitted run.
Tool-specific argument definitions live within the existing worker-message schema and reference the applicable domain schema.
This catalog does not change the retained Python server or imply wire compatibility with its methods.

| Tool or tool group | Additional typed arguments | Effect and guard |
|---|---|---|
| `agent_requirements` | Task or review target reference | Return required role, model, source, context, and qualified native control requirements. |
| `agent_register` | Assignment ref, native session and agent IDs, requested model, observed model and source | Record current attribution. This tool does not spawn agents or authenticate a separate reviewer principal. |
| `plan_validate` | Proposed plan ref | Check scope, dependencies, intent coverage, limits, and required review without admitting a new run. |
| `run_status`, `run_events`, `operation_status` | Authorized object ref and bounded cursor or page size | Return current projections or receipts. A cursor and operation ID supply no permission by themselves. |
| `task_context`, `workspace_context`, `context_refresh` | Task ref, expected context or environment ref | Return current admitted context and non-secret environment identity. They cannot grant another repository or change the staging baseline. |
| `task_create`, `plan_change_request` | Proposed plan ref, task refs, logical work lineage, impact and review refs | Submit a scoped plan change. The host accepts routine changes or requires independent review for material changes. |
| `task_claim` | Task ref, optional existing assignment ref for a repeated claim, requested narrower scope, context ref | Acquire a current reservation and private view only when dependencies, ownership, and budgets allow it. |
| `writer_release` | Resource ref, source or inventory ref, stopped job refs | Report released writers. The coordinator reconciles actual ownership and jobs before trusting removal eligibility. |
| `checkpoint_submit`, `artifact_stage` | View or staged upload ref, manifest, content identities, producing operation | Preserve checked bytes before acknowledgement. Reject worker-supplied host paths and credential artifacts. |
| `source_read_open`, `artifact_read_open` | Assignment ref, exact source or artifact ref, and closed purpose | Open a durable scoped read session under the source-read contract. Never return a host path or broaden artifact visibility. |
| `service_register`, `service_release` | Registered feature process ref, purpose, environment and phase refs | Track admitted in-feature services and shared leases. Do not start a host service or expose another database target. |
| `check_start` | Check catalog ID, immutable candidate ref, environment ref | Start only the admitted check inside the feature. Reject arbitrary host commands, interpreter overrides, and connection URLs. |
| `job_status`, `job_cancel` | Current owned job ref and bounded log request | Return or cancel scoped work while preserving results and uncertainty. Cancellation cannot turn a mandatory check into a pass. |
| `red_confirm` | Check ref, failing assertion ref, explanation | Record the first-stage test explanation for review. The explanation alone does not prove the intended failure. |
| `task_submit` | Candidate manifest ref, context ref, phase evidence and check refs | Submit a preserved proposal with current evidence. Submission is not acceptance or integration. |
| `review_record`, `run_review_record` | Review assignment, exact target tuple, verdict, findings and evidence ref | Record a qualified independent task or final review. Stale source, wrong role, or missing coverage blocks acceptance. |
| `task_accept` | Task and proposal refs, current review refs | Request the guarded acceptance transition. The service checks all mandatory evidence and expected revisions again. |
| `task_integrate`, `integration_reconcile` | Accepted proposal or recorded integration-intent ref | Request serialized candidate integration or inspect its exact ref outcome. Neither operation can overwrite divergence. |
| `task_abandon`, `task_escalate` | Attempt ref, preservation refs, reason, admitted escalation route | Fence and retain old work before another attempt. Do not reset logical-work attempts or change billing profiles. |
| `schema_change_request`, `schema_review` | Typed plan or exact schema review ref | Submit or review D-29A work. No SQL fragment, owner password, or unreviewed migration script can enter execution. |
| `schema_apply_request` | Reviewed plan ref, expected database phase and schema refs | Ask the trusted coordinator to apply within existing authority. The worker never receives its privileged connection. |
| `capability_request` | Catalog operation, registered resource ref, purpose, requested bounded phase | Issue only already-admitted authority through the protected bridge. A request outside that envelope creates a blocker for operator action. |
| `knowledge_query` | Query, task ref, admitted source scope and encoding profile | Return authorized current context within exact corpus and packing limits. Do not search another feature's unaccepted findings. |
| `finding_propose`, `finding_review_record` | Finding or review ref, exact source and evidence refs | Preserve a proposal or semantic review. A finding cannot grant ownership, widen permissions, or amend intent. |
| `intent_amend_request` | Exact amendment ref and affected context | Preserve the proposed change and its impact. Only the operator approval path can change intent. |
| `cleanup_plan`, `cleanup_status` | Owned resource or recorded inventory ref | Read the latest exact plan, progress, and blockers. Do not authorize removal from a feature's claim alone. |
| `cleanup_request` | Exact inventory and preservation refs | Request the coordinator's admitted preservation and cleanup workflow. All writers, ownership, restore, and current revision gates still apply. |
| `run_recover`, `run_complete` | Recorded recovery or final candidate and evidence refs | Request reconciliation or final acceptance. The coordinator controls the resulting state and separate delivery and cleanup workflows. |

The orchestrator claims eligible implementation work before creating its native child.
The host records a pending assignment, current reservation, source view, and context packet.
The orchestrator reads `agent_requirements`, creates the child through the qualified native runner, and registers its actual native identity.
A repeated claim returns the existing assignment rather than creating a duplicate.
The coordinator issues separate pending review assignments without implementation-write authority.

The Drizzle generator may use only its version-qualified prompt and output protocol.
Known rename answers come from the reviewed old-to-new mapping in the typed plan.
Unknown prompts, unsupported destructive effects, or missing metadata block generation rather than inventing operator approval.

Native agent creation belongs to the selected worker runner adapter and its orchestrator, not an MCP spawn tool.
The host must reject unsupported native control before accepting assignments.
Role-specific presentation can reduce accidental misuse but cannot create a new security boundary inside a feature.

Operator admission, pause, resume, cancellation, intent approval, budget increase, provider selection, installation, trust setup, and backup activation are absent from the worker catalog.
They use the authenticated operator API or trusted local CLI with the required exact revisions and authority.
The worker listener mounts no operator handlers and must reject operator paths even if a request supplies an operator cookie.
A public transport route, hostname alias, or standard MCP initialization does not establish operator authority.

#### Test result protocol and built-in producer v1

Use the built-in `relay-case-v1` profile for red-capable checks.
It runs admitted process probes and compares explicit expected values.
It does not require a new third-party test-runner dependency.
Existing cargo, Python, and Node tests remain mandatory where the plan requires them.
Their generic exit status can prove pass or failure, but cannot invent assertion evidence.
A future native-framework report adapter needs its own reviewed, qualified profile.

This is the approved v1 capability boundary.
Tasks that require native-framework red evidence must block until that adapter exists or receive an authorized TDD exception.
Do not silently replace a spec's unit-test requirement with a process probe.

Every check definition binds `producer_profile_ref, result_protocol, suite_path, prerequisite_refs,`
`execution_profile_ref, assertion_scope,` and finite output/runtime limits.
`result_protocol` is `relay-check-v1`.
`producer_profile_ref` is `relay-case-v1` for red-capable v1 checks.
A generic command check has no assertion authority.

The task plan admits an exact suite path and allowed executable profiles.
Suite bytes form part of the selected test fingerprint.
The same suite bytes and check definition govern red and green.
Cases can change between planning and first red dispatch only through the normal task-scope rules.
A changed suite after red requires a new cycle.

A suite is a closed JSON object containing `version:1` and ordered `cases`.
Each case contains `case_id, execution_profile_ref, input_ref, allowed_exit_codes, assertions`.
The profile declares argv, working directory, environment sources, executable provenance, and prerequisite build commands.
The suite cannot supply a shell string, host path, credential, arbitrary executable, or connection URL.
Case input uses bounded stdin bytes from the admitted source or fixture manifest.

The built-in assertions are these closed variants:

| Assertion kind | Exact fields | Comparison |
| --- | --- | --- |
| `exit_equals` | `assertion_id, expected_exit` | Exact normal process exit code |
| `stdout_equals` | `assertion_id, expected_bytes_ref` | Complete bounded stdout byte equality |
| `file_equals` | `assertion_id, relative_output_path, expected_bytes_ref` | Exact regular-file bytes in the admitted disposable output root |
| `stdout_json_equals` | `assertion_id, expected_json_ref` | Complete bounded JSON value equality under the closed canonical codec |

An assertion never follows a symlink or reads outside the case output root.
Expected values are immutable test inputs and must resolve under the same suite fingerprint.
No substring, regular-expression, model explanation, or stderr text proves an assertion in this profile.

Build and dependency prerequisites execute before the case process.
A missing executable, failed prerequisite, spawn failure, signal termination, timeout, lost output,
invalid JSON for a JSON assertion, or exhausted bound is an execution error.
An exit outside `allowed_exit_codes` is an execution error.
An allowed normal exit may differ from `expected_exit` and produce an assertion failure.
For a negative-exit test, the suite must explicitly admit that normal exit code.
An absent expected output file is an assertion mismatch only when the case exited normally within its admitted status set.
Permission errors, unstable files, links, and unsupported file types are execution errors.

The worker's built-in check supervisor produces the report after collecting the actual process result.
A repository script cannot establish red by printing a self-declared assertion result.

The normalized report is a closed object with:

| Field | Exact content |
| --- | --- |
| `protocol` | Literal `relay-check-v1` |
| `check_definition_ref, producer_profile_ref, suite_digest` | Exact admitted identities |
| `source_ref, environment_ref, assignment_ref` | Actual checked input and ownership |
| `dispatch_receipt_ref` | Exact host-issued dispatch receipt |
| `execution_status` | `complete, command_error, timeout, cancelled, unsupported,` or `incomplete` |
| `cases` | Ordered records with `case_id, execution_receipt_ref, assertions` |
| `assertions` entries | `assertion_id, kind, outcome, expected_ref, actual_ref`. Outcome is `pass` or `mismatch`. |
| `diagnostic_refs, coverage` | Bounded retained output and explicit complete/incomplete coverage |

The host binds the received report to the original job, candidate, check definition, suite, and producer.
The host assigns the finish sequence when it commits the result. The worker cannot choose that durable sequence.
A worker-supplied identity cannot replace the dispatched identity.
An `assertion_ref` identifies an exact mismatch in that retained report.
The coder explains that assertion's intended behavior through the existing red-confirmation step.

Classify results in this order:

| Condition | result_class |
| --- | --- |
| Job cancelled or timed out | `cancelled` or `timeout` |
| Unsupported admitted producer or required operation | `unsupported` |
| Missing, partial, truncated, malformed, duplicate-case, unknown-assertion, or identity-mismatched report | `incomplete` |
| Prerequisite, dependency, compilation, discovery, process-start, signal, or execution error | `command_error` |
| Complete report with at least one mismatch and no execution error | `assertion_failure` |
| Complete report with at least one executed assertion, every assertion passing, and no execution error | `pass` |
| No executed assertion or otherwise contradictory terminal result | `incomplete` |

An execution error takes precedence over an assertion mismatch.
The normalized report's exit claims must match the supervisor's process receipts.
A producer that exits unsuccessfully or loses its terminal report cannot establish pass or red.

This report remains worker evidence under the shared-feature trust model.
It is not hardware attestation or protection against an adversarial sibling agent.
Independent review must still establish that the failing assertion tests the required behavior.

**Acceptance:** Genuine mismatch, passing behavior, syntax/build failure, missing dependency,
unknown case, duplicate assertion ID, malformed/partial report, process signal, timeout, changed suite,
forged identity, mixed error/mismatch, empty suite, unsupported native-framework red, and authorized exceptions.
Use the existing acceptance, worker, contract, and state fixtures.

#### Behavior-cycle acceptance v1

Each coding task declares explicit normalized test files or directory-prefix scopes.
V1 uses the same component-prefix rules as reservations. It accepts no ambiguous glob expansion.
The task requires at least one assigned test-kind check unless it has an admitted TDD exception.

At dispatch, check evidence records these fields:

| Field | Binding |
|---|---|
| `attempt_ref`, `assignment_ref`, `check_ref`, `check_definition_ref` | Exact task ownership and admitted command definition. |
| `phase` | red, green, quality, or final. |
| `source_ref`, `source_fingerprint` | Exact immutable checked candidate. |
| `test_scope`, `test_fingerprint` | Ordered matching test paths, modes, and exact bytes, including newly added tests. |
| `runner_profile_ref`, `environment_ref` | Actual runner and relevant dependency/database/fixture revisions. |
| `dispatch_sequence`, `finish_sequence` | Durable operation/event order, not caller wall-clock claims. |
| `result_class` | pass, assertion_failure, command_error, timeout, cancelled, unsupported, or incomplete. |
| `assertion_ref`, `logs_ref`, `result_ref` | Preserved bounded evidence with explicit truncation and coverage. |

The fingerprint hashes canonical manifest entries with exact file-byte digests.
An empty selection is explicit and cannot prove a changed behavior test.
A test runner adapter must distinguish an assertion failure from startup, compilation, dependency, timeout, or command errors.
An undifferentiated nonzero exit cannot establish red evidence.

`red_confirm` requires a current coding assignment, a finished red assertion_failure, and unchanged test bytes since red dispatch.
It requires at least one selected behavior test added or changed relative to the task base.
The assigned coder supplies the observed assertion explanation.
An agent label alone cannot establish assignment or ownership.

Acceptance requires a green pass of the same check definition after the recorded red finish sequence.
The green source equals the current accepted proposal candidate.
Its source fingerprint differs from the red source fingerprint.
Its test fingerprint equals both the recorded red tests and the current candidate's tests.
Runner and relevant environment identities must remain compatible under the declared evidence-impact rules.
A changed test or relevant environment invalidates that cycle and requires new evidence.
Every other assigned required check still needs its own current passing result.

A TDD exception is a versioned task-plan record with reason, task scope, alternate checks, and explicit independent review.
An exception present in the operator-approved initial plan can proceed within its stated limits.
A later exception requires a material plan amendment and independent Luna review.
If it changes an explicit intent-level TDD requirement, it also requires an exact operator intent amendment.
The coder cannot self-approve an exception. An exception skips only the red/green requirement, not mandatory checks or review.

**Acceptance:** Reject changed tests, unrelated green checks, reversed ordering, unchanged implementation, stale candidate evidence, and errors presented as assertion failures.
Test authorized and unauthorized exceptions. Preserve all rejected evidence and consumption.

#### Filesystem preservation v1

Preservation manifests contain regular-file, directory, and symbolic-link variants.
Capture entries with no-follow filesystem operations inside the registered resource boundary.
Include tracked, untracked, ignored, empty-directory, and required runtime output entries.
Separate known regenerable caches from preserved work only through the admitted policy and complete inventory.

| Common entry field | Representation |
|---|---|
| `path` | Exact relative path with its source-platform encoding profile and checked parent components. |
| `entry_kind` | file, directory, or symlink. |
| `mode` | Permission bits. V1 rejects setuid, setgid, and sticky bits rather than removing them. |
| `uid`, `gid`, `owner_mapping_ref` | Original numeric ownership and the registered logical owner mapping. |
| `mtime_ns` | Original nanosecond timestamp as a checked decimal string. Do not round it through JSON floating-point. |
| `xattrs` | Sorted attribute names, raw value object refs, byte counts, and hashes. No-follow capture and restoration. |
| `platform_profile_ref` | Exact collector, filesystem, metadata, and restoration capabilities. |
| `file_content_ref`, `size` | Required only for a regular file. |
| `link_target_bytes` | Required only for a symlink. Preserve its exact target without following it. |

Store regular-file bytes and attribute values as immutable content-addressed objects.
The canonical manifest lists every object required for reconstruction.
A directory entry remains present even when empty.
This format does not depend on a tar implementation silently retaining platform metadata.

Before and after reading each entry, compare identity, size, mtime, and ctime using the collector's qualified stable-read rule.
Recheck the complete resource inventory after collection while writers remain fenced.
Any change restarts the inventory or blocks it. It cannot produce a partially acknowledged archive.

Unsupported ACLs, nonzero file flags, foreign ownership, special permission bits, devices, sockets, FIFOs, and hard-linked regular files block cleanup.
Unknown attributes or inaccessible metadata also block cleanup unless an explicit qualified profile preserves them exactly.
Do not strip an attribute because another platform does not understand it.
External symlink targets may remain inert metadata. Restoration never traverses them or creates children through a symlink parent.
Nested unregistered repositories or storage roots require their own preservation classification before removal.

Linux worker output uses a Linux metadata profile.
Perform the independent filesystem restoration inside a fresh isolated Linux environment with the same ownership and metadata capabilities.
The host stores the manifest and immutable blobs. It need not impersonate Linux UID values on macOS.
Host-origin macOS files require a separate qualified macOS collector/restore profile.
Do not claim a macOS directory copy proves Linux metadata restoration, or the reverse.

Restore only into a new empty registered root.
Create directories and regular files through no-follow parent checks. Create inert symlinks after their ordinary parent directories exist.
Apply ownership before permission modes where the platform may clear mode bits.
Apply attributes and timestamps after content. Apply directory metadata from deepest to shallowest last.
Re-inventory the restored tree using the same profile.
Require equality of paths, kinds, bytes, modes, ownership, timestamps, attributes, and link targets.

Required timestamp equality means `mtime_ns`, matching the existing contract.
Inode numbers, device numbers, and ctime support stable collection but do not remain equal after reconstruction.
V1 does not claim original atime or creation-time restoration.
Foreign ownership means ownership outside the resource profile's admitted logical owner mapping, not merely a different host UID.
The platform profile must make these comparisons and exclusions explicit before admission.

The filesystem restoration receipt binds original inventory, content set, destination profile, exact comparison result, and resource generation.
Use the [typed receipt variants and capture publication order](#typed-restoration-receipts-v1).
A passed comparison alone cannot replace the matching filesystem restoration receipt.
The final cleanup transaction rechecks that inventory, ownership, closed writers, and receipt are still current.
Any unsupported comparison or unknown entry prevents destructive removal.

**Acceptance:** Cover ignored files, empty directories, dangling and external symlinks, supported attributes, timestamp precision, wrong ownership, and every refusal case.
Test metadata changes during capture, platform mismatch, missing blobs, and restore into a nonempty or symlinked destination.
Do not remove an unsupported original merely because its raw bytes exist elsewhere.

#### Durable states and transition guards

Only the coordinator's state-transition function can change authoritative lifecycle state.
The state-transition function checks the declared guards and constructs one atomic control-state transaction.
It is part of the coordinator, not another service.
Every transition rechecks current authority, generation, expected revisions, budget, and required content before commit.
The recorded event and receipt commit with that state.
The tables below list allowed paths. Unlisted transitions return a conflict or unsupported result.

| Record | Allowed forward paths | Required guards and recovery behavior |
|---|---|---|
| Run execution | `queued -> provisioning -> active -> verifying -> delivering -> completed` | Admission is durable before queueing. Verification uses the combined current candidate. Delivery completes only through the selected branch-only or branch-plus-PR receipt. |
| Run interruption | Any nonterminal execution phase may enter `waiting`, `blocked`, or `recovering`. Explicit operator pause enters `paused`. | Waiting has a persisted automatic trigger and deadline. A missing decision or authority creates a blocker. Recovery reconciles old effects before restoring an eligible phase. |
| Run continuation | `waiting -> prior_phase`, `paused -> prior_phase`, `blocked -> recovering`, and `recovering -> eligible_phase` | Resume only after its recorded prerequisite and current authority pass. Paused work needs operator resume. A changed provider mode requires preserved cancellation and new admission. |
| Run rework | `verifying -> active` | Preserve failed evidence and apply existing task and run budgets. Do not repeat already completed delivery to repair a check. |
| Run cancellation | Nonterminal run `-> cancelling -> cancelled` | Stop new dispatch, fence old generations, preserve work, and classify in-flight effects. Uncertain external records may still block destructive cleanup after cancellation. |
| Run terminal failure | Nonterminal run `-> failed` only under the admitted terminal-failure policy | Preserve diagnostics and acknowledged content. Task retry exhaustion normally creates a blocker, not a false completed or automatically abandoned spec. |
| Task | `pending -> ready -> assigned -> active -> proposed -> verifying -> accepted -> integrated` | Dependencies, reservation, current context, mandatory checks, independent review, and integration receipt control each transition. |
| Task rework | `verifying -> revision_requested -> ready`. Any nonterminal task may enter `blocked`, then return to `ready` after resolution. | Retain proposal and attempt history. Replanning and new task labels preserve logical-work consumption rather than resetting limits. |
| Task retirement | Nonterminal task `-> cancelled`. Preserved attempt outcome `-> abandoned`. | Fence writers and retain outputs. A replacement attempt uses a new generation and the remaining admitted allowance. |
| Attempt | `created -> assigned -> running -> preserved -> closed` | Interruption fences the old writer before preservation. Record the outcome separately, including abandonment, without removing its history. |
| UB phase | `make_work -> make_right -> follow_practice -> phase_complete` | Required first-stage test evidence, behavior-preserving refactor checks, and configured quality evidence remain current. Unsupported required checks block the phase. |
| Operation | `recorded -> dispatching -> succeeded`, `retry_wait`, `known_failed`, or `outcome_unknown` | Record intent before external dispatch. A failed HTTP exchange or stopped process cannot establish a known failure without effect reconciliation. |
| Operation retry | `retry_wait -> recorded` | Keep the same digest and logical counters. Record each transmission separately. A terminal known failure has no direct retry path. |
| Operation recovery | `outcome_unknown -> reconciling -> succeeded`, `retry_wait`, `known_failed`, or `blocked` | Retry only after the adapter establishes safe repetition or a known absence of effects. A completed receipt is immutable. |
| Reservation | `requested -> active -> fencing -> released` | A timer alone cannot release ownership. Reconcile old writers and preserve content before replacement ownership. |
| Integration | `prepared -> checking -> reviewed -> updating_ref -> reconciled` | Require the exact expected head and current candidate evidence. Conflict or divergence enters a preserved blocker, never a forced update. |
| Check job | `queued -> running -> passed`, `failed`, `unsupported`, `error`, `timeout`, or `cancelled`. Queued jobs may enter `cancelled`. | Only a fresh passed result can satisfy a mandatory check. Preserve bounded output and its exact source and environment identities. |
| Database phase | `requested -> preparing -> active -> fencing -> retired` | Close incompatible routes and bind current lease, projection, facade, role, epoch, and finite phase deadline. Unknown effects enter reconciliation before another phase. |
| Schema application | `proposed -> compiled -> reviewed -> fenced -> applying -> reconciling -> committed` | DDL and the database journal share the qualified transaction. Missing journal data while the old backend can commit remains uncertain. |
| Schema refusal and recovery | Before application, enter `rejected`, `stale`, or `blocked`. Reconciliation may establish `not_applied`. | Prove the prior backend cannot commit before safe repetition. Preserve existing consumption and authority. |
| Index generation | `building -> checking -> published -> retired` | Publish only after source, access, encoding, integrity, and evaluation gates pass. Failed builds cannot replace a current generation. |
| Finding | `proposed -> under_review -> accepted` or `rejected`. An accepted finding may become `stale`. | Accepted knowledge retains exact provenance. A stale finding cannot govern current work or change intent. |
| Intent amendment | `proposed -> reviewed -> awaiting_operator -> applied`, `rejected`, or `stale` | Approval binds the exact digest and base revision. Permission or budget increases need separate operator authority. |
| Cleanup | `pending -> inventory -> preserving -> restore_check -> removing -> cleaned` | Require exact owned resource generations, closed writers, complete local preservation, and independent restoration. Any failed guard records a blocker or bounded failure. |
| Cleanup recovery | `retry_wait` or `blocked -> reconciled_cleanup_phase` | Retry only the remaining cleanup phase. Never repeat delivery or coding. `cleaned` remains terminal for that resource generation. |
| Backup generation | `building -> finalized -> copying -> checking -> complete` | Keep required objects pinned until the outcome reconciles. Local-only v1 needs no external disk. Partial generations never count toward retention. |
| Compatibility | `candidate -> built -> qualified -> activated` | Exact input and implementation identities bind evidence. Changed or revoked inputs make affected claims unavailable without discarding historical results. |
| Activation | `planned -> reviewed -> applying -> active` or `reconciling` | Change only managed targets that still match the plan. Conditional rollback preserves v1 state and never reverses external effects implicitly. |

Separate records handle run, task, attempt, external operation, database phase, backup, and cleanup state.
A completed run can have pending or blocked cleanup.
A cancelled run can retain unresolved external operations.
A clean container exit, agent final message, graph link, or successful model response cannot replace these guards.
A blocked task does not stop independent eligible tasks.
Preservation and read-only reconciliation after coding-budget exhaustion use separately reserved authority.
They cannot dispatch new model work, replay an uncertain write, or depend on an expired worker grant.

A finalization lease serializes completion, cancellation, and cleanup against current run revision.
The winner records its transition. A stale competing request must reload its authorized context.
Cleanup retries cannot return the run to coding or issue another delivery request.

An expired token, queue wait, or lost browser session cannot expand authority.
Clock anomalies suspend affected expiry decisions. Use monotonic elapsed time inside a process and persisted UTC deadlines across restart.
Run elapsed deadlines include host unavailability unless the admitted profile explicitly defines a narrower duration budget.
Restart never adds time or replenishes spent tokens merely because the process lost its local timer.

#### Durability and cross-store closure

The v1 macOS control profile retains WAL and synchronous FULL and enables SQLite fullfsync for supported sync operations.
Check actual linked SQLite settings and the VFS path. Unknown pragmas or a successful connection alone do not prove the required behavior.
SQLite documents fullfsync separately from its ordinary synchronization setting.
[SQLite full synchronization](https://www.sqlite.org/pragma.html#pragma_fullfsync).

The Git profile explicitly requires `core.fsync=all` and `core.fsyncMethod=fsync` for acknowledged source state.
Do not inherit macOS writeout-only defaults.
The actual Git build and filesystem still need qualification for object and reference persistence.
Git documents component synchronization and distinct flush strategies.
[Git synchronization controls](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corefsync).

Artifact publication must use a qualified no-overwrite operation after byte, size, and digest checks.
Synchronize file data and the required directory changes before committing their authoritative references.
If an existing digest path contains different bytes or metadata, mark damage and block the acknowledgement.
A generic filesystem API name cannot substitute for the platform's checked persistence sequence.

Git, filesystem publication, SQLite, and PostgreSQL remain separate commit domains.
Use durable intents, protected content, conditional updates, and reconciliation at every boundary.
Source acknowledgement waits for durable required objects and the control transaction.
Schema acknowledgement waits for the database journal result and its reconciled control receipt.
An earlier backup restored after damage cannot establish that later external effects never occurred.

Process-fault tests exercise the declared boundaries but do not prove survival of every hardware failure.
Local-only backup protection still excludes primary disk loss.
Do not start a new empty state root to hide damaged acknowledged content or an unresolved older generation.

#### Retention, bounded output, and restoration closure

Expiry starts reconciliation rather than removal.
Only owned derived or temporary content without live writers, pending effects, protected references, or preservation needs may expire.
Unknown content remains quarantined and counts against storage.
Storage pressure blocks new allocation rather than discarding acknowledged work or required recovery content.

A truncated log must identify truncation and retain the digest and byte count of its actual retained content.
No object reference may claim discarded full output.
A check that requires complete output fails when its output exceeds the admitted limit.
Parser, embedding, schema, and retrieval protocols cannot convert incomplete output into a successful partial result.
Credentials remain excluded from diagnostics, failure artifacts, and ordinary restoration sets.

Restoration uses a new private root and preserves the original damaged state.
It establishes fresh authority and reconciles external effects before further writes.
An older restoration set cannot prove that later acknowledged effects never occurred.
Missing newer receipts create an explicit reconciliation requirement rather than permission to repeat an operation.

#### Bounded qualification package closure

Each package uses the approved C0 through C9 commands and exact inventory targets.
Its profile must resolve required immutable inputs before the qualifier starts that package.
A missing value is an incomplete candidate, not an invitation to choose another product, model, account, or authority level.

| Package | Required inputs and scope | Required evidence and stopping condition |
|---|---|---|
| Q-00 foundation | Reviewed Spec Relay source, exact Rust and native build inputs, local filesystem and SQLite profile, contract fixtures, finite host limits | Compile the intended modules, check linked settings, exercise publication and receipts, and record unresolved profiles. This package needs no private application data or model request. |
| Q-01 boundaries | Exact sandbox and image, actual worker and Codex protocol, public source fixtures, selected provider authority, Git profiles, synthetic credentials where sufficient | Demonstrate real denial paths, bootstrap, native children, model policy, streaming tools, revocation, source fidelity, and interrupted refs. A required hidden native capability or noncompliant credential route blocks that profile. |
| Q-02 database | Disposable registered PostgreSQL target, both pinned poolers, actual client candidate, role audit, typed schema compiler, Drizzle tuple, public history fixtures | Exercise supported protocol, privileges, phases, complete history, exact hashes, lost commits, delayed backends, and restore. Unknown outcomes keep the affected phase closed. |
| Q-03 knowledge | Exact Google and MLX artifacts, maintained reference encoder entry point, pinned tokenizer and engine, separate helper policies, frozen corpus and judgments | Require all numerical, category, access, coverage, latency, capacity, and denial gates. Complete the ordered retrieval judgment/evaluation cases, passing reviews, and matched normalized record. Missing reference provenance or unsupported process policy blocks knowledge qualification. |
| Q-04 environment and UI | Pinned public application, package registry fixture, private installs, actual operator origin, test-local pairing, browser builds, finite storage | Exercise generation, dependency isolation, package access, disk failures, stale commands, event replay, and real advertised-browser trust. Do not use production credentials or ignore certificate errors. |
| Q-05 full acceptance | Qualified adapter profiles, reviewed public spec and runbook, required quality profile, exact delivery mode, local restoration sets, and separate pilot authority | Exercise autonomous task work, drift, conflict return, recovery, current final evidence, delivery, preservation, and cleanup. The required private Drizzle pilot follows public boundary acceptance and retains private evidence locally. |

The first qualification work may use the existing operator-approved Codex development workflow for independent code review.
Store that evidence through QualificationReview and the [local qualifier import](#qualification-review-import-v1).
Its target is the exact measured payload. It requires no feature assignment, intent, or review-target record.
That review does not establish that the new subscription-backed gateway works.
The package must distinguish code-review provenance from actual calls through the new runtime.

Every package has a finite owner-approved duration, model and request allowance, storage budget, retry ceiling, and resource profile.
The manifest records its exact native test targets and fixture digests.
No skipped required case, self-reported role, or average performance score can clear a failed invariant.
A failed optional API profile does not invalidate an independently qualified subscription profile.
A failed subscription profile cannot select API spending without operator choice.
No required D-30B pilot can be replaced by a reference-only result.

The completed contract and transition draft uses all 39 schema targets and the approved 454-path inventory.
It adds no implementation target.
Actual candidate values, installed artifacts, qualification results, and measured performance remain future evidence.
The author approved the complete Detailed Implementation section, including these contracts and its conditional sequence.
Final predecessor reconciliation and document finalization complete the design workflow. Independent review remains the next recommended step.
No statement here authorizes implementation, activation, private data transfer, or publication.

### Existing behavior references

Migration planning uses the following existing files as behavior references.
They remain unchanged during drafting.
The [unified target list](#unified-target-list) names every new target and each retained or changed existing file separately.
Neither the rewrite request nor this inventory grants permission to remove files.

| Existing files | Behavior the Rust plan must account for |
|---|---|
| `src/ub_execute/__init__.py`, `src/ub_execute/__main__.py`, `src/ub_execute/cli.py` | Version identity, command entry points, dispatch, status output, and compatibility. |
| `src/ub_execute/contracts.py`, `src/ub_execute/tools.py`, `src/ub_execute/mcp.py` | Intake validation, tool schemas, operation errors, and MCP request handling. |
| `src/ub_execute/runtime.py`, `src/ub_execute/store.py` | Task and run state, transactions, ownership, events, evidence, and recovery. |
| `src/ub_execute/workspace.py`, `src/ub_execute/provenance.py` | Source identity, scope handling, path checks, fingerprints, and proposal provenance. |
| `src/ub_execute/appserver.py`, `src/ub_execute/supervisor.py`, `src/ub_execute/agent_policy.py` | Runner transport, continuation ownership, native assignments, escalation, and model provenance. |
| `src/ub_execute/worker.py`, `src/ub_execute/processes.py`, `src/ub_execute/quality.py` | Check jobs, cancellation, output limits, tool invocation, and quality report semantics. |
| `src/ub_execute/parent.py`, `src/ub_execute/parent_database.py`, `src/ub_execute/schema_staging.py` | Prepared environment intake, database permissions, schema proposals, reviewed application, and interruption handling. |
| `src/ub_execute/parent_leases.py`, `src/ub_execute/resources.py`, `src/ub_execute/node_runtime.py` | Resource ownership, environment generations, dependency identities, and Node resolution behavior. |
| `src/ub_execute/lifecycle.py`, `src/ub_execute/cleanup.py`, `src/ub_execute/cleanup_worker.py` | Completion, cleanup authorization, job state, ownership, and interrupted cleanup recovery. |
| `src/ub_execute/cleanup_archive.py`, `src/ub_execute/cleanup_inventory.py` | Preservation inventory, archive creation, ignored content, restoration, and removal eligibility. |
| `pyproject.toml`, `.gitignore`, `scripts/install.py`, `skills/ub-execute/scripts/ub.py` | Current packaging, generated-file rules, installation plans, global registration, and launcher behavior. |
| `scripts/vendor_upstream.py`, `upstream.lock.json`, `LICENSE` | Upstream pinning, redistribution, provenance, and licensing obligations. |
| `skills/ub-execute/SKILL.md`, `skills/ub-execute/agents/openai.yaml` | Agent execution instructions, discovery metadata, and required runtime assumptions. |
| `skills/ub-execute/references/execution-contract.md`, `skills/ub-execute/references/supervisor.md` | Agent-facing contract, continuation instructions, and compatibility documentation. |
| `skills/ub-execute/references/ub-principles.md`, `skills/ub-execute/references/ub-mode.LICENSE` | Retained UB progression and attribution. |
| `tests/test_cli.py`, `tests/test_installer.py`, `tests/test_mcp.py` | Entry-point, installation, and tool-interface behavior. |
| `tests/test_execution.py`, `tests/test_worker.py`, `tests/test_processes.py` | Execution, check lifecycle, cancellation, and process handling. |
| `tests/test_appserver.py`, `tests/test_supervisor.py`, `tests/test_model_policy.py` | Runner messages, continuation, assignments, escalation, and review rules. |
| `tests/test_parent.py`, `tests/test_parent_database.py`, `tests/test_parent_leases.py` | Parent intake, database authority, leases, and environment ownership. |
| `tests/test_node_runtime.py`, `tests/test_environment_lease.py` | Dependency resolution, environment identity, and evidence invalidation. |
| `tests/test_lifecycle.py`, `tests/test_cleanup.py`, `tests/test_cleanup_binding.py` | Completion, preservation, restoration, and cleanup ownership. |
| `tests/test_quality.py`, `tests/test_quality_integration.py` | Structured Crapper, Dryer, and Mutator results and unsupported outcomes. |
| `README.md`, `WORK_LOG.md`, `docs/quickstart.md`, `docs/verification.md` | Installation, supported workflows, migration records, and verification limits. |
| `docs/cleanup-design.md`, `docs/cleanup-operations.md` | Existing preservation contracts and operating instructions. |
| `docs/parent-workspace-design.md`, `docs/workspace-operations.md` | Existing parent workspace, environment, and schema contracts. |
| `docs/model-policy.md`, `docs/fork-notes.md` | Model policy, tool provenance, analyzer limits, and attribution. |
| `design_draft.md`, `discussion_summary.md`, `docs/sandbox-runner-advice.md` | Approved intent, decision history, architecture, and final design reconciliation. |

The vendored upstream trees are external inputs pinned by `upstream.lock.json`.
The plan does not authorize editing or removing their files.
If an analyzer also needs a Rust port, that work requires its own explicit file and license inventory.

### Verification requirements for the final implementation plan

The implementation plan must bind every verification case to exact commands, fixtures, source identities, and expected results.
It must not claim tests passed merely because the current Python baseline has corresponding tests.
No implementation tests or compatibility prototypes ran during this planning step.

| Verification area | Required scenarios | Goals |
|---|---|---|
| Admission and isolation | Reject incomplete authority. Run three features. Attempt host, peer, network, and tool boundary escapes. | G-01, G-02, G-14 |
| Versioning and ownership | Race claims. Rename and remove paths. Rebase candidates. Advance the head. Reconcile interrupted landing. | G-03, G-04 |
| Knowledge and context | Reject stale or inaccessible results. Compare task-context relevance. Replace a profile without mixing vectors. | G-05, G-06 |
| Gateway authority | Reject disallowed operations, forged attribution, leaked credentials, stale grants, and direct route bypass. | G-02, G-07 |
| Environment and schema | Isolate dependencies and data. Reject worker schema changes. Reconcile interrupted authorized application. | G-08 |
| Recovery | Stop processes at persistence boundaries. Replace workers. Resume after host service loss. Reconcile uncertain writes. | G-09, G-10 |
| Drift | Detect omissions, unrelated complexity, and misleading references. Permit necessary tests and helpers. | G-11 |
| Agent and quality policy | Check native child dispatch, required models, escalation, independent review, and unsupported analyzers. | G-12 |
| Completion and cleanup | Invalidate stale evidence. Check combined delivery. Preserve ignored content. Restore archives before removal. | G-13 |
| Operations and migration | Preserve active-run state, configuration, unrelated installed tools, and documented rollback boundaries. | G-14, G-15 |

Fault injection must cover before-dispatch, after-dispatch, after-durable-write, before-acknowledgement, and during-reconciliation boundaries.
A check must distinguish a known failure, uncertain outcome, safe retry, blocked operation, and completed action.
Test reports must identify any environment, provider behavior, or hardware dependency that the fixture cannot establish.

### Final predecessor reconciliation

**Contradictions:** No unresolved contradiction remains between the predecessor's governing requirements, subsequent author decisions, and this design.

This audit reread the original discussion context and its chronological decision records.
It compares intent and authorized additions. It does not provide independent design review or runtime qualification.
Earlier open-choice statements record their historical stage. Later explicit author approvals resolve those statements.
The accepted decision sections, unified inventory, and closing contracts define the current design.

#### Approved fresh-readiness corrections

The author accepted all 15 draft corrections and the separate advisory recommendation on 2026-11-11.
The table records document application, not independent review or runtime qualification.

| Finding | Applied contract |
|---|---|
| RR-01 | Scoped source and artifact read sessions, byte chunks, current guards, and closed worker entries |
| RR-02 | Eleven closed local commands with exact setup guards and separate secret delivery |
| RR-03 | Exact sequence privileges and authority fingerprint row definitions |
| RR-04 | Purpose-bound restore executor, restricted authority, and retirement before final checks |
| RR-05 | Machine-readable check results and the built-in process-assertion producer |
| RR-07 | Protected Set-Cookie delivery with no credential in ordinary results or records |
| RR-14 | Persisted kinds, schema definitions, physical reference targets, and projections |
| RR-15 | Dense logical catalog ordinals for restoration equality |
| RR-16 | Explicit scalar encoding, byte framing, and logical data digests |
| RR-08 | Current selected decisions at the reported points of use |
| RR-09 | Consistent coordinator lifecycle authority |
| RR-10 | Removal of the eight repeated retrospective sentences |
| RR-11 | Consolidated chunk metadata and token accounting |
| RR-12 | First-use RRF explanation |
| RR-13 | Cold-readiness clock and provisioning links |
| RR-06 | Separately accepted fixture safety and named fault boundaries |

The seven control migrations, 39 schema filenames, and 454-path implementation inventory remain unchanged.
Exact artifacts, operator setup, native qualification, integrated acceptance, and the private pilot remain future gates.
The document changes do not authorize implementation.
A fresh readiness recheck must assess the amended contracts before any claim that the prior review findings passed.

#### Approved second-readiness corrections

The author accepted the eight R2 findings and retained the advisory recommendation on 2026-11-11.
This pass records document corrections only.

| Finding | Recorded correction |
|---|---|
| R2-01 | Stable logical operation key and acyclic initial publication |
| R2-02 | Installation registration, scoped resources, shared database ownership, and isolated restoration workspaces |
| R2-03 | Closed restoration receipt variants, filesystem comparisons, and capture-before-verification publication |
| R2-04 | Current P-11 and adapter references in stale planning passages |
| R2-05 | Removal of twelve additional retrospective inventories |
| R2-06 | Explicit restoration acceptance cases and direct snapshot links |
| R2-07 | Embedding provisioning anchor and link |
| R2-08 | Prospective wording for the allocated fault support module |

The accepted advisory retains five fault boundaries, disposable resource ownership, authentication guards, and native prerequisites.
Its private helper APIs remain implementation details.
The plan retains seven control migration files, 39 schema targets, and 454 implementation paths.
InstallationRegistration and FilesystemComparisonReceipt add two internal kinds inside those existing schema targets.
A fresh technical review and actual qualification remain separate from this document application.

#### Approved third-readiness corrections

The author accepted all four R3 draft corrections on 2026-11-12.
This record identifies document application, not an independent readiness result.

| Finding | Recorded correction |
|---|---|
| R3-01 | Closed installation/run operation and destination receipts, scope-specific ownership, reference guards, and pre-feature publication cases |
| R3-02 | Approved P-11 allocation references at both residual points |
| R3-03 | Current restoration output outside immutable snapshot input |
| R3-04 | Prospective wording for the allocated qualification dispatcher |

The accepted advisory retains its existing five fault IDs and safety rules.
The four receipt definitions remain local variants of two existing persisted kinds.
At R3 application, the plan retained seven control migration files, 39 schema targets, 77 persisted kinds, and 454 implementation paths.
A fresh readiness review must assess these amended contracts. Actual qualification remains a later gate.

#### Approved fourth-readiness corrections

The author accepted both R4 draft corrections on 2026-11-12.
This records document application, not an independent readiness verdict.

| Finding | Recorded correction |
|---|---|
| R4-01 | QualificationCase and RestorationCheck variants, installation-safe QualificationReview, bounded local import, and complete no-feature reference construction |
| R4-02 | Scope-specific mutation summary with the existing authority and replay guards |

The registry now has 39 primary and 39 internal persisted kinds, total 78.
The additional internal kind uses the existing qualification-result schema.
The plan retains 454 implementation paths, 39 schema targets, and seven control migration files.
The retained advisory keeps its five fault IDs and safety requirements.
A fresh readiness review must assess these changes. Implementation and actual qualification remain unauthorized.

#### Approved fifth-readiness correction

The author accepted R5-01 on 2026-11-12.
This records document application, not an independent readiness verdict.

| Finding | Recorded correction |
|---|---|
| R5-01 | Installation-safe retrieval review mappings, frozen judgment and measurement payloads, two ordered Q-03 cases, equality guards, and acyclic atomic publication |

The final evaluation uses the existing qualification-review kind and unchanged local import interface.
The plan retains 78 persisted kinds, 39 schema targets, seven control migrations, and 454 implementation paths.
The retained RR-06 advisory and its five fault IDs remain unchanged.
A fresh readiness review must assess these changes. Implementation and actual qualification remain unauthorized.

#### Original requirement coverage

| Predecessor requirement | Design coverage and retained boundary |
|---|---|
| "Preparation creates a feature branch from staging" | G-01, admission, and delivery pin the prepared feature and staging baseline. Staging merge needs separate authority. Main remains outside this workflow. |
| "Each feature execution has one worker container" | G-01 and D-03A retain one feature worker per microVM with private task snapshots. Replacement changes the instance rather than the logical run. |
| "Git remains the backing store and repository delivery interface" | G-03 and D-28A use typed Git operations, immutable proposals, expected-head integration, and conflict return. Scion remains inspiration only. |
| "a separate overlay for each feature execution" | G-05 and D-07A keep accepted staging and feature knowledge separate, pinned, and subject to current access checks. |
| "an atomic reservation service must decide whether an agent may write" | G-04, the control ledger, task claims, and generation fences retain ownership authority outside RAG and content hashes. |
| "provider secrets to remain outside feature containers" | G-02, G-07, and D-26 profiles exclude upstream secrets from the entire feature microVM. A failed credential route blocks its profile. |
| "Workers must not apply schema changes directly" | G-08, D-21A, and D-29A keep restricted database access separate from reviewed coordinator schema authority. |
| "resume the logical work from durable state" | G-09, SQLite and artifact contracts, checkpoints, recovery manifests, and fresh authority preserve acknowledged work across instance loss. |
| "bounded retries, and persisted retry decisions" | G-10, D-11A, and the operation contracts preserve counters, deadlines, recognized repair lineage, and uncertain outcomes. Restart cannot replenish them. |
| "Completion requires evidence against the intended combined result" | G-13 and serialized integration require current combined-candidate checks, independent review, and delivery receipts. Task proposal review alone cannot establish completion. |
| "Cleanup must not lose task proposals, source changes, ignored files, or unresolved work" | Preservation inventory, local restoration, writer fencing, and cleanup guards retain required content. Unknown content or uncertain effects block removal. |
| "The approved specification remains authoritative" | G-11 and D-12A separate intent, plans, observations, and findings. Only exact operator-approved amendments change governing intent. |
| "Agents may request more relevant context when necessary" | G-06 and bounded context tools retain mandatory constraints, authorized retrieval, source references, and recovery after context changes. |
| "Luna performs coding, and Luna performs independent reviews" | G-12 and qualified native assignments retain the model policy, separate reviews, honest provenance, and explicit escalation. |
| "The interface does not own durable execution state" | G-14, D-10A, and D-22A use service-owned records. Browser closure or session expiry does not stop admitted execution. |
| "The Rust rewrite is now a settled decision" | G-15, D-02A, and P-11 allocate Spec Relay's runtime to Rust. External runtimes retain their own implementations and versioned contracts. |

The design also retains the predecessor's limits on same-feature isolation, unacknowledged edits, graph semantics, external side effects, and unavailable laptop execution.
None of those limits becomes a claim of stronger protection through naming, hashing, or a successful process exit.

#### Additions and their author authority

The initial notes left the following architecture, interface, and dependency choices open.
Subsequent explicit author decisions approve these additions. This reconciliation selects no new alternative.

| Added design detail | Author authority and outcome |
|---|---|
| Local control storage and Rust foundation | D-01A, D-02A, and D-15A select SQLite, immutable artifacts, one modular service, and the named Rust library families. Exact builds remain inputs. |
| Task source and Git execution | D-03A and D-28A select private snapshots and a pinned Git executable behind constrained typed Rust operations. |
| Worker transport and operator identity | D-04A, D-05A, D-13A, and D-14A select short-lived grants, operation adapters, HTTPS bootstrap, Keychain keys, and local-account pairing. |
| Database protocol and schema authority | D-06A, D-16A, D-21A, D-29A, and D-30B select feature databases, the pooler and lease-gate path, typed schema plans, and required Drizzle acceptance. |
| Local retrieval and native helpers | The embedding approval and D-07A through D-09A select MLX BF16/768, exact hybrid retrieval, structure-aware chunks, and an external engine. |
| Engine, containment, and evaluation | D-17A through D-20A select the Rapid-MLX evaluation path, version-gated Seatbelt, explicit retrieval gates, and fresh confined parser helpers. |
| Application interface | D-10A and D-22A select a local browser interface with Rust-rendered pages, bundled browser modules, SSE, and typed commands. |
| Autonomous operating limits and migration | D-11A and D-27A select finite aggregate limits, explicit delivery, preserved legacy runs, separate v1 state, and operator budget profiles. |
| Graph amendment authority | D-12A selects autonomous planning within approved intent, independent review of material plan changes, and operator-only intent amendments. |
| Environment construction | D-23A selects pinned images, checked package downloads, and task-private installs. Host dependency symlinks and writable shared installs remain excluded. |
| Qualification-first sequence | D-24A selects critical boundary qualification before the full product and final integrated acceptance. Design approval supplies no measured result. |
| Local recovery and later external protection | D-25B selects local restoration sets now. The author explicitly clarified that D-25A remains deferred and preferred when external hardware becomes available. |
| Operator-selectable model authentication | D-26B has first qualification priority. Optional D-26A requires separate configuration, qualification, selection, and billing authority. No automatic fallback applies. |
| Exact allocation and closing contracts | The later inventory and complete Detailed Implementation approvals cover 454 paths, 39 schema definitions, worker tools, transitions, and qualification packages. |

The D-25 clarification preserves D-24A qualification-first. It does not reject that earlier decision.
The parent-workspace requirement now uses explicit source and database exports plus compatible private installs.
It does not carry the legacy host node_modules symlink into a feature sandbox.
The user's later containment and environment decisions authorize that change in mechanism while preserving prepared-feature intent.

#### Reconciliation result and finalization boundary

The author approved the complete Detailed Implementation section and requested this final reconciliation.
The document now distinguishes settled architecture from exact candidate inputs, operator authority, and future measured qualification.
The approved inventory remains 454 paths. This audit adds no implementation target or dependency.
The author selected `./docs/designs/spec-relay-autonomous-feature-harness.md` as the final document destination.
This separately approved design artifact does not change the future implementation inventory.

Subscription routing, native children, process containment, source durability, database recovery, MLX conformance, analyzer support, and the required private pilot remain qualification gates.
Document checks cannot establish those runtime results.

### Accepted review resolution: C-01 through C-16

The author replied `auto accept` to the Goldfish correction proposal.
This approves the physical storage, normalized interfaces, schema profiles, snapshot authority, metadata, and instruction export contracts.
C-09 selects R-09A: one bounded trusted database microVM with shared PostgreSQL availability.
Batch timing changes within the same 454 target paths and 39 schema filenames.
All 16 actions have document edits. The resolution leaves zero contested, escalated, declined, or unapplied items.

The earlier review remains evidence for its original document digest, not this revision.
The [resolution record](../../../goldfish_review_report.md) retains the accepted proposal and application results.
Post-resolution review and actual qualification remain separate.
No code, schema file, dependency, database, image, credential, installed skill, or public repository changes follow from this approval.

### Design completion and review handoff

The Technical Plan, Alternatives, unified inventory, and complete Detailed Implementation section have author approval.
Final predecessor reconciliation found no unresolved contradiction or unapproved architecture addition.
The author approved the final save location. The [final design](spec-relay-autonomous-feature-harness.md) completes this drafting workflow.
The consolidated EGM review produced 16 accepted actions. This revision applies all 16 document corrections.
A targeted post-resolution independent review remains recommended. This revision claims no post-change review or runtime qualification result.
No implementation, activation, private data processing, or publication authorization follows from these design approvals.

*Drafted with EGM.*
